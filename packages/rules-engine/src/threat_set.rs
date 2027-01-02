//! Набор записей CISA KEV / NVD в виде, в котором его отдаёт процесс разбора и хранит служба (T-0155).
//!
//! JSON Lines: по строке на запись и последняя строка [`End`] с датой источника, SHA-256 исходного файла и числом
//! записей. Нет последней строки, число не сошлось, есть лишнее поле или недопустимое значение — набор отвергается
//! целиком. Процесс разбора считается недоверенным: он читает чужие файлы, поэтому его вывод проверяет [`read`].
// data-inventory: DI-024 (docs/DATA_INVENTORY.md)

use crate::vulns::{
    bad, feed, is_cve, kev_records, nvd_records, program_key, utc_secs, words, Cpe, Feed, Record,
};
use guardian_shared_types::InstalledProgram;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::io::{BufRead, Read, Write};

/// Предел одной строки. Самая длинная запись в фидах NVD на 2027-01-01 — меньше 1 МБ.
pub const MAX_LINE: u64 = 8 * 1024 * 1024;
/// Предел числа записей в одном файле (в самом большом годовом фиде — десятки тысяч).
pub const MAX_RECORDS: u64 = 1_000_000;
const MAX_NAME: usize = 512;
const MAX_VERSION: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Kev,
    Nvd,
}

/// Последняя строка набора.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct End {
    /// `dateReleased` или `timestamp` источника.
    pub timestamp: String,
    /// SHA-256 исходного JSON, 64 шестнадцатеричных символа в нижнем регистре.
    pub sha256: String,
    pub records: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum Line {
    Record(Record),
    End(End),
}

pub fn is_sha256(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn line(out: &mut impl Write, l: &Line) -> Result<(), String> {
    serde_json::to_writer(&mut *out, l)
        .ok()
        .and_then(|()| out.write_all(b"\n").ok())
        .ok_or_else(|| bad("запись результата"))
}

/// Процесс разбора: исходный JSON из `input` (до конца) → строки записей. Возвращает дату источника и число записей.
pub fn write(kind: Kind, input: impl Read, out: &mut impl Write) -> Result<(String, u64), String> {
    let mut json = serde_json::Deserializer::from_reader(input);
    let mut n = 0;
    let mut put = |r| {
        n += 1;
        line(out, &Line::Record(r)).is_ok()
    };
    let timestamp = match kind {
        Kind::Nvd => nvd_records(&mut json, put)?,
        Kind::Kev => {
            let (date, records) = kev_records(&mut json)?;
            if !records.into_iter().all(&mut put) {
                return Err(bad("запись результата"));
            }
            date
        }
    };
    // Дочитать до конца: после документа — только пробелы, и хеш считается по всему файлу.
    json.end().map_err(|_| bad("хвост файла"))?;
    Ok((timestamp, n))
}

/// Последняя строка; без неё набор не принимается.
pub fn finish(out: &mut impl Write, end: End) -> Result<(), String> {
    line(out, &Line::End(end))?;
    out.flush().map_err(|_| bad("запись результата"))
}

fn valid_cpe(c: &Cpe) -> bool {
    let name = |s: &str| s.len() <= MAX_NAME && words(s) == s;
    let version = |s: &str| s.len() <= MAX_VERSION && !s.chars().any(char::is_control);
    name(&c.vendor)
        && name(&c.product)
        && version(&c.version)
        && c.bounds.iter().flatten().all(|b| version(b))
}

fn valid(r: &Record) -> bool {
    is_cve(&r.cve) && r.cpes.iter().all(valid_cpe)
}

fn each(mut r: impl BufRead, mut sink: impl FnMut(Record) -> bool) -> Result<End, String> {
    let (mut buf, mut n) = (Vec::new(), 0u64);
    loop {
        buf.clear();
        let len = r
            .by_ref()
            .take(MAX_LINE)
            .read_until(b'\n', &mut buf)
            .map_err(|_| bad("чтение набора"))?;
        if len == 0 || buf.last() != Some(&b'\n') {
            return Err(bad("набор оборван"));
        }
        match serde_json::from_slice(&buf).map_err(|_| bad("строка набора"))? {
            Line::Record(rec) => {
                n += 1;
                if n > MAX_RECORDS || !sink(rec) {
                    return Err(bad("запись набора"));
                }
            }
            Line::End(end) => {
                let rest = r.fill_buf().map_err(|_| bad("чтение набора"))?;
                let ok = rest.is_empty()
                    && end.records == n
                    && is_sha256(&end.sha256)
                    && end.timestamp.len() <= 40
                    && utc_secs(&end.timestamp).is_some();
                return if ok {
                    Ok(end)
                } else {
                    Err(bad("конец набора"))
                };
            }
        }
    }
}

/// Проверка набора целиком — до того, как служба его примет.
pub fn read(r: impl BufRead) -> Result<End, String> {
    each(r, |rec| valid(&rec))
}

/// Накопленные изменения NVD: все записи нового `modified` и те прежние, которых в нём нет. Запись, вышедшая из
/// `modified`, остаётся в последнем известном виде, в том числе отклонённая (без условий). Дата и SHA-256 — нового файла.
/// Непрерывность покрытия (новый файл начинается раньше, чем кончился прежний) проверяет вызывающий.
pub fn merge(new: impl BufRead, old: impl BufRead, out: &mut impl Write) -> Result<(), String> {
    let (mut ids, mut records) = (HashSet::new(), 0);
    let mut put = |rec| {
        records += 1;
        line(out, &Line::Record(rec)).is_ok()
    };
    let end = each(new, |rec| {
        ids.insert(rec.cve.clone());
        valid(&rec) && put(rec)
    })?;
    each(old, |rec| {
        valid(&rec) && (ids.contains(&rec.cve) || put(rec))
    })?;
    finish(out, End { records, ..end })
}

/// Названия установленных программ, по которым отбираются записи.
pub struct Wanted(HashSet<String>);

impl Wanted {
    pub fn new(programs: &[InstalledProgram]) -> Self {
        Self(
            programs
                .iter()
                .filter(|p| p.hidden().is_none())
                .map(|p| program_key(p.name(), p.version()))
                .collect(),
        )
    }

    fn has(&self, c: &Cpe) -> bool {
        self.0.contains(&c.product) || self.0.contains(&format!("{} {}", c.vendor, c.product))
    }
}

/// Снимок из сохранённого набора: только условия, которые могут касаться установленных программ (весь NVD в памяти
/// службы не нужен).
///
/// `confirmed` — по какое время известны изменения этого файла: годовой файл NVD хранится с первой загрузки, а изменения
/// к нему приносит `modified`, поэтому его `timestamp` не говорит, актуален ли он. Без `confirmed` дата — из самого файла.
/// `keep_ids` — оставить и записи без подходящих условий: CVE могла быть исправлена в этом файле, и тогда он отменяет
/// более старый.
pub fn load(
    r: impl BufRead,
    wanted: &Wanted,
    confirmed: Option<&str>,
    keep_ids: bool,
) -> Result<Feed, String> {
    let mut records = Vec::new();
    let end = each(r, |mut rec| {
        rec.cpes.retain(|c| wanted.has(c));
        let ok = valid(&rec);
        if keep_ids || !rec.cpes.is_empty() {
            records.push(rec);
        }
        ok
    })?;
    let content = utc_secs(&end.timestamp).ok_or_else(|| bad("дата"))?;
    Ok(Feed {
        content,
        ..feed(confirmed.unwrap_or(&end.timestamp), records)?
    })
}

/// Дата содержимого снимка, секунды Unix.
pub fn content_secs(end: &End) -> u64 {
    utc_secs(&end.timestamp).unwrap_or(0)
}
