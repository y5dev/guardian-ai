//! Сопоставление списка программ с открытыми источниками (CISA KEV, NVD), T-0045. Условия — docs/THREAT_SOURCES.md.
//!
//! Чистые функции: текст файлов и время даёт вызывающий, сети и диска здесь нет. Содержимое файлов — недоверенные
//! данные: из них берутся только идентификатор CVE (по формату), названия для сравнения, границы версий и даты.
//! Описания и ссылки не читаются. Сопоставление осторожное: пустой результат не значит «уязвимостей нет».
// data-inventory: DI-024 (docs/DATA_INVENTORY.md)

use guardian_shared_types::{
    Confidence, Error, InstalledProgram, ReportStatus, ScanReport, ThreatSource, ThreatSourceId,
    ThreatSourceState, VulnerabilityCheck, VulnerabilityMatch,
};
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};

/// Срок действия снимка источника от даты его актуальности. Старше — записи не используются.
pub const TTL_SECS: u64 = 7 * 86_400;
/// Дата «из будущего» дальше этого запаса — тоже недействительна (иначе такая запись не истекла бы никогда).
pub const FUTURE_SLACK_SECS: u64 = 86_400;
/// Предел `items` из схемы.
const MAX_ITEMS: usize = 200;
/// Названия продуктов короче — только с подтверждённым издателем (слишком много случайных совпадений).
const MIN_BARE_PRODUCT: usize = 4;

/// Разобранный снимок источника.
pub struct Feed {
    /// Дата актуальности, `YYYY-MM-DDTHH:MM:SSZ`.
    pub(crate) as_of: String,
    pub(crate) secs: u64,
    /// Дата содержимого: из двух файлов с одной CVE действует более новый. Отличается от `secs`, когда источник
    /// подтвердил, что старый файл не менялся (`threat_set::load`).
    pub(crate) content: u64,
    pub(crate) records: Vec<Record>,
}

/// Запись об уязвимости после разбора: только идентификатор и условия для сравнения. В таком виде её отдаёт процесс
/// разбора и хранит служба (`threat_set`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    pub(crate) cve: String,
    pub(crate) cpes: Vec<Cpe>,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
#[serde(deny_unknown_fields)]
pub(crate) struct Cpe {
    pub(crate) vendor: String,
    pub(crate) product: String,
    /// Точная версия из критерия; `*` — любая.
    pub(crate) version: String,
    pub(crate) bounds: [Option<String>; 4],
    /// Уязвимость зависит от дополнительных условий конфигурации (`AND`).
    pub(crate) conditional: bool,
}

#[derive(Deserialize)]
struct KevDoc {
    #[serde(rename = "dateReleased")]
    date_released: String,
    vulnerabilities: Vec<KevVuln>,
}

#[derive(Deserialize)]
struct KevVuln {
    #[serde(rename = "cveID")]
    cve: String,
    #[serde(rename = "vendorProject")]
    vendor: String,
    product: String,
}

#[derive(Deserialize)]
struct NvdItem {
    cve: NvdCve,
}

#[derive(Deserialize)]
struct NvdCve {
    id: String,
    #[serde(rename = "vulnStatus", default)]
    status: String,
    #[serde(default)]
    configurations: Vec<NvdConfig>,
}

#[derive(Deserialize)]
struct NvdConfig {
    operator: Option<String>,
    #[serde(default)]
    negate: bool,
    #[serde(default)]
    nodes: Vec<NvdNode>,
}

#[derive(Deserialize)]
struct NvdNode {
    operator: Option<String>,
    #[serde(default)]
    negate: bool,
    #[serde(rename = "cpeMatch", default)]
    matches: Vec<NvdMatch>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct NvdMatch {
    vulnerable: bool,
    criteria: String,
    version_start_including: Option<String>,
    version_start_excluding: Option<String>,
    version_end_including: Option<String>,
    version_end_excluding: Option<String>,
}

impl Feed {
    /// Файл источника, который не удалось прочитать или разобрать: записей нет, но пропуск виден в состоянии.
    pub fn unreadable() -> Self {
        Feed {
            as_of: String::new(),
            secs: 0,
            content: 0,
            records: Vec::new(),
        }
    }
}

pub(crate) fn bad(what: &str) -> String {
    format!("файл источника не разобран: {what}")
}

/// `YYYY-MM-DDTHH:MM:SS…` → секунды Unix. Хвост (доли секунды, `Z`) отбрасывается; время считается UTC.
pub fn utc_secs(s: &str) -> Option<u64> {
    let s = s.get(..19)?;
    let b = s.as_bytes();
    if b[4] != b'-' || b[7] != b'-' || b[10] != b'T' || b[13] != b':' || b[16] != b':' {
        return None;
    }
    let n = |from: usize, to: usize, min: u64, max: u64| -> Option<u64> {
        let part = s.get(from..to)?;
        if !part.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        part.parse().ok().filter(|v| (min..=max).contains(v))
    };
    let (y, m, d) = (n(0, 4, 1970, 9999)?, n(5, 7, 1, 12)?, n(8, 10, 1, 31)?);
    let (h, min, sec) = (n(11, 13, 0, 23)?, n(14, 16, 0, 59)?, n(17, 19, 0, 60)?);
    // Дни от 1970-01-01 (алгоритм Говарда Хиннанта), годы с 1970.
    let y = if m <= 2 { y - 1 } else { y };
    let yoe = y % 400;
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = y / 400 * 146_097 + doe - 719_468;
    Some(days * 86_400 + h * 3600 + min * 60 + sec)
}

pub(crate) fn feed(date: &str, records: Vec<Record>) -> Result<Feed, String> {
    let secs = utc_secs(date).ok_or_else(|| bad("дата"))?;
    Ok(Feed {
        as_of: format!("{}Z", &date[..19]),
        secs,
        content: secs,
        records,
    })
}

pub(crate) fn is_cve(s: &str) -> bool {
    let digits =
        |p: &str, min, max| (min..=max).contains(&p.len()) && p.bytes().all(|c| c.is_ascii_digit());
    s.strip_prefix("CVE-")
        .and_then(|r| r.split_once('-'))
        .is_some_and(|(y, n)| digits(y, 4, 4) && digits(n, 4, 19))
}

/// Название как набор слов: регистр, знаки и экранирование CPE не важны (`+` значим: notepad++).
pub(crate) fn words(s: &str) -> String {
    s.to_lowercase()
        .replace('\\', "")
        .split(|c: char| !c.is_alphanumeric() && c != '+')
        .filter(|w| !w.is_empty())
        .collect::<Vec<_>>()
        .join(" ")
}

/// Файл `known_exploited_vulnerabilities.json`.
pub fn parse_kev(json: &str) -> Result<Feed, String> {
    let (date, records) = kev_records(&mut serde_json::Deserializer::from_str(json))?;
    feed(&date, records)
}

/// Записи CISA KEV и `dateReleased` из любого источника JSON.
pub(crate) fn kev_records<'de, D: Deserializer<'de>>(
    d: D,
) -> Result<(String, Vec<Record>), String> {
    let d = KevDoc::deserialize(d).map_err(|_| bad("CISA KEV"))?;
    let records = d
        .vulnerabilities
        .into_iter()
        .filter(|v| is_cve(&v.cve))
        .map(|v| Record {
            cve: v.cve,
            cpes: vec![Cpe {
                vendor: words(&v.vendor),
                product: words(&v.product),
                version: "*".into(),
                bounds: Default::default(),
                conditional: false,
            }],
        })
        .collect();
    Ok((d.date_released, records))
}

/// Части строки `cpe:2.3:…` по неэкранированным `:`.
fn cpe_parts(s: &str) -> Vec<&str> {
    let (mut out, mut from, mut escaped) = (Vec::new(), 0, false);
    for (i, c) in s.char_indices() {
        if c == ':' && !escaped {
            out.push(&s[from..i]);
            from = i + 1;
        }
        escaped = c == '\\' && !escaped;
    }
    out.push(&s[from..]);
    out
}

/// Только приложения для Windows или без указания платформы; записи под другие платформы пропускаются.
fn cpe(m: NvdMatch, conditional: bool) -> Option<Cpe> {
    let p = cpe_parts(&m.criteria);
    if !m.vulnerable || p.len() != 13 || p[2] != "a" || !matches!(p[10], "*" | "-" | "windows") {
        return None;
    }
    Some(Cpe {
        vendor: words(p[3]),
        product: words(p[4]),
        version: p[5].replace('\\', ""),
        bounds: [
            m.version_start_including,
            m.version_start_excluding,
            m.version_end_including,
            m.version_end_excluding,
        ],
        conditional,
    })
}

/// Файл фида NVD JSON 2.0 (`nvdcve-2.0-*.json`).
pub fn parse_nvd(json: &str) -> Result<Feed, String> {
    let mut records = Vec::new();
    let date = nvd_records(&mut serde_json::Deserializer::from_str(json), |r| {
        records.push(r);
        true
    })?;
    feed(&date, records)
}

/// Отклонённые CVE остаются без критериев: они перекрывают старые.
fn nvd_record(c: NvdCve) -> Option<Record> {
    if !is_cve(&c.id) {
        return None;
    }
    let and = |o: &Option<String>| o.as_deref() == Some("AND");
    let mut cpes = Vec::new();
    if c.status != "Rejected" {
        for config in c.configurations.into_iter().filter(|c| !c.negate) {
            let outer = and(&config.operator);
            for node in config.nodes.into_iter().filter(|n| !n.negate) {
                let conditional = outer || and(&node.operator);
                cpes.extend(node.matches.into_iter().filter_map(|m| cpe(m, conditional)));
            }
        }
    }
    Some(Record { cve: c.id, cpes })
}

/// Записи фида NVD по одной (файл года — сотни мегабайт, целиком в памяти он не держится) и `timestamp`. `sink`
/// вернул `false` — разбор прерван с ошибкой.
pub(crate) fn nvd_records<'de, D: Deserializer<'de>>(
    d: D,
    sink: impl FnMut(Record) -> bool,
) -> Result<String, String> {
    d.deserialize_map(Doc(sink)).map_err(|_| bad("NVD"))
}

struct Doc<F>(F);

impl<'de, F: FnMut(Record) -> bool> Visitor<'de> for Doc<F> {
    type Value = String;

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("NVD 2.0")
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut m: A) -> Result<String, A::Error> {
        use serde::de::Error;
        let (mut timestamp, mut listed) = (None, false);
        while let Some(key) = m.next_key::<String>()? {
            match key.as_str() {
                "timestamp" if timestamp.is_none() => timestamp = Some(m.next_value()?),
                "vulnerabilities" if !listed => {
                    m.next_value_seed(Items(&mut self.0))?;
                    listed = true;
                }
                "timestamp" | "vulnerabilities" => return Err(A::Error::custom("повтор поля")),
                _ => {
                    m.next_value::<IgnoredAny>()?;
                }
            }
        }
        timestamp
            .filter(|_| listed)
            .ok_or_else(|| A::Error::custom("нет поля"))
    }
}

struct Items<'a, F>(&'a mut F);

impl<'de, F: FnMut(Record) -> bool> DeserializeSeed<'de> for Items<'_, F> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
        d.deserialize_seq(self)
    }
}

impl<'de, F: FnMut(Record) -> bool> Visitor<'de> for Items<'_, F> {
    type Value = ();

    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("vulnerabilities")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut s: A) -> Result<(), A::Error> {
        while let Some(item) = s.next_element::<NvdItem>()? {
            if nvd_record(item.cve).is_some_and(|r| !(self.0)(r)) {
                return Err(serde::de::Error::custom("прервано"));
            }
        }
        Ok(())
    }
}

/// Числовая версия без хвостовых нулей; всё прочее (`23.01-beta`) не сравниваем.
fn version(s: &str) -> Option<Vec<u64>> {
    let mut v = s
        .trim()
        .split('.')
        .map(|p| p.parse().ok())
        .collect::<Option<Vec<u64>>>()?;
    while v.last() == Some(&0) {
        v.pop();
    }
    Some(v)
}

type Compare = fn(&[u64], &[u64]) -> bool;

/// `None` — версию оценить нельзя.
fn affected(v: &[u64], c: &Cpe) -> Option<bool> {
    match c.version.as_str() {
        "*" => {}
        "-" => return None,
        exact => return Some(version(exact)? == v),
    }
    let checks: [Compare; 4] = [|v, b| v >= b, |v, b| v > b, |v, b| v <= b, |v, b| v < b];
    for (bound, ok) in c.bounds.iter().zip(checks) {
        if let Some(b) = bound {
            if !ok(v, &version(b)?) {
                return Some(false);
            }
        }
    }
    Some(true)
}

/// Название программы из реестра без пояснений в скобках, разрядности и номера версии.
// ponytail: сравнение названий целиком, без словаря псевдонимов и CPE-словаря NVD; пропуски возможны — добавить
// таблицу псевдонимов, когда появятся реальные примеры пропусков.
pub(crate) fn program_key(name: &str, ver: Option<&str>) -> String {
    let (mut plain, mut depth) = (String::new(), 0u32);
    for c in name.chars() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.saturating_sub(1),
            _ if depth == 0 => plain.push(c),
            _ => {}
        }
    }
    let noise = |w: &&str| {
        let l = w.to_lowercase();
        let dotted = l.trim_start_matches('v');
        matches!(
            l.as_str(),
            "x64" | "x86" | "amd64" | "64-bit" | "32-bit" | "-"
        ) || Some(*w) == ver
            || (dotted.contains('.') && dotted.chars().all(|c| c.is_ascii_digit() || c == '.'))
    };
    words(
        &plain
            .split_whitespace()
            .filter(|w| !noise(w))
            .collect::<Vec<_>>()
            .join(" "),
    )
}

struct Program<'a> {
    name: &'a str,
    version: Option<&'a str>,
    publisher: String,
}

/// Совпадает ли название, и подтверждён ли производитель. `None` — не та программа.
fn vendor_confirmed(key: &str, publisher: &str, c: &Cpe) -> Option<bool> {
    let full = key
        .strip_prefix(c.vendor.as_str())
        .and_then(|r| r.strip_prefix(' '))
        == Some(c.product.as_str());
    if full {
        return Some(true);
    }
    if key != c.product {
        return None;
    }
    let first = c.vendor.split(' ').next();
    let confirmed = c.vendor == c.product || publisher.split(' ').any(|w| Some(w) == first);
    (confirmed || key.len() >= MIN_BARE_PRODUCT).then_some(confirmed)
}

/// Найти программы, которых касается запись `cpes`: по названию продукта и «производитель + продукт».
fn candidates<'a>(
    index: &'a HashMap<String, Vec<usize>>,
    c: &Cpe,
) -> impl Iterator<Item = usize> + 'a {
    let full = format!("{} {}", c.vendor, c.product);
    [index.get(&c.product), index.get(&full)]
        .into_iter()
        .flatten()
        .flatten()
        .copied()
}

fn usable(f: &Feed, now: u64) -> bool {
    f.secs <= now + FUTURE_SLACK_SECS && now.saturating_sub(f.secs) <= TTL_SECS
}

/// Состояние источника: по действующим файлам, иначе по самому свежему из устаревших. Любой неиспользованный файл
/// рядом с действующим — `partial`.
fn source(id: ThreatSourceId, feeds: &[&Feed], now: u64) -> Result<ThreatSource, Error> {
    let fresh = feeds
        .iter()
        .filter(|f| usable(f, now))
        .max_by_key(|f| f.secs);
    let dated = feeds
        .iter()
        .filter(|f| !f.as_of.is_empty())
        .max_by_key(|f| f.secs);
    let skipped = feeds.iter().any(|f| !usable(f, now));
    let (state, f) = match (fresh, dated) {
        (Some(f), _) if skipped => (ThreatSourceState::Partial, Some(f)),
        (Some(f), _) => (ThreatSourceState::Fresh, Some(f)),
        (None, Some(f)) => (ThreatSourceState::Expired, Some(f)),
        (None, None) => (ThreatSourceState::Unavailable, None),
    };
    ThreatSource::new(id, state, f.map(|f| f.as_of.clone()))
}

struct Hit<'a> {
    source: ThreatSourceId,
    as_of: &'a str,
    confidence: Confidence,
    exploited: bool,
}

fn rank(c: Confidence) -> u8 {
    match c {
        Confidence::Low => 0,
        Confidence::Medium => 1,
        Confidence::High => 2,
    }
}

/// Сопоставляет программы (скрытые служебные записи пропускаются) с действующими снимками.
pub fn check(
    programs: &[InstalledProgram],
    kev: Option<&Feed>,
    nvd: &[Feed],
    now: u64,
) -> Result<VulnerabilityCheck, Error> {
    let mut index: HashMap<String, Vec<usize>> = HashMap::new();
    let mut list = Vec::new();
    for p in programs.iter().filter(|p| p.hidden().is_none()) {
        index
            .entry(program_key(p.name(), p.version()))
            .or_default()
            .push(list.len());
        list.push(Program {
            name: p.name(),
            version: p.version(),
            publisher: words(p.publisher().unwrap_or("")),
        });
    }

    // Одна CVE в нескольких файлах (год и `modified`): действует самый новый снимок.
    let mut latest: BTreeMap<&str, (&Feed, &Record)> = BTreeMap::new();
    for f in nvd.iter().filter(|f| usable(f, now)) {
        for r in &f.records {
            let e = latest.entry(&r.cve).or_insert((f, r));
            if f.content > e.0.content {
                *e = (f, r);
            }
        }
    }

    let mut hits: BTreeMap<(usize, &str), Hit> = BTreeMap::new();
    // (программа, CVE): NVD оценил версию и не нашёл её уязвимой — KEV по одному названию это не перекрывает.
    let mut cleared: BTreeMap<(usize, &str), bool> = BTreeMap::new();
    for (&cve, &(f, r)) in &latest {
        for c in &r.cpes {
            for i in candidates(&index, c) {
                let p = &list[i];
                let key = program_key(p.name, p.version);
                let Some(confirmed) = vendor_confirmed(&key, &p.publisher, c) else {
                    continue;
                };
                let state = p.version.and_then(version).and_then(|v| affected(&v, c));
                *cleared.entry((i, cve)).or_insert(true) &= state == Some(false);
                if state != Some(true) {
                    continue;
                }
                let confidence = if confirmed && !c.conditional {
                    Confidence::High
                } else {
                    Confidence::Medium
                };
                let hit = hits.entry((i, cve)).or_insert(Hit {
                    source: ThreatSourceId::Nvd,
                    as_of: &f.as_of,
                    confidence,
                    exploited: false,
                });
                if rank(confidence) > rank(hit.confidence) {
                    hit.confidence = confidence;
                }
            }
        }
    }

    if let Some(f) = kev.filter(|f| usable(f, now)) {
        for r in &f.records {
            // Уже найденное по NVD помечается эксплуатируемым по идентификатору, без сравнения названий.
            for (_, h) in hits.iter_mut().filter(|((_, cve), _)| *cve == r.cve) {
                h.exploited = true;
            }
            for c in &r.cpes {
                for i in candidates(&index, c) {
                    let p = &list[i];
                    let key = program_key(p.name, p.version);
                    if vendor_confirmed(&key, &p.publisher, c) != Some(true)
                        || cleared.get(&(i, r.cve.as_str())) == Some(&true)
                    {
                        continue;
                    }
                    hits.entry((i, &r.cve)).or_insert(Hit {
                        source: ThreatSourceId::CisaKev,
                        as_of: &f.as_of,
                        confidence: Confidence::Low,
                        exploited: true,
                    });
                }
            }
        }
    }

    let mut hits: Vec<_> = hits.into_iter().collect();
    hits.sort_by_key(|(_, h)| std::cmp::Reverse((h.exploited, rank(h.confidence))));
    let omitted = hits.len().saturating_sub(MAX_ITEMS) as u32;
    let items = hits
        .into_iter()
        .take(MAX_ITEMS)
        .map(|((i, cve), h)| {
            VulnerabilityMatch::new(
                cve.to_owned(),
                list[i].name.to_owned(),
                list[i].version.map(str::to_owned),
                h.source,
                h.as_of.to_owned(),
                h.confidence,
                h.exploited,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let kev_feeds: Vec<&Feed> = kev.into_iter().collect();
    VulnerabilityCheck::new(
        vec![
            source(ThreatSourceId::CisaKev, &kev_feeds, now)?,
            source(ThreatSourceId::Nvd, &nvd.iter().collect::<Vec<_>>(), now)?,
        ],
        items,
        omitted,
    )
}

/// Кладёт результат в отчёт. Баллы не меняются (оценка — состояние защиты Windows), но с совпадениями статус не «ок».
pub fn attach(r: &ScanReport, check: VulnerabilityCheck) -> Result<ScanReport, Error> {
    let status = match r.status() {
        ReportStatus::Ok if !check.items().is_empty() => ReportStatus::Attention,
        s => s,
    };
    ScanReport::new(
        r.schema_version(),
        r.report_id().to_owned(),
        r.generated_at().to_owned(),
        r.score(),
        status,
        r.events().to_vec(),
        r.checked_components().to_vec(),
        r.incomplete_components().to_vec(),
        r.incomplete_reasons().to_vec(),
        r.findings().to_vec(),
        r.infection_assessment(),
        Some(check),
        r.truncated(),
        r.defender_summary().cloned(),
        r.other_account_data(),
    )
}
