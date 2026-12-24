//! Журнал действий (DI-012): `actions.log` в каталоге журналов службы (`%ProgramData%\GuardianAI\logs`). Каталог
//! создаёт установщик: запись — только у SYSTEM, администраторов и службы, у пользователя доступа нет. Пишет
//! помощник исправлений (он идёт с правами администратора), служба только читает для команды `action_log`.
//!
//! Строка — `<время> <действие> <объект> <итог>`: только метка времени и коды из перечней схемы, без путей, имён и
//! текста. Чтение строгое: строка, не прошедшая схему, пропускается. Ссылки и файлы с несколькими жёсткими ссылками
//! не открываются (как у журнала службы).

// data-inventory: DI-012 (docs/DATA_INVENTORY.md)

use crate::log::{is_safe, open_checked};
use guardian_ipc::MAX_LOG;
use guardian_shared_types::ActionRecord;
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const FILE: &str = "actions.log";
/// Предел файла; больше — уходит в `.old` (один предыдущий файл).
const MAX_BYTES: u64 = 256 * 1024;
/// Сколько байт с конца читает служба: с запасом больше `MAX_LOG` самых длинных строк.
const TAIL: u64 = 8 * 1024;
/// Не чаще одного действия за это время (по времени последней записи журнала).
pub const MIN_GAP: Duration = Duration::from_secs(60);

pub fn path(dir: &Path) -> PathBuf {
    dir.join(FILE)
}

fn code<T: serde::Serialize>(v: T) -> Option<String> {
    serde_json::to_value(v).ok()?.as_str().map(str::to_owned)
}

fn from_code<T: serde::de::DeserializeOwned>(s: &str) -> Option<T> {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
}

pub fn line(r: &ActionRecord) -> Option<String> {
    Some(format!(
        "{} {} {} {}",
        r.at(),
        code(r.action_id())?,
        code(r.target())?,
        code(r.outcome())?
    ))
}

pub fn parse(line: &str) -> Option<ActionRecord> {
    let mut it = line.split(' ');
    let (at, a, t, o) = (it.next()?, it.next()?, it.next()?, it.next()?);
    if it.next().is_some() {
        return None;
    }
    ActionRecord::new(from_code(a)?, from_code(t)?, at.to_owned(), from_code(o)?).ok()
}

/// Последние записи (не больше `MAX_LOG`), от старых к новым. Нет файла или он небезопасен — пусто.
pub fn read(dir: &Path) -> Vec<ActionRecord> {
    let Some(mut f) = open_checked(&path(dir), false) else {
        return Vec::new();
    };
    let len = f.metadata().map_or(0, |m| m.len());
    let from = len.saturating_sub(TAIL);
    let mut buf = Vec::new();
    if f.seek(SeekFrom::Start(from)).is_err() || f.take(TAIL).read_to_end(&mut buf).is_err() {
        return Vec::new();
    }
    let text = String::from_utf8_lossy(&buf);
    // С середины файла первая строка может быть обрезана — её не берём.
    let lines = text.lines().skip(usize::from(from > 0));
    let mut out: Vec<ActionRecord> = lines.filter_map(parse).collect();
    out.drain(..out.len().saturating_sub(MAX_LOG));
    out
}

/// Последняя запись была меньше `MIN_GAP` назад. Время в будущем (часы перевели) — не «недавно».
pub fn recent(dir: &Path, now: SystemTime) -> bool {
    fs::metadata(path(dir))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| now.duration_since(t).ok())
        .is_some_and(|d| d < MIN_GAP)
}

/// Открывает журнал на дозапись (с ротацией). `None` — каталога нет или файл небезопасен: помощник тогда ничего
/// не меняет (действие без записи в журнал не выполняется).
pub fn open(dir: &Path) -> Option<Journal> {
    if !dir.is_dir() {
        return None;
    }
    let p = path(dir);
    let old = p.with_extension("log.old");
    if fs::metadata(&p).is_ok_and(|m| m.len() > MAX_BYTES) && is_safe(&p) && is_safe(&old) {
        let _ = fs::rename(&p, &old);
    }
    open_checked(&p, true).map(Journal)
}

/// Чтение журнала для команды `action_log` службы (без WMI и системных вызовов кроме чтения файла).
pub struct Reader(pub PathBuf);

impl guardian_ipc::ActionJournal for Reader {
    fn log(&self) -> Vec<ActionRecord> {
        read(&self.0)
    }
}

pub struct Journal(File);

impl Journal {
    /// Дозаписывает и сбрасывает на диск: ошибка возвращается — необратимое действие без записи не выполняется.
    pub fn write(&mut self, r: &ActionRecord) -> std::io::Result<()> {
        let l = line(r).ok_or(std::io::ErrorKind::InvalidInput)?;
        writeln!(self.0, "{l}")?;
        self.0.sync_data()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::{ActionOutcome, ActionTarget, RecordedAction};

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("guardian-journal-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn rec(at: &str, o: ActionOutcome) -> ActionRecord {
        ActionRecord::new(
            RecordedAction::EnableFirewall,
            ActionTarget::FirewallPublic,
            at.into(),
            o,
        )
        .unwrap()
    }

    #[test]
    fn line_round_trips_and_parsing_is_strict() {
        let r = rec("2026-12-24T10:00:00Z", ActionOutcome::NotEffective);
        let l = line(&r).unwrap();
        assert_eq!(
            l,
            "2026-12-24T10:00:00Z enable_firewall firewall_public not_effective"
        );
        assert_eq!(parse(&l), Some(r));
        for bad in [
            "",
            "2026-12-24T10:00:00Z enable_firewall firewall_public",
            "2026-12-24T10:00:00Z enable_firewall firewall_public done extra",
            "2026-12-24T10:00:00Z disable_firewall firewall_public done",
            "2026-12-24T10:00:00Z enable_firewall C:\\Users\\x done",
            "2026-12-24T10:00:00Z enable_firewall firewall_public unverified",
            "вчера enable_firewall firewall_public done",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn writes_reads_latest_and_skips_garbage() {
        let dir = tmp("rw");
        assert!(read(&dir).is_empty());
        let mut j = open(&dir).unwrap();
        for i in 0..MAX_LOG + 3 {
            j.write(&rec(
                &format!("2026-12-24T10:00:{i:02}Z"),
                ActionOutcome::Done,
            ))
            .unwrap();
        }
        drop(j);
        let mut f = fs::OpenOptions::new()
            .append(true)
            .open(path(&dir))
            .unwrap();
        writeln!(f, "мусор от кого-то").unwrap();
        drop(f);
        let got = read(&dir);
        assert_eq!(got.len(), MAX_LOG);
        assert_eq!(
            got.last().unwrap().at(),
            format!("2026-12-24T10:00:{:02}Z", MAX_LOG + 2)
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn reads_only_the_tail_of_a_big_file() {
        let dir = tmp("tail");
        let mut text = String::new();
        while (text.len() as u64) < TAIL * 3 {
            text.push_str("2026-12-24T09:00:00Z enable_firewall firewall_public done\n");
        }
        text.push_str("2026-12-24T11:00:00Z enable_firewall firewall_public rolled_back\n");
        fs::write(path(&dir), text).unwrap();
        let got = read(&dir);
        assert_eq!(got.len(), MAX_LOG);
        assert_eq!(got.last().unwrap().outcome(), ActionOutcome::RolledBack);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_dir_is_not_created_and_refuses_to_open() {
        let dir =
            std::env::temp_dir().join(format!("guardian-journal-missing-{}", std::process::id()));
        assert!(open(&dir).is_none());
        assert!(!dir.exists());
    }

    #[test]
    fn hardlinked_journal_is_neither_written_nor_read() {
        let dir = tmp("hl");
        let victim = dir.join("victim.txt");
        fs::write(
            &victim,
            "2026-12-24T10:00:00Z enable_firewall firewall_public done\n",
        )
        .unwrap();
        fs::hard_link(&victim, path(&dir)).unwrap();
        assert!(open(&dir).is_none());
        assert!(read(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rate_limit_follows_last_write() {
        let dir = tmp("rate");
        let now = SystemTime::now();
        assert!(!recent(&dir, now));
        open(&dir)
            .unwrap()
            .write(&rec("2026-12-24T10:00:00Z", ActionOutcome::Done))
            .unwrap();
        assert!(recent(&dir, SystemTime::now()));
        assert!(!recent(
            &dir,
            SystemTime::now() + MIN_GAP + Duration::from_secs(1)
        ));
        // Запись «из будущего» (часы перевели назад) не блокирует навсегда.
        assert!(!recent(&dir, now - Duration::from_secs(3600)));
        let _ = fs::remove_dir_all(&dir);
    }
}
