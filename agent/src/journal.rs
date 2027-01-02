//! Журнал действий (DI-012): `actions.log` в каталоге журналов службы (`%ProgramData%\GuardianAI\logs`). Каталог
//! создаёт установщик: запись — только у SYSTEM, администраторов и службы, у пользователя доступа нет. Пишет
//! помощник исправлений (он идёт с правами администратора), служба только читает для команды `action_log`.
//! Записи о выключении уведомлений (T-0196) пишет сама служба — в соседний `notifications.log` того же вида: время
//! последней записи помощника ограничивает частоту его действий и меняться от них не должно.
//!
//! Строка — `<время> <действие> <объект> <итог>`: только метка времени и коды из перечней схемы, без путей, имён и
//! текста. Чтение строгое: строка, не прошедшая схему, пропускается. Ссылки и файлы с несколькими жёсткими ссылками
//! не открываются (как у журнала службы).

// data-inventory: DI-012 (docs/DATA_INVENTORY.md)

use crate::log::{is_safe, open_checked, open_shared, SHARE_ALL};
use guardian_ipc::MAX_LOG;
use guardian_shared_types::{ActionRecord, RecordedAction};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

pub const FILE: &str = "actions.log";
/// Записи службы о выключении и включении уведомлений.
pub const NOTIFICATIONS: &str = "notifications.log";
/// Предел файла; больше — уходит в `.old` (один предыдущий файл).
const MAX_BYTES: u64 = 256 * 1024;
#[cfg(windows)]
pub(crate) const GUARD: &str = "actions.lock";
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
    let mut out = tail(&path(dir));
    out.drain(..out.len().saturating_sub(MAX_LOG));
    out
}

/// Записи из последних `TAIL` байт файла.
fn tail(path: &Path) -> Vec<ActionRecord> {
    // Общий доступ на запись: помощник держит журнал открытым всё действие, и чтение не должно мешать ни ему, ни себе.
    let Some(mut f) = open_shared(path, false, SHARE_ALL) else {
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
    lines.filter_map(parse).collect()
}

/// Последняя запись была меньше `MIN_GAP` назад. Время в будущем (часы перевели) — не «недавно».
pub fn recent(dir: &Path, now: SystemTime) -> bool {
    fs::metadata(path(dir))
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| now.duration_since(t).ok())
        .is_some_and(|d| d < MIN_GAP)
}

/// Удерживает каталог на месте, пока открыт журнал. `None` — это не каталог, а ссылка (на Windows — любой reparse
/// point, как `Assert-Trusted` в `install-service.ps1`). Без `FILE_SHARE_DELETE` каталог нельзя переименовать или
/// удалить, а значит и подменить.
#[cfg(windows)]
pub(crate) fn pin(p: &Path) -> Option<File> {
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    let f = fs::OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2) // FILE_SHARE_READ | FILE_SHARE_WRITE
        .custom_flags(0x0200_0000 | 0x0020_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
        .open(p)
        .ok()?;
    let m = f.metadata().ok()?;
    // 0x400 — FILE_ATTRIBUTE_REPARSE_POINT.
    (m.file_attributes() & 0x400 == 0 && m.is_dir()).then_some(f)
}

// ponytail: на Unix (только тесты, продукт — Windows) каталог не удерживается.
#[cfg(unix)]
pub(crate) fn pin(p: &Path) -> Option<File> {
    fs::symlink_metadata(p)
        .ok()?
        .is_dir()
        .then(|| File::open(p).ok())?
}

/// `child` лежит прямо в `parent` — по конечным путям открытых дескрипторов.
#[cfg(windows)]
pub(crate) fn child_of(child: &File, parent: &File) -> bool {
    use crate::update::{final_path, same_path};
    final_path(child)
        .zip(final_path(parent))
        .is_some_and(|(c, d)| c.parent().is_some_and(|p| same_path(p, &d)))
}

/// Держит `GuardianAI` и `logs` настоящими, пока открыт журнал (и `threats` или `updates` — пока помощник пишет согласие). Служебный файл (исчезает при закрытии, никому не
/// открыть и не удалить) делает `logs` непустым — на месте его уже не превратить в junction. Только после этой
/// проверки помощник переименовывает и создаёт файлы журнала. На удаление файл помечается тоже только после неё:
/// до проверки имя может вести в чужой каталог или на чужой файл.
#[cfg(windows)]
pub(crate) fn hold(dir: &Path) -> Option<[File; 3]> {
    use std::os::windows::fs::OpenOptionsExt;
    let (data, logs) = (pin(dir.parent()?)?, pin(dir)?);
    let guard = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .access_mode(0x4000_0000 | 0x0001_0000) // GENERIC_WRITE | DELETE
        .share_mode(0)
        .custom_flags(0x0020_0000) // OPEN_REPARSE_POINT
        .open(dir.join(GUARD))
        .ok()?;
    (child_of(&logs, &data) && child_of(&guard, &logs) && delete_on_close(&guard))
        .then_some([data, logs, guard])
}

/// Пометить открытый файл на удаление: в каталоге он остаётся, пока не закрыт этот дескриптор. Если файл открыт ещё
/// и другим процессом, имя всё равно исчезает сразу (POSIX-семантика).
#[cfg(windows)]
pub(crate) fn delete_on_close(f: &File) -> bool {
    mark_deleted(
        f,
        windows_sys::Win32::Storage::FileSystem::FileDispositionInfoEx,
    )
}

/// `ex` — класс с POSIX-семантикой. Система или файловая система его не поддерживает — прежний `FileDispositionInfo`:
/// имя исчезает, когда файл закроют все. Запасной путь — при любой ошибке: прав и проверок он не обходит.
#[cfg(windows)]
fn mark_deleted(f: &File, ex: i32) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        FileDispositionInfo, SetFileInformationByHandle, FILE_DISPOSITION_FLAG_DELETE,
        FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX,
    };
    let posix = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS,
    };
    let old = FILE_DISPOSITION_INFO { DeleteFile: true };
    let h = f.as_raw_handle() as _;
    // SAFETY: дескриптор открыт, каждая структура и её размер соответствуют своему классу.
    unsafe {
        SetFileInformationByHandle(
            h,
            ex,
            std::ptr::from_ref(&posix).cast(),
            std::mem::size_of_val(&posix) as u32,
        ) != 0
            || SetFileInformationByHandle(
                h,
                FileDispositionInfo,
                std::ptr::from_ref(&old).cast(),
                std::mem::size_of_val(&old) as u32,
            ) != 0
    }
}

#[cfg(unix)]
pub(crate) fn hold(dir: &Path) -> Option<[File; 2]> {
    Some([pin(dir.parent()?)?, pin(dir)?])
}

/// Открывает журнал на дозапись (с ротацией). `None` — каталога нет или файл небезопасен: помощник тогда ничего
/// не меняет (действие без записи в журнал не выполняется). `dir` — `…\GuardianAI\logs`: у службы есть Modify на
/// каталог данных, поэтому ни `logs`, ни `GuardianAI` не должны быть ссылками.
pub fn open(dir: &Path) -> Option<Journal> {
    let held = hold(dir)?;
    open_file(&path(dir)).map(|file| Journal { file, _held: held })
}

fn open_file(p: &Path) -> Option<File> {
    let old = p.with_extension("log.old");
    if fs::metadata(p).is_ok_and(|m| m.len() > MAX_BYTES) && is_safe(p) && is_safe(&old) {
        let _ = fs::rename(p, &old);
    }
    open_checked(p, true)
}

/// Дозаписывает запись службы об уведомлениях и сбрасывает её на диск. Каталоги не удерживаются, в отличие от [`open`]:
/// служба пишет под своей учётной записью, подмена каталога прав ей не добавит.
pub fn append(dir: &Path, r: &ActionRecord) -> std::io::Result<()> {
    // Каталог неизвестен (пустой путь) или удалён: в рабочий каталог процесса не пишем.
    if !dir.is_dir() {
        return Err(std::io::ErrorKind::NotFound.into());
    }
    let mut file = open_file(&dir.join(NOTIFICATIONS)).ok_or(std::io::ErrorKind::InvalidInput)?;
    write_line(&mut file, r)
}

fn write_line(file: &mut File, r: &ActionRecord) -> std::io::Result<()> {
    let l = line(r).ok_or(std::io::ErrorKind::InvalidInput)?;
    writeln!(file, "{l}")?;
    file.sync_data()
}

/// Чтение журнала для команды `action_log` службы (без WMI и системных вызовов кроме чтения файла).
pub struct Reader(pub PathBuf);

impl guardian_ipc::ActionJournal for Reader {
    /// Оба журнала по времени. Записей об уведомлениях — не больше половины: повторами их не вытеснить записи помощника.
    /// Лишние убираются со старых включений: ими нельзя спрятать выключение (предел — `notifications::MAX_OFF`).
    /// Самая новая запись остаётся всегда.
    fn log(&self) -> Vec<ActionRecord> {
        let mut own = tail(&self.0.join(NOTIFICATIONS));
        while own.len() > MAX_LOG / 2 {
            let old = &own[..own.len() - 1];
            let on = |r: &ActionRecord| r.action_id() == RecordedAction::NotificationsOn;
            let extra = old.iter().position(on).unwrap_or(0);
            own.remove(extra);
        }
        let mut all = read(&self.0);
        all.drain(..(all.len() + own.len()).saturating_sub(MAX_LOG));
        all.append(&mut own);
        all.sort_by(|a, b| a.at().cmp(b.at()));
        all
    }
}

pub struct Journal {
    file: File,
    #[cfg(windows)]
    _held: [File; 3],
    #[cfg(unix)]
    _held: [File; 2],
}

impl Journal {
    /// Дозаписывает и сбрасывает на диск: ошибка возвращается — необратимое действие без записи не выполняется.
    pub fn write(&mut self, r: &ActionRecord) -> std::io::Result<()> {
        write_line(&mut self.file, r)
    }
}

#[cfg(test)]
pub(crate) mod tests {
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
        assert_eq!(read(&dir).len(), MAX_LOG, "читается и при открытом журнале");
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

    /// Конечный путь существующего каталога (TEMP бывает в коротком виде 8.3): с ним сверяет `ReportStore::clear`.
    pub(crate) fn exact(p: PathBuf) -> PathBuf {
        #[cfg(windows)]
        return crate::update::final_path(&pin(&p).unwrap()).unwrap();
        #[cfg(unix)]
        fs::canonicalize(p).unwrap()
    }

    /// Ссылка на каталог: на Windows — junction (без прав администратора), на Unix — symlink.
    pub(crate) fn link_dir(target: &Path, link: &Path) {
        #[cfg(unix)]
        std::os::unix::fs::symlink(target, link).unwrap();
        #[cfg(windows)]
        assert!(std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .args([link, target])
            .stdout(std::process::Stdio::null())
            .status()
            .unwrap()
            .success());
    }

    #[test]
    fn linked_logs_or_data_dir_is_refused() {
        for linked in ["GuardianAI", "logs"] {
            let base = tmp(&format!("link-{linked}"));
            let (data, victim) = (base.join("GuardianAI"), base.join("victim"));
            let logs = data.join("logs");
            if linked == "logs" {
                fs::create_dir_all(&data).unwrap();
                fs::create_dir_all(&victim).unwrap();
                link_dir(&victim, &logs);
            } else {
                fs::create_dir_all(victim.join("logs")).unwrap();
                link_dir(&victim, &data);
            }
            assert!(logs.is_dir(), "{linked}: ссылка ведёт в каталог");
            assert!(open(&logs).is_none(), "{linked}");
            assert!(!path(&logs).exists(), "{linked}: в чужой каталог не пишем");
            // Ссылку убираем первой, чтобы удаление не заходило в цель.
            let link = if linked == "logs" { &logs } else { &data };
            let _ = fs::remove_dir(link).or_else(|_| fs::remove_file(link));
            let _ = fs::remove_dir_all(&base);
        }
    }

    #[cfg(windows)]
    #[test]
    fn pinned_dir_cannot_be_swapped() {
        let base = tmp("pin");
        let (logs, moved) = (base.join("logs"), base.join("moved"));
        fs::create_dir_all(&logs).unwrap();
        let held = pin(&logs).unwrap();
        assert!(fs::rename(&logs, &moved).is_err());
        assert!(fs::remove_dir(&logs).is_err());
        drop(held);
        let _ = fs::remove_dir_all(&base);
    }

    #[cfg(windows)]
    #[test]
    fn logs_stays_non_empty_while_journal_is_open() {
        let base = tmp("guard");
        let logs = base.join("logs");
        fs::create_dir_all(&logs).unwrap();
        let j = open(&logs).unwrap();
        let listed = || {
            fs::read_dir(&logs)
                .unwrap()
                .any(|e| e.unwrap().file_name() == GUARD)
        };
        assert!(listed(), "каталог непуст");
        assert!(fs::remove_file(logs.join(GUARD)).is_err());
        assert!(open(&logs).is_none(), "второй писатель не открывает");
        drop(j);
        assert!(!listed());
        let _ = fs::remove_dir_all(&base);
    }

    /// Файл открыт ещё одним дескриптором с разрешённым удалением (антивирус, индексатор). Новый класс убирает имя
    /// при закрытии нашего дескриптора; без его поддержки (несуществующий класс — та же ошибка, что на старой
    /// системе) срабатывает прежний: имя держится, пока файл не закроют все.
    #[cfg(windows)]
    #[test]
    fn deleted_name_disappears_even_if_file_is_open_elsewhere() {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FileDispositionInfoEx;
        for (name, class, stays) in [
            ("posix", FileDispositionInfoEx, false),
            ("old", i32::MAX, true),
        ] {
            let dir = tmp(&format!("delete-{name}"));
            let p = dir.join("x.txt");
            fs::write(&p, "x").unwrap();
            let listed = || fs::read_dir(&dir).unwrap().count() == 1;
            let other = File::open(&p).unwrap(); // по умолчанию с FILE_SHARE_DELETE
            let ours = fs::OpenOptions::new()
                .access_mode(0x0001_0000) // DELETE
                .share_mode(SHARE_ALL)
                .open(&p)
                .unwrap();
            assert!(mark_deleted(&ours, class), "{name}");
            assert!(listed(), "{name}: до закрытия имя на месте");
            drop(ours);
            assert_eq!(listed(), stays, "{name}: наш дескриптор закрыт");
            drop(other);
            assert!(!listed(), "{name}: закрыты все");
            let _ = fs::remove_dir_all(&dir);
        }
    }

    #[test]
    fn plain_data_and_logs_dirs_open() {
        let base = tmp("plain");
        let logs = base.join("GuardianAI").join("logs");
        fs::create_dir_all(&logs).unwrap();
        assert!(open(&logs).is_some());
        assert!(path(&logs).is_file());
        let _ = fs::remove_dir_all(&base);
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
