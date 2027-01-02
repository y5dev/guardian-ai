//! Локальный журнал службы: одна строка на событие жизненного цикла. Только фиксированные сообщения —
//! ни путей пользователя, ни содержимого файлов, ни данных о системе, ни текста ошибок ОС в журнал не попадает:
//! `line` принимает только `&'static str`, а ошибка пишется числовым кодом (`line_code`).
// data-inventory: DI-015 (docs/DATA_INVENTORY.md)
//!
//! Служба каталог журнала не создаёт (его создаёт установщик с защищённым ACL). Нет каталога — пишем в Event Log.
//! Файл не трогаем, если это ссылка (reparse point/symlink) или у него больше одной жёсткой ссылки.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Предел размера файла; при превышении текущий журнал уходит в `.old` (один предыдущий файл).
const MAX_BYTES: u64 = 1024 * 1024;

pub struct Log {
    path: PathBuf,
}

/// Общий доступ по умолчанию (чтение, запись, удаление): журнал пишут, пока его читают, и переименовывают при ротации.
pub(crate) const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;

/// Открывает файл, не следуя ссылкам; `Some` — только если это обычный файл с одной жёсткой ссылкой.
/// Пока файл открыт на чтение, изменить и удалить его нельзя (`FILE_SHARE_READ`).
pub(crate) fn open_checked(path: &Path, create: bool) -> Option<File> {
    open_shared(path, create, if create { SHARE_ALL } else { 0x1 })
}

/// [`open_checked`] с заданным общим доступом (действует только на Windows).
pub(crate) fn open_shared(path: &Path, create: bool, share: u32) -> Option<File> {
    let mut o = OpenOptions::new();
    if create {
        o.append(true).create(true);
    } else {
        o.read(true);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.share_mode(share).custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    // ponytail: на Unix (только тесты, продукт — Windows) проверка ссылки не атомарна с open.
    #[cfg(unix)]
    let _ = share;
    #[cfg(unix)]
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return None;
    }
    let f = o.open(path).ok()?;
    is_plain_file(&f).then_some(f)
}

#[cfg(windows)]
pub(crate) fn is_plain_file(f: &File) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_DIRECTORY,
        FILE_ATTRIBUTE_REPARSE_POINT,
    };
    let mut i: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
    let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut i) };
    let other = FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY;
    ok != 0 && i.dwFileAttributes & other == 0 && i.nNumberOfLinks == 1
}

#[cfg(unix)]
pub(crate) fn is_plain_file(f: &File) -> bool {
    use std::os::unix::fs::MetadataExt;
    f.metadata().is_ok_and(|m| m.is_file() && m.nlink() == 1)
}

/// Путь безопасен, если его нет вовсе или это обычный файл с одной ссылкой.
pub(crate) fn is_safe(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Err(_) => true,
        Ok(_) => open_shared(path, false, SHARE_ALL).is_some(),
    }
}

#[cfg(windows)]
fn event_log(msg: &str) {
    use windows_sys::Win32::System::EventLog::{
        DeregisterEventSource, RegisterEventSourceW, ReportEventW, EVENTLOG_INFORMATION_TYPE,
    };
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let (src, text) = (wide("GuardianAI"), wide(msg));
    unsafe {
        let h = RegisterEventSourceW(std::ptr::null(), src.as_ptr());
        if !h.is_null() {
            let strings = [text.as_ptr()];
            ReportEventW(
                h,
                EVENTLOG_INFORMATION_TYPE,
                0,
                0,
                std::ptr::null_mut(),
                1,
                0,
                strings.as_ptr(),
                std::ptr::null(),
            );
            DeregisterEventSource(h);
        }
    }
}

#[cfg(not(windows))]
fn event_log(_msg: &str) {}

impl Log {
    pub fn new(dir: &Path) -> Self {
        Log {
            path: dir.join("agent.log"),
        }
    }

    /// Пишет строку `<unix-секунды> <сообщение>`. Сбой записи журнала не должен ронять службу.
    pub fn line(&self, msg: &'static str) {
        self.write(msg)
    }

    /// Фиксированное сообщение и числовой код ошибки (Win32/HRESULT) — без текста ошибки ОС (DI-015).
    pub fn line_code(&self, msg: &'static str, code: i32) {
        self.write(&format!("{msg} (code {code})"))
    }

    fn write(&self, msg: &str) {
        let dir_ok = self.path.parent().is_some_and(Path::is_dir);
        if !dir_ok {
            return event_log(msg);
        }
        let old = self.path.with_extension("log.old");
        if fs::metadata(&self.path).is_ok_and(|m| m.len() > MAX_BYTES)
            && is_safe(&self.path)
            && is_safe(&old)
        {
            let _ = fs::rename(&self.path, &old);
        }
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Some(mut f) = open_checked(&self.path, true) {
            let _ = writeln!(f, "{secs} {msg}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guardian-log-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn appends_and_rotates() {
        let dir = tmp("rot");
        let log = Log::new(&dir);
        log.line("start");
        log.line("stop");
        let text = fs::read_to_string(dir.join("agent.log")).unwrap();
        assert_eq!(text.lines().count(), 2);
        assert!(text.lines().next().unwrap().ends_with(" start"));

        fs::write(dir.join("agent.log"), vec![b'x'; (MAX_BYTES + 1) as usize]).unwrap();
        log.line("after-rotate");
        assert!(dir.join("agent.log.old").exists());
        let text = fs::read_to_string(dir.join("agent.log")).unwrap();
        assert_eq!(text.lines().count(), 1);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn does_not_create_missing_dir() {
        let dir = std::env::temp_dir().join(format!("guardian-log-missing-{}", std::process::id()));
        Log::new(&dir).line("x");
        assert!(!dir.exists());
    }

    /// Папка данных неизвестна (`service::log_dir` — пустой путь): файла в текущем каталоге не появляется.
    #[test]
    fn empty_dir_does_not_mean_current_dir() {
        Log::new(Path::new("")).line("x");
        assert!(!Path::new("agent.log").exists());
    }

    /// Каталог отсекает сама проверка, а не то, что без `BACKUP_SEMANTICS` его не открыть.
    #[test]
    fn directory_is_not_a_plain_file() {
        let dir = tmp("dir");
        let mut o = OpenOptions::new();
        o.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            o.custom_flags(0x0200_0000); // FILE_FLAG_BACKUP_SEMANTICS
        }
        assert!(!is_plain_file(&o.open(&dir).unwrap()));
        assert!(open_checked(&dir, false).is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[cfg(windows)]
    #[test]
    fn file_cannot_change_while_it_is_read() {
        let dir = tmp("share");
        let p = dir.join("data.json");
        fs::write(&p, "x").unwrap();
        let f = open_checked(&p, false).unwrap();
        assert!(OpenOptions::new().write(true).open(&p).is_err());
        assert!(fs::remove_file(&p).is_err());
        drop(f);
        fs::write(&p, "y").unwrap();
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_hardlinked_log() {
        let dir = tmp("hl");
        let victim = dir.join("victim.txt");
        fs::write(&victim, "keep").unwrap();
        fs::hard_link(&victim, dir.join("agent.log")).unwrap();
        Log::new(&dir).line("evil");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn refuses_symlinked_log_and_old() {
        let dir = tmp("sl");
        let victim = dir.join("victim.txt");
        fs::write(&victim, "keep").unwrap();
        #[cfg(windows)]
        let r = std::os::windows::fs::symlink_file(&victim, dir.join("agent.log"));
        #[cfg(unix)]
        let r = std::os::unix::fs::symlink(&victim, dir.join("agent.log"));
        if r.is_err() {
            return; // на Windows без права SeCreateSymbolicLink ссылку не создать — hardlink-тест покрывает проверку
        }
        Log::new(&dir).line("evil");
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");

        // .old — ссылка: ротация не должна выполняться, большой журнал остаётся на месте.
        let dir2 = tmp("sl2");
        fs::write(dir2.join("agent.log"), vec![b'x'; (MAX_BYTES + 1) as usize]).unwrap();
        fs::write(dir2.join("victim2"), "keep").unwrap();
        #[cfg(windows)]
        let _ =
            std::os::windows::fs::symlink_file(dir2.join("victim2"), dir2.join("agent.log.old"));
        #[cfg(unix)]
        let _ = std::os::unix::fs::symlink(dir2.join("victim2"), dir2.join("agent.log.old"));
        Log::new(&dir2).line("x");
        assert_eq!(fs::read_to_string(dir2.join("victim2")).unwrap(), "keep");
        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&dir2);
    }
}
