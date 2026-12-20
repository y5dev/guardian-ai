//! Локальный журнал службы: одна строка на событие жизненного цикла. Только фиксированные сообщения —
//! ни путей пользователя, ни содержимого файлов, ни данных о системе в журнал не попадает.

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

/// Предел размера файла; при превышении текущий журнал уходит в `.old` (один предыдущий файл).
const MAX_BYTES: u64 = 1024 * 1024;

pub struct Log {
    path: PathBuf,
}

impl Log {
    pub fn new(dir: &Path) -> Self {
        let _ = fs::create_dir_all(dir);
        Log {
            path: dir.join("agent.log"),
        }
    }

    /// Пишет строку `<unix-секунды> <сообщение>`. Сбой записи журнала не должен ронять службу.
    pub fn line(&self, msg: &str) {
        if fs::metadata(&self.path).is_ok_and(|m| m.len() > MAX_BYTES) {
            let _ = fs::rename(&self.path, self.path.with_extension("log.old"));
        }
        let secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        if let Ok(mut f) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
        {
            let _ = writeln!(f, "{secs} {msg}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn appends_and_rotates() {
        let dir = std::env::temp_dir().join(format!("guardian-log-test-{}", std::process::id()));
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
}
