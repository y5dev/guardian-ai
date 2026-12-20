#![forbid(unsafe_code)]
//! Сборщик: SHA-256 и подпись Authenticode исполняемых файлов (образы процессов, автозапуск, программы).
//! Только чтение: файл открывается на чтение с `FILE_SHARE_READ|WRITE|DELETE` (занятые и запущенные файлы читаются,
//! чужие операции не блокируются), хешируется потоково с лимитами размера и времени; содержимое не сохраняется.
//! Отсутствие подписи и «неизвестный» хеш сами по себе не признак вредоносности — это входные данные для правил.
//!
//! Сбой — это отдельный статус (`Failed`/`HashStatus::*`), а не «не подписан»: иначе недоступный файл выглядел бы
//! неподписанным. Издатель — недоверенный текст из сертификата: обрезается и проходит проверку схемы
//! (`Subject`/`SafeText`); на вердикт влияет только статус подписи. Пути и имена пользователя в журнал не пишутся.
//!
//! Сборщик не подключён к хранилищу, IPC и модели: пути приходят уже обезличенными только после нормализатора
//! T-0062 (#78); до него вызывающий код хранит результат лишь в памяти.
// data-inventory: DI-007 (docs/DATA_INVENTORY.md)

use guardian_shared_types::Subject;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;
use std::time::{Duration, Instant, SystemTime};

const MAX_PUBLISHER_CHARS: usize = 256;

/// Статус подписи. `Failed` — проверить не удалось (файл занят/недоступен, слишком большой, таймаут): это НЕ «не подписан».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    Signed,
    Unsigned,
    /// Подпись есть, но не действительна (файл изменён, просрочена, ненадёжный корень).
    Invalid,
    Failed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashStatus {
    Ok,
    TooLarge,
    TimedOut,
    Failed,
}

/// Ответ платформенной проверки подписи (недоверенный: `publisher` ещё не санитизирован).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigOutcome {
    pub status: SignatureStatus,
    pub publisher: Option<String>,
    /// Подпись каталожная (так подписаны системные файлы Windows), а не встроенная.
    pub catalog: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileTrust {
    /// SHA-256 в hex (нижний регистр); `Some` только при `hash == Ok`.
    pub sha256: Option<String>,
    pub hash: HashStatus,
    pub signature: SignatureStatus,
    /// Издатель (имя подписанта), санитизирован; только при `Signed`.
    pub publisher: Option<String>,
    pub catalog_signed: bool,
}

impl FileTrust {
    fn failed(hash: HashStatus) -> Self {
        Self {
            sha256: None,
            hash,
            signature: SignatureStatus::Failed,
            publisher: None,
            catalog_signed: false,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_bytes: u64,
    pub max_time: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        // Образы процессов редко больше сотен МБ; больше — «не удалось», а не зависание цикла сбора.
        Self {
            max_bytes: 256 * 1024 * 1024,
            max_time: Duration::from_secs(15),
        }
    }
}

const MAX_CACHE_ENTRIES: usize = 8192;
const CACHE_TTL: Duration = Duration::from_secs(24 * 3600);

struct Entry {
    len: u64,
    modified: Option<SystemTime>,
    at: Instant,
    value: FileTrust,
}

/// Кэш по пути (без учёта регистра) и версии файла (размер + время изменения). Только в памяти.
// ponytail: время изменения подделывается тем, кто уже может писать в файл; это кэш производительности, не граница
// доверия. Усилить (FileId + ChangeTime / USN), когда результат начнёт влиять на автоматические решения.
/// Сбои не кэшируются (файл мог быть временно занят); успешные записи живут сутки (срок сертификата истекает).
#[derive(Default)]
pub struct TrustCache(HashMap<String, Entry>);

/// Проверка подписи платформой: открытый файл + путь (путь нужен только Windows API).
pub type Verifier<'a> = &'a dyn Fn(&File, &Path) -> SigOutcome;

/// Хеш и подпись файла со штатной проверкой Windows.
#[cfg(windows)]
pub fn inspect(path: &Path, cache: &mut TrustCache) -> FileTrust {
    inspect_with(
        path,
        cache,
        &Limits::default(),
        &crate::trust_ffi::verify_file,
    )
}

pub fn inspect_with(
    path: &Path,
    cache: &mut TrustCache,
    limits: &Limits,
    verify: Verifier,
) -> FileTrust {
    // Только локальные диск-пути: UNC, \\.\ (устройства, каналы) и \\?\ не открываем — чтение может зависнуть.
    if !local_drive_path(path) {
        return FileTrust::failed(HashStatus::Failed);
    }
    let Ok(file) = open_shared(path) else {
        return FileTrust::failed(HashStatus::Failed);
    };
    let Ok(meta) = file.metadata() else {
        return FileTrust::failed(HashStatus::Failed);
    };
    // Только обычные файлы: устройства и каналы не открываем для чтения.
    if !meta.is_file() {
        return FileTrust::failed(HashStatus::Failed);
    }
    let key = path.to_string_lossy().to_lowercase();
    let modified = meta.modified().ok();
    if let Some(e) = cache.0.get(&key) {
        if e.len == meta.len()
            && e.modified == modified
            && modified.is_some()
            && e.at.elapsed() < CACHE_TTL
        {
            return e.value.clone();
        }
    }
    let value = compute(&file, path, meta.len(), limits, verify);
    // Файл менялся во время хеширования/проверки (общий доступ на запись разрешён намеренно) — хеш и подпись могли
    // относиться к разным версиям: результат не отдаём и не кэшируем.
    let same = file
        .metadata()
        .is_ok_and(|m| m.len() == meta.len() && m.modified().ok() == modified);
    if !same {
        return FileTrust::failed(HashStatus::Failed);
    }
    if value.hash == HashStatus::Ok
        && value.signature != SignatureStatus::Failed
        && modified.is_some()
    {
        if cache.0.len() >= MAX_CACHE_ENTRIES {
            cache.0.clear(); // ponytail: сброс целиком вместо LRU; добавить вытеснение, если сброс станет частым
        }
        cache.0.insert(
            key,
            Entry {
                len: meta.len(),
                modified,
                at: Instant::now(),
                value: value.clone(),
            },
        );
    }
    value
}

#[cfg(windows)]
fn local_drive_path(p: &Path) -> bool {
    let b = p.as_os_str().as_encoded_bytes();
    b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\'
}
#[cfg(not(windows))]
fn local_drive_path(_: &Path) -> bool {
    true
}

fn open_shared(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // FILE_SHARE_READ|WRITE|DELETE; FILE_FLAG_SEQUENTIAL_SCAN.
        o.share_mode(0x1 | 0x2 | 0x4).custom_flags(0x0800_0000);
    }
    o.open(path)
}

fn compute(file: &File, path: &Path, len: u64, limits: &Limits, verify: Verifier) -> FileTrust {
    if len > limits.max_bytes {
        return FileTrust::failed(HashStatus::TooLarge);
    }
    let sha256 = match hash_stream(file, limits) {
        Ok(h) => h,
        Err(s) => return FileTrust::failed(s),
    };
    // Тот же дескриптор для подписи; позицию вернуть в начало.
    let mut f = file;
    if f.seek(SeekFrom::Start(0)).is_err() {
        return FileTrust::failed(HashStatus::Failed);
    }
    let sig = verify(file, path);
    let publisher = (sig.status == SignatureStatus::Signed)
        .then(|| sig.publisher.as_deref().and_then(clean_publisher))
        .flatten();
    FileTrust {
        sha256: Some(sha256),
        hash: HashStatus::Ok,
        signature: sig.status,
        publisher,
        catalog_signed: sig.catalog,
    }
}

// ponytail: таймаут проверяется между чтениями; зависшее блокирующее чтение он не прервёт — вызывающий код гоняет сборщик
// в рабочем потоке (локальные диск-пути уже отсечены выше), CancelSynchronousIo — если появятся жалобы.
fn hash_stream(mut file: &File, limits: &Limits) -> Result<String, HashStatus> {
    let start = Instant::now();
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|_| HashStatus::Failed)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limits.max_bytes {
            return Err(HashStatus::TooLarge); // файл вырос во время чтения
        }
        if start.elapsed() > limits.max_time {
            return Err(HashStatus::TimedOut);
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().iter().map(|b| format!("{b:02x}")).collect())
}

/// Издатель — недоверенный текст: обрезать и проверить схемой (управляющие/невидимые символы → отбросить).
/// Результат нельзя использовать как subject правил — только как отображаемый атрибут.
pub fn clean_publisher(raw: &str) -> Option<String> {
    let t: String = raw.trim().chars().take(MAX_PUBLISHER_CHARS).collect();
    if t.is_empty() {
        return None;
    }
    Subject::new("x".into(), Some(t.clone()), None)
        .ok()
        .map(|_| t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;
    use std::io::Write;

    fn tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("guardian-sig-{}-{name}", std::process::id()));
        File::create(&p).unwrap().write_all(data).unwrap();
        p
    }

    fn signed(_: &File, _: &Path) -> SigOutcome {
        SigOutcome {
            status: SignatureStatus::Signed,
            publisher: Some("Acme Corp".into()),
            catalog: false,
        }
    }

    #[test]
    fn hashes_and_reports_signature() {
        let p = tmp("abc", b"abc");
        let t = inspect_with(&p, &mut TrustCache::default(), &Limits::default(), &signed);
        assert_eq!(
            t.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::Ok, SignatureStatus::Signed)
        );
        assert_eq!(t.publisher.as_deref(), Some("Acme Corp"));
    }

    #[test]
    fn failures_are_explicit_not_unsigned() {
        let c = &mut TrustCache::default();
        let called = Cell::new(false);
        let v = |f: &File, p: &Path| {
            called.set(true);
            signed(f, p)
        };
        let p = tmp("big", &[0u8; 100]);
        let small = Limits {
            max_bytes: 10,
            ..Limits::default()
        };
        let t = inspect_with(&p, c, &small, &v);
        assert_eq!(
            (t.hash, t.signature, t.sha256),
            (HashStatus::TooLarge, SignatureStatus::Failed, None)
        );
        let slow = Limits {
            max_time: Duration::ZERO,
            ..Limits::default()
        };
        let t = inspect_with(&p, c, &slow, &v);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::TimedOut, SignatureStatus::Failed)
        );
        let t = inspect_with(&p.with_extension("nope"), c, &Limits::default(), &v);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::Failed, SignatureStatus::Failed)
        );
        let t = inspect_with(&std::env::temp_dir(), c, &Limits::default(), &v);
        assert_eq!(t.signature, SignatureStatus::Failed);
        #[cfg(windows)]
        for bad in [
            r"\\.\pipe\x",
            r"\\?\C:\Windows\win.ini",
            r"\\srv\share\a.exe",
            r"relative.exe",
        ] {
            assert_eq!(
                inspect_with(Path::new(bad), c, &Limits::default(), &v).hash,
                HashStatus::Failed,
                "{bad}"
            );
        }
        assert!(
            !called.get(),
            "проверка подписи не вызывается, если хеш не получен"
        );
        assert!(c.0.is_empty(), "сбои не кэшируются");
    }

    #[test]
    fn cache_by_path_and_version() {
        let n = Cell::new(0);
        let v = |f: &File, p: &Path| {
            n.set(n.get() + 1);
            signed(f, p)
        };
        let c = &mut TrustCache::default();
        let p = tmp("cache", b"one");
        let a = inspect_with(&p, c, &Limits::default(), &v);
        inspect_with(&p, c, &Limits::default(), &v);
        assert_eq!(n.get(), 1, "второй вызов из кэша");
        File::create(&p).unwrap().write_all(b"changed!").unwrap();
        let b = inspect_with(&p, c, &Limits::default(), &v);
        assert_eq!(n.get(), 2, "файл изменился — пересчёт");
        assert_ne!(a.sha256, b.sha256);
    }

    #[cfg(windows)]
    #[test]
    fn locked_file_is_readable_when_shared_and_failed_when_exclusive() {
        use std::os::windows::fs::OpenOptionsExt;
        let p = tmp("locked", b"data");
        let c = &mut TrustCache::default();
        let shared = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(7)
            .open(&p)
            .unwrap();
        assert_eq!(
            inspect_with(&p, c, &Limits::default(), &signed).hash,
            HashStatus::Ok
        );
        drop(shared);
        let excl = OpenOptions::new()
            .read(true)
            .write(true)
            .share_mode(0)
            .open(&p)
            .unwrap();
        let t = inspect_with(&p, &mut TrustCache::default(), &Limits::default(), &signed);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::Failed, SignatureStatus::Failed)
        );
        drop(excl);
    }

    #[test]
    fn publisher_is_sanitized() {
        assert_eq!(
            clean_publisher("  Microsoft Windows  ").as_deref(),
            Some("Microsoft Windows")
        );
        assert_eq!(
            clean_publisher("Evil\u{202E}Corp"),
            None,
            "bidi-символы отбрасываются"
        );
        assert_eq!(clean_publisher("a\nb"), None);
        assert_eq!(clean_publisher(""), None);
        assert_eq!(
            clean_publisher(&"я".repeat(1000)).unwrap().chars().count(),
            MAX_PUBLISHER_CHARS
        );
        // Недействительная подпись: издатель не отдаётся.
        let p = tmp("inv", b"x");
        let bad = |_: &File, _: &Path| SigOutcome {
            status: SignatureStatus::Invalid,
            publisher: Some("Acme".into()),
            catalog: false,
        };
        let t = inspect_with(&p, &mut TrustCache::default(), &Limits::default(), &bad);
        assert_eq!((t.signature, t.publisher), (SignatureStatus::Invalid, None));
    }

    /// Реальные бинарники: каталожная подпись системного файла, неподписанный тестовый exe, изменённая копия.
    #[cfg(windows)]
    #[test]
    fn real_windows_binaries() {
        let sys =
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        let c = &mut TrustCache::default();
        let cmd = inspect(&sys.join("cmd.exe"), c);
        assert_eq!(
            (cmd.hash, cmd.signature),
            (HashStatus::Ok, SignatureStatus::Signed),
            "{cmd:?}"
        );
        assert!(
            cmd.publisher
                .as_deref()
                .is_some_and(|p| p.contains("Microsoft")),
            "{cmd:?}"
        );
        assert!(cmd.catalog_signed);

        let me = inspect(&std::env::current_exe().unwrap(), c);
        assert_eq!(
            (me.hash, me.signature, me.publisher),
            (HashStatus::Ok, SignatureStatus::Unsigned, None)
        );

        // Копия cmd.exe с изменённым байтом: хеш не в каталоге и нет встроенной подписи — не «подписан».
        let mut bytes = std::fs::read(sys.join("cmd.exe")).unwrap();
        let i = bytes.len() / 2;
        bytes[i] ^= 0xFF;
        let t = inspect(&tmp("tampered.exe", &bytes), c);
        assert_ne!(t.signature, SignatureStatus::Signed, "{t:?}");
        assert_ne!(t.sha256, cmd.sha256);
    }
}
