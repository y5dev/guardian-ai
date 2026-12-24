#![forbid(unsafe_code)]
//! Сборщик: SHA-256 и подпись Authenticode исполняемых файлов (образы процессов, автозапуск, программы).
//! Только чтение: файл открывается на чтение с `FILE_SHARE_READ|DELETE` (запущенные и открытые на чтение файлы
//! читаются, удаление не блокируется; запись в файл на время проверки запрещена — хеш и подпись относятся к одной
//! версии), хешируется потоково с лимитами размера и времени; содержимое не сохраняется.
//! Открытие с чтением и проверка подписи (включая каталоги) идут в отдельном потоке, каждый этап под таймаутом: зависший
//! вызов прерывается `CancelSynchronousIo`. Читаются только файлы на локальном фиксированном томе (`GetDriveTypeW` по
//! дескриптору), сетевые и съёмные — пропуск; облачные заглушки (OneDrive и др.) открываются с
//! `FILE_FLAG_OPEN_NO_RECALL` и не читаются, чтобы не скачать содержимое.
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
use std::sync::mpsc::{self, RecvTimeoutError};
use std::time::{Duration, Instant, SystemTime};

#[cfg(windows)]
use crate::trust_ffi::{cancel_io, fixed_drive, fixed_volume};

const MAX_PUBLISHER_CHARS: usize = 256;

/// Статус подписи. `Failed` — проверить не удалось (файл занят/недоступен, слишком большой, таймаут): это НЕ «не подписан».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignatureStatus {
    Signed,
    Unsigned,
    /// Подпись есть, но не действительна (файл изменён, сертификат отозван, просрочен, ненадёжный корень).
    Invalid,
    Failed,
}

/// Проверка отзыва сертификатов цепочки. Сеть не используется: только локальный кэш списков отзыва Windows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Revocation {
    /// `Signed`: цепочка проверена по локальному кэшу, сертификаты не отозваны.
    Checked,
    /// `Signed`, но отзыв не проверен: в кэше нет свежих данных (`CRYPT_E_REVOCATION_OFFLINE`,
    /// `CERT_E_REVOCATION_FAILURE`). В остальном подпись действительна; «проверен» показывать нельзя.
    Unchecked,
    /// Подпись не `Signed` — проверять нечего.
    NotApplicable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HashStatus {
    Ok,
    TooLarge,
    TimedOut,
    /// Содержимое не на локальном фиксированном томе (сетевой, съёмный, привод, канал, облачная заглушка): не читали.
    NotFixedDrive,
    Failed,
}

/// Ответ платформенной проверки подписи (недоверенный: `publisher` ещё не санитизирован).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigOutcome {
    pub status: SignatureStatus,
    pub publisher: Option<String>,
    /// Подпись каталожная (так подписаны системные файлы Windows), а не встроенная.
    pub catalog: bool,
    pub revocation: Revocation,
}

impl SigOutcome {
    /// Издатель и признак отзыва — только у действительной подписи: у недействительной они ничего не доказывают.
    fn sanitized(self) -> Self {
        let signed = self.status == SignatureStatus::Signed;
        Self {
            publisher: signed
                .then(|| self.publisher.as_deref().and_then(clean_publisher))
                .flatten(),
            revocation: if signed {
                self.revocation
            } else {
                Revocation::NotApplicable
            },
            ..self
        }
    }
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
    /// Проверка отзыва; не `NotApplicable` только при `Signed`.
    pub revocation: Revocation,
}

impl FileTrust {
    fn failed(hash: HashStatus) -> Self {
        Self {
            sha256: None,
            hash,
            signature: SignatureStatus::Failed,
            publisher: None,
            catalog_signed: false,
            revocation: Revocation::NotApplicable,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub max_bytes: u64,
    /// На каждый этап: открытие с чтением, затем проверка подписи. По истечении зависший вызов прерывается.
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

/// Кэш результата проверки подписи по SHA-256 содержимого. Хеш считается при каждом вызове: подмена файла с тем же
/// размером и восстановленным временем изменения даёт другой хеш и новую проверку. Путь в ключ не входит, поэтому
/// граница доверия не зависит от ACL каталогов. Только в памяти; сбои не кэшируются (файл мог быть временно занят);
/// записи живут сутки (срок сертификата истекает, списки отзыва обновляются).
#[derive(Default)]
pub struct TrustCache(HashMap<String, (Instant, SigOutcome)>);

/// Проверка подписи платформой: открытый файл + путь (путь нужен только Windows API). Выполняется в отдельном потоке.
pub type Verifier = fn(&File, &Path) -> SigOutcome;

/// Открытый и прочитанный файл: дескриптор (для проверки подписи той же версии), версия и SHA-256.
pub struct Hashed {
    pub file: File,
    pub len: u64,
    pub modified: Option<SystemTime>,
    pub sha256: String,
}

/// Открыть файл и посчитать хеш (`read_file`; в тестах — подмена). Выполняется в отдельном потоке.
pub type Reader = fn(&Path, &Limits) -> Result<Hashed, HashStatus>;

/// Хеш и подпись файла со штатной проверкой Windows.
#[cfg(windows)]
pub fn inspect(path: &Path, cache: &mut TrustCache) -> FileTrust {
    inspect_with(
        path,
        cache,
        &Limits::default(),
        read_file,
        crate::trust_ffi::verify_file,
    )
}

pub fn inspect_with(
    path: &Path,
    cache: &mut TrustCache,
    limits: &Limits,
    read: Reader,
    verify: Verifier,
) -> FileTrust {
    // Только локальные диск-пути: UNC, \\.\ (устройства, каналы) и \\?\ не открываем — чтение может зависнуть.
    if !local_drive_path(path) {
        return FileTrust::failed(HashStatus::Failed);
    }
    let (owned, l) = (path.to_path_buf(), *limits);
    let h = match run_with_timeout(limits.max_time, move || read(&owned, &l)) {
        Ok(Ok(h)) => h,
        Ok(Err(s)) => return FileTrust::failed(s),
        Err(RecvTimeoutError::Timeout) => return FileTrust::failed(HashStatus::TimedOut),
        Err(RecvTimeoutError::Disconnected) => return FileTrust::failed(HashStatus::Failed),
    };
    let Hashed {
        file,
        len,
        modified,
        sha256,
    } = h;
    let cached = cache
        .0
        .get(&sha256)
        .filter(|(at, _)| at.elapsed() < CACHE_TTL)
        .map(|(_, s)| s.clone());
    let sig = match cached {
        Some(s) => s,
        None => {
            let owned = path.to_path_buf();
            // WinVerifyTrust и поиск по каталогам читают файл и базу каталогов — тоже под таймаутом.
            let checked = run_with_timeout(limits.max_time, move || {
                // Тот же дескриптор для подписи; позицию вернуть в начало.
                (&file).seek(SeekFrom::Start(0)).ok()?;
                let s = verify(&file, &owned);
                // Запись в файл на время проверки запрещена режимом открытия; размер и время — страховка.
                let same = file
                    .metadata()
                    .is_ok_and(|m| m.len() == len && m.modified().ok() == modified);
                same.then_some(s)
            });
            let s = match checked {
                Ok(Some(s)) => s.sanitized(),
                Ok(None) => return FileTrust::failed(HashStatus::Failed),
                // Хеш получен, подпись проверить не успели: «не удалось», не кэшируется.
                Err(_) => SigOutcome {
                    status: SignatureStatus::Failed,
                    publisher: None,
                    catalog: false,
                    revocation: Revocation::NotApplicable,
                },
            };
            if s.status != SignatureStatus::Failed {
                if cache.0.len() >= MAX_CACHE_ENTRIES {
                    cache.0.clear(); // ponytail: сброс целиком вместо LRU; добавить вытеснение, если сброс станет частым
                }
                cache.0.insert(sha256.clone(), (Instant::now(), s.clone()));
            }
            s
        }
    };
    FileTrust {
        sha256: Some(sha256),
        hash: HashStatus::Ok,
        signature: sig.status,
        publisher: sig.publisher,
        catalog_signed: sig.catalog,
        revocation: sig.revocation,
    }
}

/// Выполнить `f` в отдельном потоке не дольше `timeout`. По таймауту прерывает синхронный ввод-вывод потока
/// (`CancelSynchronousIo`); вызов может прийтись между операциями — повторяем, пока поток не завершится.
// ponytail: если драйвер не отменяет запрос, поток остаётся висеть (по одному на зависший файл); результат его
// уже никому не нужен. Пул с лимитом зависших потоков — если такое увидим в поле.
pub(crate) fn run_with_timeout<T: Send + 'static>(
    timeout: Duration,
    f: impl FnOnce() -> T + Send + 'static,
) -> Result<T, RecvTimeoutError> {
    let (tx, rx) = mpsc::channel();
    let t = std::thread::Builder::new()
        .name("guardian-trust-read".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .map_err(|_| RecvTimeoutError::Disconnected)?;
    match rx.recv_timeout(timeout) {
        Err(RecvTimeoutError::Timeout) => {
            for _ in 0..20 {
                cancel_io(&t);
                if !matches!(
                    rx.recv_timeout(Duration::from_millis(50)),
                    Err(RecvTimeoutError::Timeout)
                ) {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout)
        }
        r => r,
    }
}

#[cfg(not(windows))]
fn cancel_io<T>(_: &std::thread::JoinHandle<T>) {}
#[cfg(not(windows))]
fn fixed_drive(_: &Path) -> bool {
    true
}
#[cfg(not(windows))]
fn fixed_volume(_: &File) -> bool {
    true
}

/// Данные файла не на диске: облачная заглушка (OneDrive Files On-Demand и другие cloud filter). Чтение такого файла
/// скачало бы содержимое — не читаем. Признак — только `RECALL_ON_*`: их ставит мини-фильтр, а не пользователь.
/// `FILE_ATTRIBUTE_OFFLINE` любой владелец файла ставит сам (`SetFileAttributes`) — по нему не пропускаем, иначе
/// вредоносный файл уходил бы от проверки; такой файл читается с `FILE_FLAG_OPEN_NO_RECALL` и под таймаутом.
#[cfg(windows)]
fn remote_data(attrs: u32) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS, FILE_ATTRIBUTE_RECALL_ON_OPEN,
    };
    attrs & (FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN) != 0
}

/// Атрибуты — из `File::metadata`, то есть `GetFileInformationByHandle` по открытому дескриптору, а не по пути.
#[cfg(windows)]
fn data_not_local(m: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    remote_data(m.file_attributes())
}
#[cfg(not(windows))]
fn data_not_local(_: &std::fs::Metadata) -> bool {
    false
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

/// Штатный `Reader`: проверка тома, открытие, проверка атрибутов, хеш.
pub fn read_file(path: &Path, limits: &Limits) -> Result<Hashed, HashStatus> {
    let start = Instant::now();
    // Сначала по букве (подключённые сетевые и съёмные диски не открываем вовсе), затем по дескриптору — после
    // разворота junction и ссылок решает конечный том.
    if !fixed_drive(path) {
        return Err(HashStatus::NotFixedDrive);
    }
    let file = open_shared(path).map_err(|_| HashStatus::Failed)?;
    if !fixed_volume(&file) {
        return Err(HashStatus::NotFixedDrive);
    }
    let meta = file.metadata().map_err(|_| HashStatus::Failed)?;
    // До первого чтения: заглушка облачного файла не скачивается.
    if data_not_local(&meta) {
        return Err(HashStatus::NotFixedDrive);
    }
    // Только обычные файлы: устройства и каналы не читаем.
    if !meta.is_file() {
        return Err(HashStatus::Failed);
    }
    if meta.len() > limits.max_bytes {
        return Err(HashStatus::TooLarge);
    }
    let sha256 = hash_stream(&file, limits, start)?;
    Ok(Hashed {
        file,
        len: meta.len(),
        modified: meta.modified().ok(),
        sha256,
    })
}

fn open_shared(path: &Path) -> std::io::Result<File> {
    let mut o = OpenOptions::new();
    o.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_FLAG_OPEN_NO_RECALL, FILE_FLAG_SEQUENTIAL_SCAN, FILE_SHARE_DELETE, FILE_SHARE_READ,
        };
        // Без FILE_SHARE_WRITE: файл не меняется между хешем и проверкой подписи. OPEN_NO_RECALL: открытие не
        // вызывает загрузку облачного или выгруженного файла.
        o.share_mode(FILE_SHARE_READ | FILE_SHARE_DELETE)
            .custom_flags(FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_NO_RECALL);
    }
    o.open(path)
}

fn hash_stream(mut file: &File, limits: &Limits, start: Instant) -> Result<String, HashStatus> {
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        if start.elapsed() > limits.max_time {
            return Err(HashStatus::TimedOut);
        }
        let n = file.read(&mut buf).map_err(|_| HashStatus::Failed)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        if total > limits.max_bytes {
            return Err(HashStatus::TooLarge); // файл вырос во время чтения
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
    use std::io::Write;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};

    fn tmp(name: &str, data: &[u8]) -> std::path::PathBuf {
        let p = std::env::temp_dir().join(format!("guardian-sig-{}-{name}", std::process::id()));
        File::create(&p).unwrap().write_all(data).unwrap();
        p
    }

    fn outcome(status: SignatureStatus, revocation: Revocation) -> SigOutcome {
        SigOutcome {
            status,
            publisher: Some("Acme Corp".into()),
            catalog: false,
            revocation,
        }
    }

    fn signed(_: &File, _: &Path) -> SigOutcome {
        outcome(SignatureStatus::Signed, Revocation::Checked)
    }

    fn check(p: &Path, c: &mut TrustCache, l: &Limits, v: Verifier) -> FileTrust {
        inspect_with(p, c, l, read_file, v)
    }

    #[test]
    fn hashes_and_reports_signature() {
        let p = tmp("abc", b"abc");
        let t = check(&p, &mut TrustCache::default(), &Limits::default(), signed);
        assert_eq!(
            t.sha256.as_deref(),
            Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad")
        );
        assert_eq!(
            (t.hash, t.signature, t.revocation),
            (HashStatus::Ok, SignatureStatus::Signed, Revocation::Checked)
        );
        assert_eq!(t.publisher.as_deref(), Some("Acme Corp"));
    }

    #[test]
    fn revocation_unchecked_is_kept_and_not_applicable_otherwise() {
        let p = tmp("rev", b"rev");
        let offline = |_: &File, _: &Path| outcome(SignatureStatus::Signed, Revocation::Unchecked);
        let t = check(&p, &mut TrustCache::default(), &Limits::default(), offline);
        assert_eq!(
            (t.signature, t.revocation),
            (SignatureStatus::Signed, Revocation::Unchecked)
        );
        // Отозван → Invalid (классификация кодов — trust_ffi::tests); признак отзыва у не-Signed не отдаётся.
        let revoked = |_: &File, _: &Path| outcome(SignatureStatus::Invalid, Revocation::Unchecked);
        let t = check(&p, &mut TrustCache::default(), &Limits::default(), revoked);
        assert_eq!(
            (t.signature, t.revocation, t.publisher),
            (SignatureStatus::Invalid, Revocation::NotApplicable, None)
        );
    }

    #[test]
    fn failures_are_explicit_not_unsigned() {
        let c = &mut TrustCache::default();
        static CALLED: AtomicBool = AtomicBool::new(false);
        fn v(f: &File, p: &Path) -> SigOutcome {
            CALLED.store(true, SeqCst);
            signed(f, p)
        }
        let p = tmp("big", &[0u8; 100]);
        let small = Limits {
            max_bytes: 10,
            ..Limits::default()
        };
        let t = check(&p, c, &small, v);
        assert_eq!(
            (t.hash, t.signature, t.sha256),
            (HashStatus::TooLarge, SignatureStatus::Failed, None)
        );
        let slow = Limits {
            max_time: Duration::ZERO,
            ..Limits::default()
        };
        let t = check(&p, c, &slow, v);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::TimedOut, SignatureStatus::Failed)
        );
        let t = check(&p.with_extension("nope"), c, &Limits::default(), v);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::Failed, SignatureStatus::Failed)
        );
        let t = check(&std::env::temp_dir(), c, &Limits::default(), v);
        assert_eq!(t.signature, SignatureStatus::Failed);
        #[cfg(windows)]
        for bad in [
            r"\\.\pipe\x",
            r"\\?\C:\Windows\win.ini",
            r"\\srv\share\a.exe",
            r"relative.exe",
        ] {
            assert_eq!(
                check(Path::new(bad), c, &Limits::default(), v).hash,
                HashStatus::Failed,
                "{bad}"
            );
        }
        assert!(
            !CALLED.load(SeqCst),
            "проверка подписи не вызывается, если хеш не получен"
        );
        assert!(c.0.is_empty(), "сбои не кэшируются");
    }

    #[test]
    fn hanging_or_non_fixed_reader_is_cut_off() {
        fn hang(_: &Path, _: &Limits) -> Result<Hashed, HashStatus> {
            std::thread::sleep(Duration::from_secs(3600));
            Err(HashStatus::Failed)
        }
        fn not_fixed(_: &Path, _: &Limits) -> Result<Hashed, HashStatus> {
            Err(HashStatus::NotFixedDrive)
        }
        static CALLED: AtomicBool = AtomicBool::new(false);
        fn v(f: &File, p: &Path) -> SigOutcome {
            CALLED.store(true, SeqCst);
            signed(f, p)
        }
        let p = tmp("hang", b"x");
        let lim = Limits {
            max_time: Duration::from_millis(200),
            ..Limits::default()
        };
        let c = &mut TrustCache::default();
        let t0 = Instant::now();
        let t = inspect_with(&p, c, &lim, hang, v);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::TimedOut, SignatureStatus::Failed)
        );
        assert!(t0.elapsed() < Duration::from_secs(5), "{:?}", t0.elapsed());
        let t = inspect_with(&p, c, &lim, not_fixed, v);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::NotFixedDrive, SignatureStatus::Failed)
        );
        assert!(!CALLED.load(SeqCst) && c.0.is_empty());
    }

    /// Настоящий зависший `ReadFile` (канал без данных) прерывается по таймауту через `CancelSynchronousIo`.
    #[cfg(windows)]
    #[test]
    fn hung_read_is_cancelled() {
        let (mut r, w) = std::io::pipe().unwrap();
        let (tx, rx) = mpsc::channel();
        let t0 = Instant::now();
        let got = run_with_timeout(Duration::from_millis(200), move || {
            let failed = r.read(&mut [0u8; 1]).is_err();
            let _ = tx.send(failed);
        });
        assert_eq!(got, Err(RecvTimeoutError::Timeout));
        assert_eq!(
            rx.recv_timeout(Duration::from_secs(5)),
            Ok(true),
            "чтение прервано с ошибкой, поток завершился"
        );
        assert!(t0.elapsed() < Duration::from_secs(5));
        drop(w);
    }

    #[test]
    fn cache_by_content_hash() {
        static N: AtomicUsize = AtomicUsize::new(0);
        fn v(f: &File, p: &Path) -> SigOutcome {
            N.fetch_add(1, SeqCst);
            signed(f, p)
        }
        let c = &mut TrustCache::default();
        let p = tmp("cache", b"one");
        let a = check(&p, c, &Limits::default(), v);
        check(&p, c, &Limits::default(), v);
        assert_eq!(N.load(SeqCst), 1, "второй вызов из кэша");
        // Та же версия по другому пути — тот же хеш, из кэша; путь в ключ не входит.
        check(&tmp("cache2", b"one"), c, &Limits::default(), v);
        assert_eq!(N.load(SeqCst), 1);
        File::create(&p).unwrap().write_all(b"changed!").unwrap();
        let b = check(&p, c, &Limits::default(), v);
        assert_eq!(N.load(SeqCst), 2, "файл изменился — пересчёт");
        assert_ne!(a.sha256, b.sha256);
    }

    /// Зависшая проверка подписи (каталоги, WinVerifyTrust) прерывается по таймауту: хеш есть, подпись — «не удалось».
    #[test]
    fn hanging_verifier_is_cut_off() {
        // Один `max_time` действует и на чтение с хешем, и на проверку подписи. Короткий предел (200 мс) под нагрузкой
        // параллельных тестов срывал чтение — приходил `TimedOut` по хешу. Предел большой: быстрый путь в него уложится
        // всегда, а отсечение зависшего проверяющего (он спит час) доказывает сам возврат из `check`.
        const LIMIT: Duration = Duration::from_secs(3);
        fn hang(_: &File, _: &Path) -> SigOutcome {
            std::thread::sleep(Duration::from_secs(3600));
            outcome(SignatureStatus::Signed, Revocation::Checked)
        }
        let p = tmp("vhang", b"abc");
        let lim = Limits {
            max_time: LIMIT,
            ..Limits::default()
        };
        let c = &mut TrustCache::default();
        let t0 = Instant::now();
        let t = check(&p, c, &lim, hang);
        assert_eq!(
            (t.hash, t.signature, t.publisher, t.revocation),
            (
                HashStatus::Ok,
                SignatureStatus::Failed,
                None,
                Revocation::NotApplicable
            )
        );
        assert!(t.sha256.is_some());
        assert!(
            t0.elapsed() < Duration::from_secs(600),
            "{:?}",
            t0.elapsed()
        );
        assert!(c.0.is_empty(), "таймаут не кэшируется");
    }

    /// Облачная заглушка (`RECALL_ON_*`, ставит только мини-фильтр) не читается. Настоящую заглушку OneDrive создать на
    /// раннере нельзя — проверяется маска; на настоящей заглушке — лаборатория (#95). `OFFLINE` пользователь ставит
    /// сам: такой файл всё равно читается и проверяется, иначе это был бы способ уйти от проверки.
    #[cfg(windows)]
    #[test]
    fn cloud_placeholder_is_not_read_but_offline_flag_is_no_escape() {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_PINNED, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_OPEN,
        };
        for a in [
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
            FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_OFFLINE,
            FILE_ATTRIBUTE_RECALL_ON_OPEN | FILE_ATTRIBUTE_ARCHIVE,
        ] {
            assert!(remote_data(a), "{a:#x}");
        }
        // Скачанный и закреплённый облачный файл лежит на диске — читается; OFFLINE сам по себе — тоже.
        assert!(!remote_data(FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_PINNED));
        assert!(!remote_data(FILE_ATTRIBUTE_OFFLINE));

        let p = tmp("offline", b"cloud");
        crate::trust_ffi::tests::set_attributes(&p, FILE_ATTRIBUTE_OFFLINE);
        let t = check(&p, &mut TrustCache::default(), &Limits::default(), signed);
        crate::trust_ffi::tests::set_attributes(&p, FILE_ATTRIBUTE_NORMAL);
        assert_eq!(
            (t.hash, t.signature),
            (HashStatus::Ok, SignatureStatus::Signed)
        );
    }

    /// Подмена содержимого с тем же размером и восстановленным временем изменения не отдаёт закэшированный «подписан».
    #[test]
    fn swapped_content_with_restored_mtime_is_rechecked() {
        // «Платформа» подписывает только содержимое `good`.
        let v = |f: &File, _: &Path| {
            let mut data = Vec::new();
            let mut f = f;
            f.read_to_end(&mut data).unwrap();
            if data == b"good" {
                outcome(SignatureStatus::Signed, Revocation::Checked)
            } else {
                outcome(SignatureStatus::Unsigned, Revocation::NotApplicable)
            }
        };
        let c = &mut TrustCache::default();
        let p = tmp("swap", b"good");
        let a = check(&p, c, &Limits::default(), v);
        assert_eq!(a.signature, SignatureStatus::Signed);
        let mtime = std::fs::metadata(&p).unwrap().modified().unwrap();
        let f = OpenOptions::new().write(true).open(&p).unwrap();
        (&f).write_all(b"evil").unwrap();
        f.set_modified(mtime).unwrap();
        drop(f);
        let m = std::fs::metadata(&p).unwrap();
        assert_eq!(
            (m.len(), m.modified().unwrap()),
            (4, mtime),
            "версия по размеру и времени та же"
        );
        let b = check(&p, c, &Limits::default(), v);
        assert_eq!(
            (b.signature, b.publisher),
            (SignatureStatus::Unsigned, None)
        );
        assert_ne!(a.sha256, b.sha256);
    }

    #[cfg(windows)]
    #[test]
    fn open_readers_allowed_writers_and_exclusive_fail() {
        use std::os::windows::fs::OpenOptionsExt;
        let p = tmp("locked", b"data");
        let c = &mut TrustCache::default();
        let reader = OpenOptions::new()
            .read(true)
            .share_mode(7)
            .open(&p)
            .unwrap();
        assert_eq!(
            check(&p, c, &Limits::default(), signed).hash,
            HashStatus::Ok
        );
        drop(reader);
        // Кто-то держит файл открытым на запись: хеш и подпись могли бы относиться к разным версиям — «не удалось».
        for share in [7, 0] {
            let other = OpenOptions::new()
                .read(true)
                .write(true)
                .share_mode(share)
                .open(&p)
                .unwrap();
            let t = check(&p, &mut TrustCache::default(), &Limits::default(), signed);
            assert_eq!(
                (t.hash, t.signature),
                (HashStatus::Failed, SignatureStatus::Failed),
                "share {share}"
            );
            drop(other);
        }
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
        let bad = |_: &File, _: &Path| outcome(SignatureStatus::Invalid, Revocation::NotApplicable);
        let t = check(&p, &mut TrustCache::default(), &Limits::default(), bad);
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
        // Без сети отзыв проверяется только по кэшу: допустимы оба исхода, но не «неприменимо».
        assert_ne!(cmd.revocation, Revocation::NotApplicable, "{cmd:?}");
        assert!(
            cmd.publisher
                .as_deref()
                .is_some_and(|p| p.contains("Microsoft")),
            "{cmd:?}"
        );
        assert!(cmd.catalog_signed);

        let me = inspect(&std::env::current_exe().unwrap(), c);
        assert_eq!(
            (me.hash, me.signature, me.publisher, me.revocation),
            (
                HashStatus::Ok,
                SignatureStatus::Unsigned,
                None,
                Revocation::NotApplicable
            )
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
