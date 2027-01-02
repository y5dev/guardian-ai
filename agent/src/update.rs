//! Подкоманда `guardian-agent.exe update` (ADR 0003, PR 3; T-0115): проверить выпуск и запустить его установку.
//!
//! Запускается с правами администратора через окно UAC и **никому не верит**: ни службе (она пишет в `updates`), ни
//! десктопу, ни командной строке, ни переменным среды, ни текущему каталогу, ни HKCU. Верит только вшитым открытым
//! ключам (`update_manifest::RELEASE_KEYS`), вшитому издателю (`PUBLISHER`), своей записи в
//! `HKLM\SOFTWARE\GuardianAI\Update` и хранилищам сертификатов компьютера.
//!
//! Порядок (любой сбой — отказ, установленная версия продолжает работать):
//! 1. **Своё окружение.** DLL — только из System32 (`restrict_dll_search` — первая строка `main`; для зависимостей exe —
//!    `/DEPENDENTLOADFLAG:0x800` и манифест приложения внутри exe, `build.rs`). Параметров нет, кроме самого `update`.
//!    Путь своего образа сверяется по открытому файлу с `%ProgramFiles%\GuardianAI` (папка — `SHGetKnownFolderPath`, не
//!    переменная среды).
//! 2. **Закрытый каталог** `%ProgramFiles%\GuardianAI\staging`: замок `update.lock` без совместного доступа (второй запуск
//!    отказывает), уборка прошлых подкаталогов (не удалось — отказ), новый подкаталог со случайным именем и доступом
//!    «только SYSTEM и администраторы».
//! 3. **Манифест** из `%ProgramData%\GuardianAI\updates` — только обычный файл на локальном диске, без ссылок (конечный
//!    путь сверяется по дескриптору), с пределом размера и времени; проверка — `update_manifest::verify`.
//! 4. **Копия пакета** в закрытый подкаталог, не больше размера из манифеста. Копия переоткрывается на чтение без права
//!    записи и удаления для других; **её** SHA-256 сверяется с манифестом, её же проверяет подпись, разбирает MSI и
//!    наследует `msiexec`. Окна подмены между проверкой и запуском нет.
//! 5. **Издатель** (`verify_publisher`): `WinVerifyTrust` — только «файл не изменён и подписан этим сертификатом»; доверие
//!    проверяется заново — `CertGetCertificateChain` по хранилищам **компьютера** (`HCCE_LOCAL_MACHINE`) и
//!    `CertVerifyCertificateChainPolicy` (Authenticode и метка времени) с флагами-константами `POLICY_FLAGS` и
//!    `REG_POLICY_SETTINGS`, а не из `WintrustGetRegPolicyFlags` (HKCU `...\WinTrust\...\Software Publishing\State`).
//!    Метка времени обязательна. Центр сертификации, выдавший наш сертификат, закреплён отпечатком открытого ключа;
//!    имя издателя сверяется только внутри такой цепочки.
//! 6. **Содержимое MSI**: `UpgradeCode` — наш, `ProductVersion` равен версии манифеста (разбор — после подписей).
//! 7. **Запись** о принятом манифесте в HKLM, затем `msiexec` с постоянной командной строкой, средой, собранной с нуля,
//!    рабочим каталогом System32 и TEMP в закрытом подкаталоге; наследует только замок и копию. Процесс сразу завершается.
//!
//! **Отзыв сертификата — дополнительная мера, не рубеж.** Списки отзыва запрашиваются у центра сертификации (с пределом
//! времени), но атакующий в сети может их не пропустить, а кэш CryptNet лежит в профиле пользователя: старый, честно
//! подписанный центром список «не отозван» подложить можно. Поэтому «узнать не удалось»
//! (`CERT_TRUST_REVOCATION_STATUS_UNKNOWN`, `CERT_TRUST_IS_OFFLINE_REVOCATION`) допускается и пишется в `update.log`;
//! известный отзыв — отказ. Рубежи — подпись манифеста ключом владельца, закреплённый центр и хеш.
// data-inventory: DI-021 (docs/DATA_INVENTORY.md)

use crate::signature::run_with_timeout;
use crate::trust_ffi::fixed_volume;
use crate::update_manifest::{self as manifest, Record, Release, ReleaseKey, Version};
use sha2::{Digest, Sha256};
use std::ffi::{c_void, OsStr, OsString};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::windows::ffi::{OsStrExt, OsStringExt};
use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use windows_sys::core::{GUID, PCSTR, PSTR, PWSTR};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, SetHandleInformation, ERROR_FILE_NOT_FOUND,
    ERROR_SHARING_VIOLATION, FILETIME, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::Cryptography::{
    szOID_COMMON_NAME, szOID_PKIX_KP_CODE_SIGNING, szOID_PKIX_KP_TIMESTAMP_SIGNING,
    BCryptGenRandom, CertFreeCertificateChain, CertGetCertificateChain, CertGetNameStringW,
    CertVerifyCertificateChainPolicy, CryptEncodeObjectEx,
    AUTHENTICODE_EXTRA_CERT_CHAIN_POLICY_PARA, AUTHENTICODE_TS_EXTRA_CERT_CHAIN_POLICY_PARA,
    BCRYPT_USE_SYSTEM_PREFERRED_RNG, CERT_CHAIN_CONTEXT, CERT_CHAIN_PARA,
    CERT_CHAIN_POLICY_AUTHENTICODE, CERT_CHAIN_POLICY_AUTHENTICODE_TS,
    CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS, CERT_CHAIN_POLICY_PARA,
    CERT_CHAIN_POLICY_STATUS, CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT,
    CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT, CERT_CONTEXT, CERT_NAME_ATTR_TYPE,
    CERT_TRUST_IS_OFFLINE_REVOCATION, CERT_TRUST_REVOCATION_STATUS_UNKNOWN, CERT_USAGE_MATCH,
    CTL_USAGE, HCERTCHAINENGINE, USAGE_MATCH_TYPE_AND, X509_ASN_ENCODING, X509_PUBLIC_KEY_INFO,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, CRYPT_PROVIDER_SGNR, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE,
    WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE, WTPF_OFFLINEOKNBU_COM, WTPF_OFFLINEOKNBU_IND, WTPF_OFFLINEOK_COM,
    WTPF_OFFLINEOK_IND,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateDirectoryW, GetFinalPathNameByHandleW, FILE_ATTRIBUTE_REPARSE_POINT,
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_READ_ATTRIBUTES,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, WRITE_DAC,
};
use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
    MsiCloseHandle, MsiDatabaseOpenViewW, MsiOpenDatabaseW, MsiRecordGetStringW, MsiViewExecute,
    MsiViewFetch, MSIDBOPEN_READONLY, MSIHANDLE,
};
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::LibraryLoader::{
    GetModuleFileNameW, SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegCreateKeyExW, RegGetValueW, RegSetKeySecurity, RegSetValueExW, HKEY,
    HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, REG_SZ,
    RRF_RT_REG_SZ, RRF_SUBKEY_WOW6464KEY,
};
use windows_sys::Win32::System::SystemInformation::{
    GetSystemDirectoryW, GetSystemWindowsDirectoryW,
};
use windows_sys::Win32::System::Threading::{
    CreateProcessW, DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
    UpdateProcThreadAttribute, CREATE_UNICODE_ENVIRONMENT, EXTENDED_STARTUPINFO_PRESENT,
    PROCESS_INFORMATION, PROC_THREAD_ATTRIBUTE_HANDLE_LIST, STARTUPINFOEXW,
};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_ProgramData, FOLDERID_ProgramFiles, SHGetKnownFolderPath,
};

/// Ожидаемый издатель MSI: имя (CN) сертификата и отпечатки открытого ключа центра, который его выдал.
#[derive(Clone, Copy, Debug)]
pub struct Publisher<'a> {
    pub name: &'a str,
    /// SHA-256 DER `SubjectPublicKeyInfo` выдавшего центра (их два, пока центр меняет выдающий сертификат).
    pub issuers: &'a [[u8; 32]],
}

/// **ЗАГЛУШКА.** Сертификат подписи кода ещё не выбран (ADR 0003, вопросы 1 и 2): центров нет — отвергается любой
/// пакет. Имя и отпечаток центра вставляет владелец после покупки сертификата; ни сертификата, ни ключа в репо и CI нет.
pub const PUBLISHER: Publisher<'static> = Publisher {
    name: "",
    issuers: &[],
};
const _: () = assert!(
    manifest::pins_allowed(
        PUBLISHER.name.len() + PUBLISHER.issuers.len(),
        env!("CARGO_PKG_VERSION")
    ),
    "PUBLISHER вставлен, а версия крейта 0.0.0 (ADR 0003, «До вставки настоящих ключей и издателя»)"
);

/// `UpgradeCode` из `installer/Package.wxs`.
const UPGRADE_CODE: &str = "{6F1D3A52-8C4E-4B7A-9D21-5E0C7A3B94F8}";

/// Настройки политики Authenticode — **константа**, а не `WintrustGetRegPolicyFlags`: значение `State` в HKCU
/// пишет любой процесс пользователя (`WTPF_IGNOREEXPIRATION`, `WTPF_TRUSTTEST`, `WTPF_IGNOREREVOKATION` и т. п.).
/// Разрешено только одно: отзыв проверить не удалось («offline OK»). Всё остальное — строго.
pub const REG_POLICY_SETTINGS: u32 =
    WTPF_OFFLINEOK_IND | WTPF_OFFLINEOK_COM | WTPF_OFFLINEOKNBU_IND | WTPF_OFFLINEOKNBU_COM;
/// Флаги `CertVerifyCertificateChainPolicy` — константа: пропускается только «отзыв неизвестен».
pub const POLICY_FLAGS: u32 = CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS;
/// Единственная допустимая неопределённость цепочки.
const REVOCATION_UNKNOWN: u32 =
    CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
/// Движок цепочек только с хранилищами компьютера (`HCCE_LOCAL_MACHINE` из wincrypt.h).
const HCCE_LOCAL_MACHINE: HCERTCHAINENGINE = 1 as HCERTCHAINENGINE;
const CHAIN_FLAGS: u32 =
    CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT | CERT_CHAIN_REVOCATION_ACCUMULATIVE_TIMEOUT;
/// Общий предел на запросы отзыва по сети.
const URL_TIMEOUT_MS: u32 = 15_000;
/// Предел на чтение из `updates` и копирование пакета.
const READ_TIMEOUT: Duration = Duration::from_secs(120);
/// Доступ к `staging` и его подкаталогам: только SYSTEM и администраторы, без наследования сверху.
const PRIVATE_SDDL: &str = "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
/// Ключ записи — SYSTEM и администраторы: пишет и читает его только `update`.
const RECORD_SDDL: &str = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;BA)";
pub const RECORD_KEY: &str = r"SOFTWARE\GuardianAI\Update";
const RECORD_VALUE: &str = "Accepted";
const LOCK_NAME: &str = "update.lock";

/// Почему обновление не запущено.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Не из каталога установки, лишние параметры или не удалось ограничить поиск DLL.
    Place,
    /// Идёт другой запуск или `msiexec` ещё держит прошлый пакет.
    Busy,
    /// Закрытый каталог не создан, не проверен или не убран.
    Staging,
    /// Файла в `updates` нет, это ссылка, не обычный файл, не на локальном диске или больше предела.
    Source,
    TimedOut,
    /// Своя запись в HKLM повреждена или не записалась.
    Record,
    Manifest(manifest::Reject),
    /// Размер или SHA-256 копии не совпал с манифестом.
    Package,
    /// `WinVerifyTrust`: файл изменён, не подписан, подпись не разобрать (HRESULT).
    Signature(i32),
    NoTimestamp,
    /// Ошибки цепочки по хранилищам компьютера (биты `CERT_TRUST_*`).
    Chain(u32),
    /// `CertVerifyCertificateChainPolicy` (код ошибки).
    Policy(u32),
    /// Выдавший центр не закреплён.
    Issuer,
    /// Имя издателя не наше.
    Publisher,
    /// `UpgradeCode` или `ProductVersion` не те.
    Msi,
    /// Сбой системного вызова (код ошибки).
    System(u32),
}

fn wide(s: impl AsRef<OsStr>) -> Vec<u16> {
    s.as_ref().encode_wide().chain(Some(0)).collect()
}

fn last_error() -> Refusal {
    // SAFETY: без параметров.
    Refusal::System(unsafe { GetLastError() })
}

/// DLL, загружаемые по имени, — только из System32: ни каталог программы, ни текущий, ни `PATH`. Вызывается первой
/// строкой `main` (и службы тоже).
pub fn restrict_dll_search() -> bool {
    // SAFETY: без указателей.
    unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) != 0 }
}

/// Точка входа `guardian-agent.exe update`: код выхода 0 — установка запущена, 1 — отказ (причина — в stderr и
/// `update.log` закрытого подкаталога).
pub fn main() -> i32 {
    match run() {
        Ok(()) => 0,
        Err(e) => {
            eprintln!("guardian-agent update: отказ: {e:?}");
            1
        }
    }
}

/// Каталоги из системных функций (не из переменных среды).
struct Places {
    install: PathBuf,
    program_files: PathBuf,
    program_data: PathBuf,
    system: PathBuf,
    windows: PathBuf,
}

pub(crate) fn known_folder(id: &GUID) -> Option<PathBuf> {
    let mut p: PWSTR = null_mut();
    // SAFETY: выходной указатель валиден; строку освобождает CoTaskMemFree ниже в любом случае.
    let hr = unsafe { SHGetKnownFolderPath(id, 0, null_mut(), &mut p) };
    let out = (hr == 0 && !p.is_null()).then(|| {
        // SAFETY: функция вернула строку с завершающим нулём.
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        // SAFETY: `len` символов строки до нуля.
        PathBuf::from(OsString::from_wide(unsafe {
            std::slice::from_raw_parts(p, len)
        }))
    });
    // SAFETY: память выделена SHGetKnownFolderPath (или null).
    unsafe { CoTaskMemFree(p as *const c_void) };
    out
}

/// Каталог Windows по данным системы, а не по переменной `SystemRoot`.
pub(crate) fn windows_dir() -> Option<PathBuf> {
    system_path(GetSystemWindowsDirectoryW)
}

/// Возвращает переменным `SystemRoot` и `SystemDrive` этого процесса системные значения. По ним Windows раскрывает и путь
/// известных папок: ProgramData записана в реестре как `%SystemDrive%\ProgramData`. Каталог Windows узнать не удалось —
/// переменные удаляются, и такая папка не найдётся. Вызывать до запуска потоков.
pub fn restore_system_env() {
    let dir = windows_dir();
    let drive = dir.as_ref().and_then(|d| d.to_str()?.get(..2));
    for (name, value) in [
        ("SystemRoot", dir.as_ref().map(|d| d.as_os_str())),
        ("SystemDrive", drive.map(OsStr::new)),
    ] {
        match value {
            Some(v) => std::env::set_var(name, v),
            None => std::env::remove_var(name),
        }
    }
}

fn system_path(f: unsafe extern "system" fn(PWSTR, u32) -> u32) -> Option<PathBuf> {
    let mut buf = vec![0u16; 1024];
    // SAFETY: буфер и его длина валидны.
    let n = unsafe { f(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(OsString::from_wide(&buf[..n])))
}

/// Конечный путь открытого файла (после всех ссылок и junction) в виде `C:\…`. Сетевой путь — `None`.
pub(crate) fn final_path(f: &File) -> Option<PathBuf> {
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: буфер и длина валидны, дескриптор открыт. Флаги 0: FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
    let n = unsafe {
        GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
    } as usize;
    if n == 0 || n >= buf.len() {
        return None;
    }
    let s = String::from_utf16(&buf[..n]).ok()?;
    let local = s.strip_prefix(r"\\?\")?;
    (!local.starts_with(r"UNC\")).then(|| PathBuf::from(local))
}

pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    a.to_string_lossy().to_lowercase() == b.to_string_lossy().to_lowercase()
}

/// Открыть ровно этот объект: без перехода по ссылке на последнем шаге, сама цель — не ссылка, конечный путь по
/// дескриптору совпадает с ожидаемым (значит, и ни один каталог выше не ссылка), локальный фиксированный том, тип —
/// каталог или обычный файл. Иначе `None`.
fn open_exact(path: &Path, opts: &mut OpenOptions, dir: bool) -> Option<File> {
    let flags = FILE_FLAG_OPEN_REPARSE_POINT | if dir { FILE_FLAG_BACKUP_SEMANTICS } else { 0 };
    let f = opts.custom_flags(flags).open(path).ok()?;
    let m = f.metadata().ok()?;
    let ok = m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
        && if dir { m.is_dir() } else { m.is_file() }
        && final_path(&f).is_some_and(|p| same_path(&p, path))
        && fixed_volume(&f);
    ok.then_some(f)
}

fn attributes_only() -> OpenOptions {
    let mut o = OpenOptions::new();
    o.access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
    o
}

fn module_path() -> Option<PathBuf> {
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: буфер и длина валидны; модуль null — собственный exe.
    let n = unsafe { GetModuleFileNameW(null_mut(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    (n > 0 && n < buf.len()).then(|| PathBuf::from(OsString::from_wide(&buf[..n])))
}

/// Шаг 1: параметров нет, свой образ — `%ProgramFiles%\GuardianAI\guardian-agent.exe` (по дескрипторам).
fn places() -> Result<Places, Refusal> {
    if !restrict_dll_search() || std::env::args_os().count() != 2 {
        return Err(Refusal::Place);
    }
    let program_files = known_folder(&FOLDERID_ProgramFiles).ok_or(Refusal::Place)?;
    let install = program_files.join("GuardianAI");
    let me = attributes_only()
        .open(module_path().ok_or(Refusal::Place)?)
        .map_err(|_| Refusal::Place)?;
    open_exact(&install, &mut attributes_only(), true).ok_or(Refusal::Place)?;
    if !final_path(&me).is_some_and(|p| same_path(&p, &install.join("guardian-agent.exe"))) {
        return Err(Refusal::Place);
    }
    Ok(Places {
        install,
        program_files,
        program_data: known_folder(&FOLDERID_ProgramData).ok_or(Refusal::Place)?,
        system: system_path(GetSystemDirectoryW).ok_or(Refusal::Place)?,
        windows: system_path(GetSystemWindowsDirectoryW).ok_or(Refusal::Place)?,
    })
}

/// Каталог с доступом «только SYSTEM и администраторы» (не наследуется сверху). Уже есть — ошибка.
fn create_private_dir(path: &Path) -> Result<(), Refusal> {
    let sddl = wide(PRIVATE_SDDL);
    let mut sd = null_mut();
    // SAFETY: строка с нулём; дескриптор безопасности освобождается LocalFree ниже.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(last_error());
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let p = wide(path);
    // SAFETY: путь и атрибуты живы на время вызова.
    let ok = unsafe { CreateDirectoryW(p.as_ptr(), &sa) } != 0;
    // SAFETY: выделено ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(sd) };
    if ok {
        Ok(())
    } else {
        Err(Refusal::Staging)
    }
}

fn random_name() -> Result<String, Refusal> {
    let mut b = [0u8; 16];
    // SAFETY: буфер и длина валидны; системный генератор.
    let st = unsafe {
        BCryptGenRandom(
            null_mut(),
            b.as_mut_ptr(),
            b.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st != 0 {
        return Err(Refusal::System(st as u32));
    }
    Ok(b.iter().map(|x| format!("{x:02x}")).collect())
}

/// Закрытый подкаталог этого запуска и замок, который унаследует `msiexec`.
pub struct Stage {
    pub dir: PathBuf,
    pub lock: File,
}

/// Шаг 2. `root` — `%ProgramFiles%\GuardianAI\staging` (родитель закрыт: пользователь не создаст его заранее).
pub fn stage(root: &Path) -> Result<Stage, Refusal> {
    if open_exact(root, &mut attributes_only(), true).is_none() {
        create_private_dir(root)?;
        open_exact(root, &mut attributes_only(), true).ok_or(Refusal::Staging)?;
    }
    // Замок без совместного доступа: пока он открыт у нас или у унаследовавшего его msiexec, второй запуск — отказ.
    let lock = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(root.join(LOCK_NAME))
        .map_err(|e| {
            if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION as i32) {
                Refusal::Busy
            } else {
                Refusal::Staging
            }
        })?;
    for entry in std::fs::read_dir(root).map_err(|_| Refusal::Staging)? {
        let entry = entry.map_err(|_| Refusal::Staging)?;
        if entry.file_name() == LOCK_NAME {
            continue;
        }
        let t = entry.file_type().map_err(|_| Refusal::Staging)?;
        // remove_dir_all не идёт по ссылкам внутрь; ссылку удаляет как ссылку.
        let r = if t.is_dir() {
            std::fs::remove_dir_all(entry.path())
        } else {
            std::fs::remove_file(entry.path())
        };
        r.map_err(|_| Refusal::Staging)?;
    }
    let dir = root.join(random_name()?);
    create_private_dir(&dir)?;
    std::fs::create_dir(dir.join("tmp")).map_err(|_| Refusal::Staging)?;
    Ok(Stage { dir, lock })
}

fn read_limited(f: File, max: usize) -> Result<Vec<u8>, Refusal> {
    let mut v = Vec::new();
    f.take(max as u64 + 1)
        .read_to_end(&mut v)
        .map_err(|_| Refusal::Source)?;
    if v.len() > max {
        return Err(Refusal::Source);
    }
    Ok(v)
}

fn read_only(share: u32) -> OpenOptions {
    let mut o = OpenOptions::new();
    o.read(true).share_mode(share);
    o
}

/// Манифест и подписи из `updates` (`signatures[i]` — для `keys[i]`; нет файла — `None`).
pub fn read_inputs(
    updates: &Path,
    keys: &[ReleaseKey],
) -> Result<(Vec<u8>, Vec<Option<String>>), Refusal> {
    let open = |name: &str| open_exact(&updates.join(name), &mut read_only(FILE_SHARE_READ), false);
    let raw = read_limited(
        open(manifest::MANIFEST_NAME).ok_or(Refusal::Source)?,
        manifest::MAX_MANIFEST_BYTES,
    )?;
    let mut sigs = Vec::new();
    for k in keys {
        let sig = match manifest::signature_name(k).and_then(|n| open(&n)) {
            Some(f) => String::from_utf8(read_limited(f, manifest::MAX_SIGNATURE_BYTES)?).ok(),
            None => None,
        };
        sigs.push(sig);
    }
    Ok((raw, sigs))
}

fn sha256(mut f: &File) -> Result<(u64, [u8; 32]), Refusal> {
    f.seek(SeekFrom::Start(0)).map_err(|_| Refusal::Staging)?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf).map_err(|_| Refusal::Staging)?;
        if n == 0 {
            break;
        }
        total += n as u64;
        h.update(&buf[..n]);
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&h.finalize());
    f.seek(SeekFrom::Start(0)).map_err(|_| Refusal::Staging)?;
    Ok((total, out))
}

/// Шаг 4: копия пакета в закрытый каталог. Возвращает копию, открытую на чтение, — другим нельзя ни писать, ни удалять,
/// пока жив этот дескриптор (его наследует `msiexec`). Хеш и размер — именно этого открытого файла.
pub fn copy_package(src: &Path, dst: &Path, release: &Release) -> Result<File, Refusal> {
    let from = open_exact(src, &mut read_only(FILE_SHARE_READ), false).ok_or(Refusal::Source)?;
    {
        let mut to = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(dst)
            .map_err(|_| Refusal::Staging)?;
        let n = std::io::copy(&mut from.take(release.size + 1), &mut to)
            .map_err(|_| Refusal::Source)?;
        if n != release.size {
            return Err(Refusal::Package);
        }
        to.flush().map_err(|_| Refusal::Staging)?;
    }
    let copy = read_only(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(dst)
        .map_err(|_| Refusal::Staging)?;
    if sha256(&copy)? != (release.size, release.sha256) {
        return Err(Refusal::Package);
    }
    Ok(copy)
}

/// Ошибки цепочки: допустимо только «отзыв узнать не удалось» (`Ok(true)`). Любой другой бит — отказ.
pub fn chain_errors(status: u32) -> Result<bool, Refusal> {
    if status & !REVOCATION_UNKNOWN != 0 {
        return Err(Refusal::Chain(status));
    }
    Ok(status != 0)
}

/// Цепочка, построенная заново по хранилищам компьютера.
struct Chain(*const CERT_CHAIN_CONTEXT);

impl Drop for Chain {
    fn drop(&mut self) {
        // SAFETY: контекст получен от CertGetCertificateChain и освобождается один раз.
        unsafe { CertFreeCertificateChain(self.0) };
    }
}

impl Chain {
    /// # Safety
    /// `cert` — действующий контекст сертификата (из состояния WinTrust, живого до вызова CLOSE).
    unsafe fn build(
        cert: *const CERT_CONTEXT,
        time: &FILETIME,
        usage: PCSTR,
    ) -> Result<(Chain, bool), Refusal> {
        let mut oid = usage as PSTR;
        let para = CERT_CHAIN_PARA {
            cbSize: std::mem::size_of::<CERT_CHAIN_PARA>() as u32,
            RequestedUsage: CERT_USAGE_MATCH {
                dwType: USAGE_MATCH_TYPE_AND,
                Usage: CTL_USAGE {
                    cUsageIdentifier: 1,
                    rgpszUsageIdentifier: &mut oid,
                },
            },
            dwUrlRetrievalTimeout: URL_TIMEOUT_MS,
            ..Default::default()
        };
        let mut ctx: *mut CERT_CHAIN_CONTEXT = null_mut();
        // SAFETY: все указатели живы на время вызова; дополнительные сертификаты — из хранилища самой подписи.
        let ok = unsafe {
            CertGetCertificateChain(
                HCCE_LOCAL_MACHINE,
                cert,
                time,
                (*cert).hCertStore,
                &para,
                CHAIN_FLAGS,
                null(),
                &mut ctx,
            )
        };
        if ok == 0 || ctx.is_null() {
            return Err(last_error());
        }
        let chain = Chain(ctx);
        // SAFETY: контекст валиден до Drop.
        let (status, simple) = unsafe { ((*ctx).TrustStatus.dwErrorStatus, (*ctx).cChain) };
        let unknown = chain_errors(status)?;
        if simple != 1 {
            return Err(Refusal::Chain(status));
        }
        Ok((chain, unknown))
    }

    /// Политика с флагами-константами; `extra` — `AUTHENTICODE_*_EXTRA_CERT_CHAIN_POLICY_PARA`.
    fn policy(&self, oid: PCSTR, extra: *mut c_void) -> Result<(), Refusal> {
        let para = CERT_CHAIN_POLICY_PARA {
            cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_PARA>() as u32,
            dwFlags: POLICY_FLAGS,
            pvExtraPolicyPara: extra,
        };
        let mut st = CERT_CHAIN_POLICY_STATUS {
            cbSize: std::mem::size_of::<CERT_CHAIN_POLICY_STATUS>() as u32,
            ..Default::default()
        };
        // SAFETY: цепочка жива, структуры инициализированы.
        let ok = unsafe { CertVerifyCertificateChainPolicy(oid, self.0, &para, &mut st) };
        if ok == 0 || st.dwError != 0 {
            return Err(Refusal::Policy(st.dwError));
        }
        Ok(())
    }

    /// SHA-256 DER `SubjectPublicKeyInfo` сертификата, который выдал подписавший (второй элемент цепочки).
    fn issuer_key(&self) -> Result<[u8; 32], Refusal> {
        // SAFETY: cChain == 1 проверено при построении; индексы проверяются до разыменования.
        unsafe {
            let simple = *(*self.0).rgpChain;
            if (*simple).cElement < 2 {
                return Err(Refusal::Issuer);
            }
            let cert = (**(*simple).rgpElement.add(1)).pCertContext;
            let spki = &(*(*cert).pCertInfo).SubjectPublicKeyInfo as *const _ as *const c_void;
            let mut len = 0u32;
            let enc = |buf: *mut c_void, len: &mut u32| {
                CryptEncodeObjectEx(
                    X509_ASN_ENCODING,
                    X509_PUBLIC_KEY_INFO,
                    spki,
                    0,
                    null(),
                    buf,
                    len,
                ) != 0
            };
            if !enc(null_mut(), &mut len) {
                return Err(last_error());
            }
            let mut der = vec![0u8; len as usize];
            if !enc(der.as_mut_ptr().cast(), &mut len) {
                return Err(last_error());
            }
            let mut out = [0u8; 32];
            out.copy_from_slice(&Sha256::digest(&der[..len as usize]));
            Ok(out)
        }
    }
}

/// Что показала подпись MSI (до сверки с вшитым издателем).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer {
    /// CN сертификата подписавшего.
    pub name: String,
    /// SHA-256 открытого ключа выдавшего центра.
    pub issuer: [u8; 32],
    /// Отзыв проверить не удалось (дополнительная мера, см. описание модуля).
    pub revocation_unknown: bool,
}

/// # Safety
/// `sgnr` — подписант из живого состояния WinTrust.
unsafe fn provider_cert(sgnr: *mut CRYPT_PROVIDER_SGNR) -> Result<*const CERT_CONTEXT, Refusal> {
    // SAFETY: контракт функции; указатели проверяются на null.
    unsafe {
        let c = WTHelperGetProvCertFromChain(sgnr, 0);
        if c.is_null() || (*c).pCert.is_null() {
            return Err(Refusal::Signature(0));
        }
        Ok((*c).pCert)
    }
}

/// CN сертификата.
///
/// # Safety
/// `cert` — действующий контекст.
unsafe fn common_name(cert: *const CERT_CONTEXT) -> Option<String> {
    let mut buf = [0u16; 512];
    // SAFETY: буфер и длина валидны; OID — статическая строка.
    let n = unsafe {
        CertGetNameStringW(
            cert,
            CERT_NAME_ATTR_TYPE,
            0,
            szOID_COMMON_NAME as *const c_void,
            buf.as_mut_ptr(),
            buf.len() as u32,
        )
    };
    (n > 1).then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
}

/// # Safety
/// `state` — `hWVTStateData` после успешного `WTD_STATEACTION_VERIFY`, до `CLOSE`.
unsafe fn examine(state: HANDLE) -> Result<Signer, Refusal> {
    // SAFETY: указатели WinTrust проверяются на null; живут до CLOSE.
    unsafe {
        let pd = WTHelperProvDataFromStateData(state);
        if pd.is_null() {
            return Err(Refusal::Signature(0));
        }
        let sgnr = WTHelperGetProvSignerFromChain(pd, 0, 0, 0);
        if sgnr.is_null() {
            return Err(Refusal::Signature(0));
        }
        let cert = provider_cert(sgnr)?;
        if (*sgnr).csCounterSigners == 0 || (*sgnr).pasCounterSigners.is_null() {
            return Err(Refusal::NoTimestamp);
        }
        let ts_cert = provider_cert((*sgnr).pasCounterSigners)?;
        // Время подписи — из проверенной WinTrust метки времени; её собственная цепочка проверяется ниже заново.
        let time = (*sgnr).sftVerifyAsOf;
        let (ts_chain, ts_unknown) = Chain::build(ts_cert, &time, szOID_PKIX_KP_TIMESTAMP_SIGNING)?;
        let mut ts_extra = AUTHENTICODE_TS_EXTRA_CERT_CHAIN_POLICY_PARA {
            cbSize: std::mem::size_of::<AUTHENTICODE_TS_EXTRA_CERT_CHAIN_POLICY_PARA>() as u32,
            dwRegPolicySettings: REG_POLICY_SETTINGS,
            fCommercial: 0,
        };
        ts_chain.policy(
            CERT_CHAIN_POLICY_AUTHENTICODE_TS,
            (&mut ts_extra as *mut AUTHENTICODE_TS_EXTRA_CERT_CHAIN_POLICY_PARA).cast(),
        )?;
        let (chain, unknown) = Chain::build(cert, &time, szOID_PKIX_KP_CODE_SIGNING)?;
        let mut extra = AUTHENTICODE_EXTRA_CERT_CHAIN_POLICY_PARA {
            cbSize: std::mem::size_of::<AUTHENTICODE_EXTRA_CERT_CHAIN_POLICY_PARA>() as u32,
            dwRegPolicySettings: REG_POLICY_SETTINGS,
            pSignerInfo: (*sgnr).psSigner,
        };
        chain.policy(
            CERT_CHAIN_POLICY_AUTHENTICODE,
            (&mut extra as *mut AUTHENTICODE_EXTRA_CERT_CHAIN_POLICY_PARA).cast(),
        )?;
        Ok(Signer {
            name: common_name(cert).ok_or(Refusal::Publisher)?,
            issuer: chain.issuer_key()?,
            revocation_unknown: unknown || ts_unknown,
        })
    }
}

/// Подпись файла по открытому дескриптору: `WinVerifyTrust` (файл не изменён, подпись разобрана) и затем доверие —
/// заново по хранилищам компьютера с флагами-константами.
pub fn inspect_signature(file: &File, path: &Path) -> Result<Signer, Refusal> {
    let w = wide(path);
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: w.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        // Отзыв здесь не проверяем: его проверяет наша цепочка, а настройки WinTrust из HKCU на неё не влияют.
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwProvFlags: WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        dwStateAction: WTD_STATEACTION_VERIFY,
        ..Default::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: `info`, `w` и `file` живут до CLOSE ниже; окна нет (INVALID_HANDLE_VALUE).
    let hr = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    let r = if hr == 0 {
        // SAFETY: состояние после успешной проверки, до CLOSE.
        unsafe { examine(data.hWVTStateData) }
    } else {
        Err(Refusal::Signature(hr))
    };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: освобождаем состояние, выданное вызовом выше.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (&mut data as *mut WINTRUST_DATA).cast(),
        )
    };
    r
}

/// Шаг 5: подпись действительна по хранилищам компьютера, центр закреплён, имя — наше.
pub fn verify_publisher(file: &File, path: &Path, expected: &Publisher) -> Result<Signer, Refusal> {
    let s = inspect_signature(file, path)?;
    if !expected.issuers.contains(&s.issuer) {
        return Err(Refusal::Issuer);
    }
    if expected.name.is_empty() || s.name != expected.name {
        return Err(Refusal::Publisher);
    }
    Ok(s)
}

struct Msi(MSIHANDLE);

impl Drop for Msi {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: дескриптор получен от msi.dll и закрывается один раз.
            unsafe { MsiCloseHandle(self.0) };
        }
    }
}

/// Значение из таблицы `Property` (имя — константа вызывающего, не ввод).
fn msi_property(db: &Msi, name: &str) -> Result<String, Refusal> {
    let q = wide(format!(
        "SELECT `Value` FROM `Property` WHERE `Property` = '{name}'"
    ));
    let mut view = Msi(0);
    let mut rec = Msi(0);
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    // SAFETY: строки и буферы живы на время вызовов; дескрипторы закрывает Drop.
    let ok = unsafe {
        MsiDatabaseOpenViewW(db.0, q.as_ptr(), &mut view.0) == 0
            && MsiViewExecute(view.0, 0) == 0
            && MsiViewFetch(view.0, &mut rec.0) == 0
            && MsiRecordGetStringW(rec.0, 1, buf.as_mut_ptr(), &mut len) == 0
    };
    if !ok || len as usize >= buf.len() {
        return Err(Refusal::Msi);
    }
    String::from_utf16(&buf[..len as usize]).map_err(|_| Refusal::Msi)
}

/// Шаг 6: `UpgradeCode` и `ProductVersion` пакета (только чтение базы MSI, без запуска чего-либо).
pub fn msi_properties(path: &Path) -> Result<(String, String), Refusal> {
    let p = wide(path);
    let mut db = Msi(0);
    // SAFETY: путь с нулём; MSIDBOPEN_READONLY — предопределённое значение-указатель.
    if unsafe { MsiOpenDatabaseW(p.as_ptr(), MSIDBOPEN_READONLY, &mut db.0) } != 0 {
        return Err(Refusal::Msi);
    }
    Ok((
        msi_property(&db, "UpgradeCode")?,
        msi_property(&db, "ProductVersion")?,
    ))
}

/// Своя запись о последнем принятом манифесте. Нет записи — `None`; повреждена — отказ.
fn read_record(root: HKEY, subkey: &str) -> Result<Option<Record>, Refusal> {
    let (k, v) = (wide(subkey), wide(RECORD_VALUE));
    let mut buf = vec![0u16; 2048];
    let mut size = (buf.len() * 2) as u32;
    // SAFETY: строки и буфер живы; размер в байтах.
    let r = unsafe {
        RegGetValueW(
            root,
            k.as_ptr(),
            v.as_ptr(),
            RRF_RT_REG_SZ | RRF_SUBKEY_WOW6464KEY,
            null_mut(),
            buf.as_mut_ptr().cast(),
            &mut size,
        )
    };
    if r == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if r != 0 {
        return Err(Refusal::Record);
    }
    let n = (size as usize / 2).saturating_sub(1);
    let s = String::from_utf16(&buf[..n]).map_err(|_| Refusal::Record)?;
    serde_json::from_str(&s)
        .map(Some)
        .map_err(|_| Refusal::Record)
}

/// Открывает ключ на запись, при необходимости создаёт; доступ к нему и к родителю — `sddl`, в том числе у ключа,
/// созданного раньше с унаследованными правами. По умолчанию ключи в `HKLM\SOFTWARE` читают все, в том
/// числе процесс разбора чужих файлов в AppContainer (T-0155).
fn open_record_key(root: HKEY, subkey: &str, sddl: &str) -> Result<HKEY, Refusal> {
    let sddl = wide(sddl);
    let mut sd = null_mut();
    // SAFETY: строка с нулём; дескриптор безопасности освобождается LocalFree ниже.
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    } == 0
    {
        return Err(Refusal::Record);
    }
    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    let create = |subkey: &str| {
        let (k, mut key) = (wide(subkey), null_mut());
        // SAFETY: строка и атрибуты живы на время вызова; ключ закрывает вызывающий.
        let r = unsafe {
            RegCreateKeyExW(
                root,
                k.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE | WRITE_DAC | KEY_WOW64_64KEY,
                &sa,
                &mut key,
                null_mut(),
            )
        };
        if r != 0 {
            return Err(Refusal::Record);
        }
        // `sa` действует только на новый ключ. SAFETY: ключ открыт, дескриптор безопасности жив.
        let info = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        if unsafe { RegSetKeySecurity(key, info, sd) } != 0 {
            // SAFETY: ключ открыт выше.
            unsafe { RegCloseKey(key) };
            return Err(Refusal::Record);
        }
        Ok(key)
    };
    // Родитель (`SOFTWARE\GuardianAI`) — отдельно: промежуточному ключу Windows даёт права по умолчанию.
    let parent = subkey
        .rsplit_once('\\')
        .map_or(Ok(None), |(p, _)| create(p).map(Some));
    let key = parent.and_then(|p| {
        // SAFETY: ключ открыт выше.
        p.map(|p| unsafe { RegCloseKey(p) });
        create(subkey)
    });
    // SAFETY: выделено ConvertStringSecurityDescriptorToSecurityDescriptorW.
    unsafe { LocalFree(sd) };
    key
}

/// Ключ записи с закрытым доступом, без значения: для теста службы в CI (`tests/service_lifecycle.rs`).
#[doc(hidden)]
pub fn create_record_key() -> bool {
    open_record_key(HKEY_LOCAL_MACHINE, RECORD_KEY, RECORD_SDDL)
        // SAFETY: ключ открыт сейчас.
        .map(|k| unsafe { RegCloseKey(k) })
        .is_ok()
}

fn write_record(root: HKEY, subkey: &str, sddl: &str, record: &Record) -> Result<(), Refusal> {
    let v = wide(RECORD_VALUE);
    let data = wide(serde_json::to_string(record).map_err(|_| Refusal::Record)?);
    let key = open_record_key(root, subkey, sddl)?;
    // SAFETY: ключ открыт; данные — UTF-16 с нулём, размер в байтах.
    let r = unsafe {
        RegSetValueExW(
            key,
            v.as_ptr(),
            0,
            REG_SZ,
            data.as_ptr().cast(),
            (data.len() * 2) as u32,
        )
    };
    // SAFETY: ключ открыт выше.
    unsafe { RegCloseKey(key) };
    if r != 0 {
        return Err(Refusal::Record);
    }
    Ok(())
}

/// Среда `msiexec`, собранная с нуля из системных путей (не унаследованная и не очищенная): ни `COR_PROFILER`, ни
/// `PSModulePath`, ни чего-либо из HKCU `Environment`.
pub fn environment(
    system: &Path,
    windows: &Path,
    program_files: &Path,
    program_data: &Path,
    temp: &Path,
) -> Vec<(String, String)> {
    let s = |p: &Path| p.to_string_lossy().into_owned();
    let (sys, win) = (s(system), s(windows));
    let drive: String = win.chars().take(2).collect();
    let mut v = vec![
        ("ALLUSERSPROFILE".into(), s(program_data)),
        ("ComSpec".into(), format!(r"{sys}\cmd.exe")),
        (
            "PATH".into(),
            format!(r"{sys};{win};{sys}\Wbem;{sys}\WindowsPowerShell\v1.0\"),
        ),
        (
            "PATHEXT".into(),
            ".COM;.EXE;.BAT;.CMD;.VBS;.VBE;.JS;.JSE;.WSF;.WSH;.MSC".into(),
        ),
        ("ProgramData".into(), s(program_data)),
        ("ProgramFiles".into(), s(program_files)),
        ("ProgramW6432".into(), s(program_files)),
        ("SystemDrive".into(), drive),
        ("SystemRoot".into(), win.clone()),
        ("TEMP".into(), s(temp)),
        ("TMP".into(), s(temp)),
        ("windir".into(), win),
    ];
    v.sort_by_key(|(k, _): &(String, String)| k.to_uppercase());
    v
}

/// Запуск `msiexec` для установки `msi`. Наследуются только `inherit` (замок и копия пакета). Возвращает процесс.
pub struct Launch<'a> {
    pub system: &'a Path,
    pub windows: &'a Path,
    pub program_files: &'a Path,
    pub program_data: &'a Path,
    pub msi: &'a Path,
    pub log: &'a Path,
    pub temp: &'a Path,
    /// Режим интерфейса Windows Installer: `/passive` (окно хода) в продукте, `/qn` в тестах.
    pub ui: &'a str,
}

pub fn launch_msiexec(l: &Launch, inherit: &[HANDLE]) -> Result<OwnedHandle, Refusal> {
    let app = l.system.join("msiexec.exe");
    let mut cmd = wide(format!(
        "\"{}\" /i \"{}\" {} /norestart /l*v \"{}\"",
        app.display(),
        l.msi.display(),
        l.ui,
        l.log.display()
    ));
    let mut env: Vec<u16> = Vec::new();
    for (k, v) in environment(l.system, l.windows, l.program_files, l.program_data, l.temp) {
        env.extend(OsStr::new(&format!("{k}={v}")).encode_wide());
        env.push(0);
    }
    env.push(0);
    for &h in inherit {
        // SAFETY: дескрипторы открыты вызывающим.
        if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err(last_error());
        }
    }
    let mut size = 0usize;
    // SAFETY: первый вызов только сообщает размер.
    unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
    let mut attrs = vec![0u8; size];
    let list = attrs.as_mut_ptr().cast();
    // SAFETY: буфер нужного размера; список удаляется ниже.
    if unsafe { InitializeProcThreadAttributeList(list, 1, 0, &mut size) } == 0 {
        return Err(last_error());
    }
    // SAFETY: массив дескрипторов жив до CreateProcessW.
    let ok = unsafe {
        UpdateProcThreadAttribute(
            list,
            0,
            PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
            inherit.as_ptr().cast(),
            std::mem::size_of_val(inherit),
            null_mut(),
            null(),
        )
    } != 0;
    let mut si: STARTUPINFOEXW = Default::default();
    si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
    si.lpAttributeList = list;
    let mut pi = PROCESS_INFORMATION::default();
    let (app_w, cwd) = (wide(&app), wide(l.system));
    // SAFETY: строки, среда и список атрибутов живы на время вызова; наследуются только дескрипторы из списка.
    let created = ok
        && unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                1,
                EXTENDED_STARTUPINFO_PRESENT | CREATE_UNICODE_ENVIRONMENT,
                env.as_ptr().cast(),
                cwd.as_ptr(),
                &si.StartupInfo,
                &mut pi,
            )
        } != 0;
    let err = last_error();
    // SAFETY: список инициализирован выше.
    unsafe { DeleteProcThreadAttributeList(list) };
    if !created {
        return Err(err);
    }
    // SAFETY: дескрипторы выданы CreateProcessW; поток не нужен.
    unsafe {
        CloseHandle(pi.hThread);
        Ok(OwnedHandle::from_raw_handle(pi.hProcess))
    }
}

/// Журнал запуска в закрытом подкаталоге (рядом с журналом msiexec). Сбой записи не мешает.
struct Log(Option<File>);

impl Log {
    fn line(&mut self, s: &str) {
        if let Some(f) = &mut self.0 {
            let _ = writeln!(f, "{} {s}", crate::clock::now());
        }
    }
}

fn run() -> Result<(), Refusal> {
    let p = places()?;
    let stage = stage(&p.install.join("staging"))?;
    let mut log = Log(File::create(stage.dir.join("update.log")).ok());
    let r = install(&p, &stage, &mut log);
    match &r {
        Ok(()) => log.line("установка запущена"),
        Err(e) => log.line(&format!("отказ: {e:?}")),
    }
    r
}

fn install(p: &Places, stage: &Stage, log: &mut Log) -> Result<(), Refusal> {
    let record = read_record(HKEY_LOCAL_MACHINE, RECORD_KEY)?;
    let updates = p.program_data.join(r"GuardianAI\updates");
    let dir = updates.clone();
    let (raw, sigs) = run_with_timeout(READ_TIMEOUT, move || {
        read_inputs(&dir, manifest::RELEASE_KEYS)
    })
    .map_err(|_| Refusal::TimedOut)??;
    let now = manifest::trusted_now(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let current = Version::parse(env!("CARGO_PKG_VERSION")).ok_or(Refusal::Place)?;
    let sigs: Vec<Option<&str>> = sigs.iter().map(Option::as_deref).collect();
    let release = manifest::verify(
        &raw,
        &sigs,
        manifest::RELEASE_KEYS,
        record.as_ref(),
        now,
        current,
    )
    .map_err(Refusal::Manifest)?;
    let copy_path = stage.dir.join(&release.package);
    let (src, dst, rel) = (
        updates.join(&release.package),
        copy_path.clone(),
        release.clone(),
    );
    let copy = run_with_timeout(READ_TIMEOUT, move || copy_package(&src, &dst, &rel))
        .map_err(|_| Refusal::TimedOut)??;
    let signer = verify_publisher(&copy, &copy_path, &PUBLISHER)?;
    if signer.revocation_unknown {
        log.line("отзыв сертификата проверить не удалось (дополнительная мера, не рубеж)");
    }
    let (upgrade, version) = msi_properties(&copy_path)?;
    if !upgrade.eq_ignore_ascii_case(UPGRADE_CODE) || version != release.version.to_string() {
        return Err(Refusal::Msi);
    }
    write_record(HKEY_LOCAL_MACHINE, RECORD_KEY, RECORD_SDDL, &release.record)?;
    log.line(&format!("версия {} принята", release.version));
    launch_msiexec(
        &Launch {
            system: &p.system,
            windows: &p.windows,
            program_files: &p.program_files,
            program_data: &p.program_data,
            msi: &copy_path,
            log: &stage.dir.join("msiexec.log"),
            temp: &stage.dir.join("tmp"),
            ui: "/passive",
        },
        &[stage.lock.as_raw_handle(), copy.as_raw_handle()],
    )?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::{TRUST_E_NOSIGNATURE, WAIT_OBJECT_0};
    use windows_sys::Win32::Security::Cryptography::{
        CERT_TRUST_IS_NOT_TIME_VALID, CERT_TRUST_IS_NOT_VALID_FOR_USAGE,
        CERT_TRUST_IS_PARTIAL_CHAIN, CERT_TRUST_IS_REVOKED, CERT_TRUST_IS_UNTRUSTED_ROOT,
    };
    use windows_sys::Win32::System::ApplicationInstallationAndServicing::{
        MsiDatabaseCommit, MSIDBOPEN_CREATE,
    };
    use windows_sys::Win32::System::Registry::{RegDeleteTreeW, HKEY_CURRENT_USER};
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guardian-update-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        // Конечный путь — длинное имя (TEMP бывает в коротком виде 8.3).
        let f = attributes_only()
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(&d)
            .unwrap();
        final_path(&f).unwrap()
    }

    #[test]
    fn only_unknown_revocation_is_tolerated() {
        assert_eq!(chain_errors(0), Ok(false));
        assert_eq!(chain_errors(CERT_TRUST_REVOCATION_STATUS_UNKNOWN), Ok(true));
        assert_eq!(chain_errors(REVOCATION_UNKNOWN), Ok(true));
        for bad in [
            CERT_TRUST_IS_REVOKED,
            CERT_TRUST_IS_UNTRUSTED_ROOT,
            CERT_TRUST_IS_NOT_TIME_VALID,
            CERT_TRUST_IS_PARTIAL_CHAIN,
            CERT_TRUST_IS_NOT_VALID_FOR_USAGE,
            CERT_TRUST_IS_REVOKED | CERT_TRUST_REVOCATION_STATUS_UNKNOWN,
            0x8000_0000,
        ] {
            assert_eq!(chain_errors(bad), Err(Refusal::Chain(bad)));
        }
        // Флаги политики — константы: разрешено только «отзыв узнать не удалось».
        assert_eq!(POLICY_FLAGS, 0x0F00);
        assert_eq!(REG_POLICY_SETTINGS, 0x400 | 0x800 | 0x1000 | 0x2000);
    }

    #[test]
    fn not_from_install_dir_is_refused() {
        // Тест запущен из target\…, а не из %ProgramFiles%\GuardianAI.
        assert_eq!(places().err(), Some(Refusal::Place));
    }

    #[test]
    fn environment_is_built_from_scratch() {
        let env = environment(
            Path::new(r"C:\Windows\System32"),
            Path::new(r"C:\Windows"),
            Path::new(r"C:\Program Files"),
            Path::new(r"C:\ProgramData"),
            Path::new(r"C:\Program Files\GuardianAI\staging\x\tmp"),
        );
        let get = |k: &str| env.iter().find(|(n, _)| n == k).map(|(_, v)| v.as_str());
        assert_eq!(
            get("TEMP"),
            Some(r"C:\Program Files\GuardianAI\staging\x\tmp")
        );
        assert_eq!(get("TMP"), get("TEMP"));
        assert_eq!(get("SystemDrive"), Some("C:"));
        assert!(get("PATH")
            .unwrap()
            .split(';')
            .all(|p| p.starts_with(r"C:\Windows")));
        for k in [
            "COR_PROFILER",
            "COR_ENABLE_PROFILING",
            "PSModulePath",
            "USERPROFILE",
            "APPDATA",
        ] {
            assert_eq!(get(k), None, "{k}");
        }
        let keys: Vec<String> = env.iter().map(|(k, _)| k.to_uppercase()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
    }

    fn release(data: &[u8]) -> Release {
        let mut sha = [0u8; 32];
        sha.copy_from_slice(&Sha256::digest(data));
        Release {
            version: Version(0, 3, 1),
            package: "GuardianAI-0.3.1.msi".into(),
            size: data.len() as u64,
            sha256: sha,
            record: Record {
                key: String::new(),
                sequence: 0,
                issued: 0,
                sha256: String::new(),
            },
        }
    }

    #[test]
    fn package_copy_is_bound_to_manifest_hash() {
        let d = tmp("copy");
        let src = d.join("src.msi");
        std::fs::write(&src, b"package bytes").unwrap();
        // Совпадает: копия открыта так, что ни записать, ни удалить её нельзя, пока жив дескриптор.
        let ok = copy_package(&src, &d.join("a.msi"), &release(b"package bytes")).unwrap();
        assert!(OpenOptions::new()
            .write(true)
            .open(d.join("a.msi"))
            .is_err());
        assert!(std::fs::remove_file(d.join("a.msi")).is_err());
        drop(ok);
        // Другой хеш, файл длиннее и короче указанного — отказ.
        let mut wrong = release(b"package bytes");
        wrong.sha256[0] ^= 1;
        assert_eq!(
            copy_package(&src, &d.join("b.msi"), &wrong).err(),
            Some(Refusal::Package)
        );
        assert_eq!(
            copy_package(&src, &d.join("c.msi"), &release(b"package")).err(),
            Some(Refusal::Package)
        );
        assert_eq!(
            copy_package(&src, &d.join("e.msi"), &release(b"package bytes and more")).err(),
            Some(Refusal::Package)
        );
        // Копия уже есть — не перезаписываем.
        assert_eq!(
            copy_package(&src, &d.join("a.msi"), &release(b"package bytes")).err(),
            Some(Refusal::Staging)
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn links_in_updates_are_refused() {
        let d = tmp("links");
        let real = d.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join(manifest::MANIFEST_NAME), b"{}").unwrap();
        let junction = d.join("updates");
        let sys = system_path(GetSystemDirectoryW).unwrap();
        let st = std::process::Command::new(sys.join("cmd.exe"))
            .args(["/c", "mklink", "/J"])
            .arg(&junction)
            .arg(&real)
            .output()
            .unwrap();
        assert!(st.status.success(), "{st:?}");
        assert!(read_inputs(&real, &[]).is_ok());
        // Каталог `updates` — ссылка на другой каталог: отказ, хотя файл по ссылке читается.
        assert!(std::fs::read(junction.join(manifest::MANIFEST_NAME)).is_ok());
        assert_eq!(read_inputs(&junction, &[]).err(), Some(Refusal::Source));
        // Нет манифеста — отказ; лишний размер — отказ.
        assert_eq!(read_inputs(&d, &[]).err(), Some(Refusal::Source));
        std::fs::write(
            real.join(manifest::MANIFEST_NAME),
            vec![b' '; manifest::MAX_MANIFEST_BYTES + 1],
        )
        .unwrap();
        assert_eq!(read_inputs(&real, &[]).err(), Some(Refusal::Source));
        let _ = std::fs::remove_dir(&junction);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn staging_lock_and_cleanup() {
        let d = tmp("stage");
        let root = d.join("staging");
        // Каталог «только SYSTEM и администраторы» доступен лишь процессу с полными правами администратора (в CI так).
        let first = match stage(&root) {
            Err(Refusal::Staging) if std::env::var_os("CI").is_none() => {
                eprintln!("пропуск: нужен запуск от администратора");
                return;
            }
            r => r.unwrap(),
        };
        assert!(first.dir.join("tmp").is_dir());
        std::fs::write(first.dir.join("old.msi"), b"x").unwrap();
        // Пока замок открыт (у нас или у msiexec), второй запуск — отказ.
        assert_eq!(stage(&root).err(), Some(Refusal::Busy));
        let old = first.dir.clone();
        drop(first);
        let second = stage(&root).unwrap();
        assert!(!old.exists(), "прошлый подкаталог убран");
        assert_ne!(second.dir, old);
        drop(second);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn record_round_trip() {
        let sub = format!(r"Software\GuardianAI-test\update-{}", std::process::id());
        assert_eq!(read_record(HKEY_CURRENT_USER, &sub), Ok(None));
        let rec = Record {
            key: "ab".repeat(32),
            sequence: 2027020101,
            issued: 1_801_440_000,
            sha256: "cd".repeat(32),
        };
        // Тест идёт без прав администратора: вместо них — владелец ключа.
        let sddl = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;OW)";
        write_record(HKEY_CURRENT_USER, &sub, sddl, &rec).unwrap();
        assert_eq!(read_record(HKEY_CURRENT_USER, &sub), Ok(Some(rec)));
        for k in [sub.as_str(), r"Software\GuardianAI-test"] {
            assert_closed(k);
        }
        delete_key(r"Software\GuardianAI-test");
    }

    fn delete_key(k: &str) {
        let k = wide(k);
        // SAFETY: тест; строка с нулём.
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, k.as_ptr()) };
    }

    fn key_sddl(k: &str) -> String {
        let out = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!("[Microsoft.Win32.Registry]::CurrentUser.OpenSubKey('{k}', 'ReadSubTree', 'ReadPermissions').GetAccessControl('Access').Sddl"))
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).trim().to_owned()
    }

    /// Права — заданные, а не унаследованные.
    fn assert_closed(k: &str) {
        let got = key_sddl(k);
        assert!(got.starts_with("D:P") && !got.contains("ID;"), "{k}: {got}");
        assert!(!got.contains(";AC)") && !got.contains(";BU)"), "{k}: {got}");
    }

    /// Ключ прошлой версии с унаследованными правами: при записи закрываются и он, и родитель, данные целы.
    #[test]
    fn existing_record_key_gets_closed_access() {
        let parent = format!(r"Software\GuardianAI-old-{}", std::process::id());
        let sub = format!(r"{parent}\Update");
        let made = std::process::Command::new("reg.exe")
            .args(["add", &format!(r"HKCU\{sub}"), "/v", "it", "/d", "1", "/f"])
            .output()
            .unwrap();
        assert!(made.status.success());
        for k in [&sub, &parent] {
            assert!(key_sddl(k).contains("ID;"), "{k}: права унаследованы");
        }
        let rec = Record {
            key: "ab".repeat(32),
            sequence: 2027020101,
            issued: 1_801_440_000,
            sha256: "cd".repeat(32),
        };
        let sddl = "D:P(A;CI;KA;;;SY)(A;CI;KA;;;OW)";
        for _ in 0..2 {
            write_record(HKEY_CURRENT_USER, &sub, sddl, &rec).unwrap();
            assert_eq!(read_record(HKEY_CURRENT_USER, &sub), Ok(Some(rec.clone())));
            for k in [&sub, &parent] {
                assert_closed(k);
            }
        }
        delete_key(&parent);
    }

    /// MSI без подписи: свойства читаются, подпись — отказ.
    #[test]
    fn unsigned_msi_is_refused() {
        let d = tmp("msi");
        let path = d.join("GuardianAI-0.3.1.msi");
        let p = wide(&path);
        let mut db = Msi(0);
        // SAFETY: тест; путь с нулём.
        assert_eq!(
            unsafe { MsiOpenDatabaseW(p.as_ptr(), MSIDBOPEN_CREATE, &mut db.0) },
            0
        );
        for q in [
            "CREATE TABLE `Property` (`Property` CHAR(72) NOT NULL, `Value` LONGCHAR NOT NULL PRIMARY KEY `Property`)".to_string(),
            format!("INSERT INTO `Property` (`Property`, `Value`) VALUES ('UpgradeCode', '{UPGRADE_CODE}')"),
            "INSERT INTO `Property` (`Property`, `Value`) VALUES ('ProductVersion', '0.3.1')".to_string(),
        ] {
            let q = wide(q);
            let mut v = Msi(0);
            // SAFETY: тест; дескрипторы закрывает Drop.
            unsafe {
                assert_eq!(MsiDatabaseOpenViewW(db.0, q.as_ptr(), &mut v.0), 0);
                assert_eq!(MsiViewExecute(v.0, 0), 0);
            }
        }
        // SAFETY: тест.
        assert_eq!(unsafe { MsiDatabaseCommit(db.0) }, 0);
        drop(db);
        assert_eq!(
            msi_properties(&path),
            Ok((UPGRADE_CODE.to_string(), "0.3.1".to_string()))
        );
        let data = std::fs::read(&path).unwrap();
        let copy = copy_package(&path, &d.join("copy.msi"), &release(&data)).unwrap();
        assert_eq!(
            msi_properties(&d.join("copy.msi")),
            Ok((UPGRADE_CODE.to_string(), "0.3.1".to_string())),
            "база читается, пока копия открыта без права записи"
        );
        assert_eq!(
            verify_publisher(&copy, &d.join("copy.msi"), &PUBLISHER).err(),
            Some(Refusal::Signature(TRUST_E_NOSIGNATURE))
        );
        drop(copy);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Подписанный Microsoft файл с меткой времени (на раннере есть PowerShell 7): весь путь проверки доверия проходит,
    /// а сверка с вшитым издателем отвергает чужой центр и чужое имя. Изменённая копия — отказ подписи.
    #[test]
    fn signed_file_needs_pinned_issuer_and_name() {
        let pf = known_folder(&FOLDERID_ProgramFiles).expect("Program Files");
        let exe = pf.join(r"PowerShell\7\pwsh.exe");
        if !exe.exists() {
            assert!(std::env::var_os("CI").is_none(), "в CI ожидается {exe:?}");
            eprintln!("пропуск: нет {exe:?}");
            return;
        }
        let f = File::open(&exe).unwrap();
        let s = inspect_signature(&f, &exe).unwrap();
        assert!(!s.name.is_empty());
        let issuers = [s.issuer];
        let ours = Publisher {
            name: &s.name,
            issuers: &issuers,
        };
        assert_eq!(verify_publisher(&f, &exe, &ours), Ok(s.clone()));
        assert_eq!(
            verify_publisher(
                &f,
                &exe,
                &Publisher {
                    name: "Guardian AI",
                    issuers: &issuers
                }
            )
            .err(),
            Some(Refusal::Publisher)
        );
        assert_eq!(
            verify_publisher(
                &f,
                &exe,
                &Publisher {
                    name: &s.name,
                    issuers: &[[0; 32]]
                }
            )
            .err(),
            Some(Refusal::Issuer)
        );
        assert_eq!(
            verify_publisher(&f, &exe, &PUBLISHER).err(),
            Some(Refusal::Issuer)
        );
        // Один изменённый байт в середине файла — подпись не сходится.
        let d = tmp("tamper");
        let mut data = std::fs::read(&exe).unwrap();
        let mid = data.len() / 2;
        data[mid] ^= 0xff;
        let bad = d.join("pwsh.exe");
        std::fs::write(&bad, &data).unwrap();
        let bf = File::open(&bad).unwrap();
        assert!(matches!(
            verify_publisher(&bf, &bad, &ours),
            Err(Refusal::Signature(_))
        ));
        drop(bf);
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Запуск msiexec: постоянная командная строка, своя среда, наследуются только переданные дескрипторы.
    #[test]
    fn msiexec_starts_with_own_environment() {
        let d = tmp("msiexec");
        let sys = system_path(GetSystemDirectoryW).unwrap();
        let win = system_path(GetSystemWindowsDirectoryW).unwrap();
        let lock = File::create(d.join("lock")).unwrap();
        let h = launch_msiexec(
            &Launch {
                system: &sys,
                windows: &win,
                program_files: &known_folder(&FOLDERID_ProgramFiles).unwrap(),
                program_data: &known_folder(&FOLDERID_ProgramData).unwrap(),
                msi: &d.join("missing.msi"),
                log: &d.join("msiexec.log"),
                temp: &d,
                ui: "/qn",
            },
            &[lock.as_raw_handle()],
        )
        .unwrap();
        // SAFETY: тест; дескриптор процесса жив.
        unsafe {
            assert_eq!(
                WaitForSingleObject(h.as_raw_handle(), 60_000),
                WAIT_OBJECT_0
            );
            let mut code = 0u32;
            assert_ne!(GetExitCodeProcess(h.as_raw_handle(), &mut code), 0);
            // ERROR_INSTALL_PACKAGE_OPEN_FAILED: пакета нет — msiexec запустился и честно отказал.
            assert_eq!(code, 1619);
        }
        drop(lock);
        let _ = std::fs::remove_dir_all(&d);
    }
}
