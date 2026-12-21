//! Узкий FFI-модуль: проверка Authenticode через `WinVerifyTrust` (встроенная и каталожная подпись). Единственное
//! место сборщика подписи с `unsafe`; логика, кэш и санитизация — в `signature.rs` (`#![forbid(unsafe_code)]`).
//! Отзыв проверяется по всей цепочке (`WTD_REVOKE_WHOLECHAIN`), но только по локальному кэшу списков отзыва
//! (`WTD_CACHE_ONLY_URL_RETRIEVAL`): сетевых запросов нет; нет свежих данных в кэше — `Revocation::Unchecked`.
//! UI отключён (`WTD_UI_NONE`). Файл не изменяется, его путь не логируется.
//! Здесь же — проверка тома по дескриптору (`GetDriveTypeW`) и прерывание зависшего чтения (`CancelSynchronousIo`).
// data-inventory: DI-007 (docs/DATA_INVENTORY.md)

use crate::signature::{Revocation, SigOutcome, SignatureStatus};
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::thread::JoinHandle;
use windows_sys::Win32::Foundation::{
    CERT_E_REVOCATION_FAILURE, CERT_E_REVOKED, CRYPT_E_FILE_ERROR, CRYPT_E_REVOCATION_OFFLINE,
    CRYPT_E_REVOKED, CRYPT_E_SECURITY_SETTINGS, HANDLE, INVALID_HANDLE_VALUE, NTE_FAIL,
    NTE_NO_MEMORY, NTE_PROVIDER_DLL_FAIL, NTE_PROV_DLL_NOT_FOUND, TRUST_E_ACTION_UNKNOWN,
    TRUST_E_SYSTEM_ERROR,
};
use windows_sys::Win32::Security::Cryptography::Catalog::{
    CryptCATAdminAcquireContext2, CryptCATAdminCalcHashFromFileHandle2,
    CryptCATAdminEnumCatalogFromHash, CryptCATAdminReleaseCatalogContext,
    CryptCATAdminReleaseContext, CryptCATCatalogInfoFromContext, CATALOG_INFO,
};
use windows_sys::Win32::Security::Cryptography::{
    CertGetNameStringW, CERT_NAME_SIMPLE_DISPLAY_TYPE,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvCertFromChain, WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData,
    WinVerifyTrust, WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_CATALOG_INFO, WINTRUST_DATA,
    WINTRUST_DATA_0, WINTRUST_FILE_INFO, WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_CATALOG,
    WTD_CHOICE_FILE, WTD_REVOKE_WHOLECHAIN, WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY,
    WTD_UI_NONE,
};
use windows_sys::Win32::Storage::FileSystem::{
    GetDriveTypeW, GetFinalPathNameByHandleW, VOLUME_NAME_GUID,
};
use windows_sys::Win32::System::IO::CancelSynchronousIo;

const TRUST_E_NOSIGNATURE: i32 = 0x800B0100_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003_u32 as i32;
/// `DRIVE_FIXED` из `Win32_System_WindowsProgramming` (весь модуль ради одной константы не подключаем).
const DRIVE_FIXED: u32 = 3;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// HRESULT → статус и проверка отзыва. Подписи нет → `Unsigned`. Нет данных об отзыве в локальном кэше (офлайн) —
/// подпись в остальном действительна: `Signed` с `Revocation::Unchecked`. Явные ошибки среды — ввод-вывод и ресурсы
/// (Win32 `0x8007…`, NTSTATUS), сбой провайдера, политика, `CRYPT_E_FILE_ERROR` — «не удалось» (`Failed`): это
/// состояние машины, а не свойство файла. Всё прочее, включая неизвестные коды, — `Invalid` (отказ по умолчанию:
/// файл, который ломает проверку своим содержимым, не должен выглядеть как «не удалось проверить»).
fn classify(hr: i32) -> (SignatureStatus, Revocation) {
    const NA: Revocation = Revocation::NotApplicable;
    match hr {
        0 => (SignatureStatus::Signed, Revocation::Checked),
        CRYPT_E_REVOCATION_OFFLINE | CERT_E_REVOCATION_FAILURE => {
            (SignatureStatus::Signed, Revocation::Unchecked)
        }
        CRYPT_E_REVOKED | CERT_E_REVOKED => (SignatureStatus::Invalid, NA),
        TRUST_E_NOSIGNATURE | TRUST_E_PROVIDER_UNKNOWN | TRUST_E_SUBJECT_FORM_UNKNOWN => {
            (SignatureStatus::Unsigned, NA)
        }
        // Ошибки системы внутри средств доверия: чтение файла, память, провайдер, политика, сбой WinTrust.
        CRYPT_E_FILE_ERROR
        | CRYPT_E_SECURITY_SETTINGS
        | TRUST_E_SYSTEM_ERROR
        | TRUST_E_ACTION_UNKNOWN
        | NTE_NO_MEMORY
        | NTE_PROVIDER_DLL_FAIL
        | NTE_PROV_DLL_NOT_FOUND
        | NTE_FAIL => (SignatureStatus::Failed, NA),
        // Win32 (доступ, занят, нет памяти, ERROR_OPERATION_ABORTED от CancelSynchronousIo).
        h if (h as u32) >> 16 == 0x8007 => (SignatureStatus::Failed, NA),
        // NTSTATUS (0xC…) и HRESULT_FROM_NT (флаг N): ресурсы и ввод-вывод ядра.
        h if (h as u32) >> 28 == 0xC || (h as u32) & 0x1000_0000 != 0 => {
            (SignatureStatus::Failed, NA)
        }
        // CERT_E_*, TRUST_E_*, CRYPT_E_*, ASN.1 и неизвестные коды — отказ доверия.
        _ => (SignatureStatus::Invalid, NA),
    }
}

/// Одна проверка `WinVerifyTrust`; `data.Anonymous` заполнен вызывающим. Возвращает статус и имя подписанта.
///
/// # Safety
/// Указатели внутри `data` должны быть валидны на время вызова.
unsafe fn verify(data: &mut WINTRUST_DATA) -> Verified {
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    // Отзыв — по всей цепочке, но URL (списки отзыва, OCSP, AIA) только из локального кэша: в сеть не ходим.
    data.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    data.dwStateAction = WTD_STATEACTION_VERIFY;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // SAFETY: контракт функции; INVALID_HANDLE_VALUE вместо окна — режим без UI.
    let hr = unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        )
    };
    let (status, revocation) = classify(hr);
    // Имя подписанта берём только у действительной подписи: у недействительной оно ничего не доказывает.
    let publisher = (status == SignatureStatus::Signed)
        // SAFETY: состояние `hWVTStateData` живёт до CLOSE ниже.
        .then(|| unsafe { signer_name(data.hWVTStateData) })
        .flatten();
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: освобождаем состояние, выданное предыдущим вызовом.
    unsafe {
        WinVerifyTrust(
            INVALID_HANDLE_VALUE,
            &mut action,
            (data as *mut WINTRUST_DATA).cast(),
        )
    };
    (status, revocation, publisher)
}

type Verified = (SignatureStatus, Revocation, Option<String>);

/// Отображаемое имя сертификата подписанта (лист цепочки).
///
/// # Safety
/// `state` — действующий `hWVTStateData` после успешного `WTD_STATEACTION_VERIFY`.
unsafe fn signer_name(state: HANDLE) -> Option<String> {
    // SAFETY: все указатели проверяются на null до разыменования; память принадлежит состоянию WinTrust.
    unsafe {
        let pd = WTHelperProvDataFromStateData(state);
        if pd.is_null() {
            return None;
        }
        let sgnr = WTHelperGetProvSignerFromChain(pd, 0, 0, 0);
        if sgnr.is_null() {
            return None;
        }
        let cert = WTHelperGetProvCertFromChain(sgnr, 0);
        if cert.is_null() || (*cert).pCert.is_null() {
            return None;
        }
        let mut buf = [0u16; 512];
        let n = CertGetNameStringW(
            (*cert).pCert,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            null(),
            buf.as_mut_ptr(),
            buf.len() as u32,
        );
        // n включает завершающий нуль; 1 — пустое имя.
        (n > 1).then(|| String::from_utf16_lossy(&buf[..n as usize - 1]))
    }
}

fn file_signature(file: &File, path: &[u16]) -> Verified {
    let mut info = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: path.as_ptr(),
        hFile: file.as_raw_handle(),
        pgKnownSubject: null_mut(),
    };
    let mut data = WINTRUST_DATA {
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut info },
        ..Default::default()
    };
    // SAFETY: `info`, `path` и `file` живут до конца вызова.
    unsafe { verify(&mut data) }
}

/// Лучший результат среди каталогов: действительная подпись хотя бы в одном каталоге — `Signed` (так же решает
/// загрузчик Windows). Порядок: подписан и отзыв проверен, подписан без проверки отзыва, недействительна, не удалось,
/// не подписан. Возвращает `true`, когда искать дальше незачем.
fn keep_best(best: &mut Option<Verified>, v: Verified) -> bool {
    fn rank(v: &Verified) -> u8 {
        match v {
            (SignatureStatus::Signed, Revocation::Checked, _) => 0,
            (SignatureStatus::Signed, ..) => 1,
            (SignatureStatus::Invalid, ..) => 2,
            (SignatureStatus::Failed, ..) => 3,
            (SignatureStatus::Unsigned, ..) => 4,
        }
    }
    if best.as_ref().is_none_or(|b| rank(&v) < rank(b)) {
        *best = Some(v);
    }
    best.as_ref().is_some_and(|b| rank(b) == 0)
}

/// Все каталоги, где есть этот хеш (их бывает несколько: у `cmd.exe` по 2–4 на алгоритм). `f` возвращает `true`, чтобы
/// остановиться. Освобождаем только контекст, на котором остановились. Предыдущий контекст, переданный в
/// `phPrevCatInfo`, сами не освобождаем никогда: по документации
/// (https://learn.microsoft.com/windows/win32/api/mscat/nf-mscat-cryptcatadminenumcatalogfromhash) его передают
/// обратно для продолжения перебора, а `CryptCATAdminReleaseCatalogContext` вызывают после последнего вызова; на
/// Windows 10 функция обнуляет `*phPrevCatInfo` и переиспользует контекст. Если на какой-то сборке Windows она его не
/// заберёт, будет утечка — это безопаснее двойного освобождения и порчи кучи в службе.
fn for_each_catalog(admin: isize, hash: &[u8], mut f: impl FnMut(isize) -> bool) {
    let mut cat: isize = 0;
    loop {
        let mut prev = cat;
        // SAFETY: хеш и его длина валидны; `prev` — 0 или контекст от предыдущего вызова, который функция забирает.
        let next = unsafe {
            CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), hash.len() as u32, 0, &mut prev)
        };
        cat = next;
        if cat == 0 || f(cat) {
            break;
        }
    }
    if cat != 0 {
        // SAFETY: контекст получен от Enum и не освобождён.
        unsafe { CryptCATAdminReleaseCatalogContext(admin, cat, 0) };
    }
}

/// Проверка файла по одному каталогу.
fn catalog_member(admin: isize, cat: isize, file: HANDLE, path: &[u16], hash: &[u8]) -> Verified {
    let mut ci = CATALOG_INFO {
        cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
        wszCatalogFile: [0; 260],
    };
    // SAFETY: `ci` инициализирован, `cat` — действующий контекст каталога.
    if unsafe { CryptCATCatalogInfoFromContext(cat, &mut ci, 0) } == 0 {
        return (SignatureStatus::Failed, Revocation::NotApplicable, None);
    }
    let tag: Vec<u16> = hash
        .iter()
        .flat_map(|b| format!("{b:02X}").encode_utf16().collect::<Vec<_>>())
        .chain(Some(0))
        .collect();
    let mut calc = hash.to_vec();
    let mut cinfo = WINTRUST_CATALOG_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
        dwCatalogVersion: 0,
        pcwszCatalogFilePath: ci.wszCatalogFile.as_ptr(),
        pcwszMemberTag: tag.as_ptr(),
        pcwszMemberFilePath: path.as_ptr(),
        hMemberFile: file,
        pbCalculatedFileHash: calc.as_mut_ptr(),
        cbCalculatedFileHash: calc.len() as u32,
        pcCatalogContext: null_mut(),
        hCatAdmin: admin,
    };
    let mut data = WINTRUST_DATA {
        dwUnionChoice: WTD_CHOICE_CATALOG,
        Anonymous: WINTRUST_DATA_0 {
            pCatalog: &mut cinfo,
        },
        ..Default::default()
    };
    // SAFETY: все указатели в `cinfo` (`ci`, `tag`, `path`, `calc`) живы до конца вызова.
    unsafe { verify(&mut data) }
}

/// Каталожная подпись (системные файлы Windows): ищем все каталоги с хешем файла и проверяем каждый до первого
/// полностью действительного.
fn catalog_signature(file: &File, path: &[u16]) -> Verified {
    let h: HANDLE = file.as_raw_handle();
    let sha256: Vec<u16> = "SHA256\0".encode_utf16().collect();
    let mut best = None;
    // Сначала SHA-256, затем алгоритм по умолчанию (SHA-1): старые каталоги подписаны им.
    for alg in [sha256.as_ptr(), null()] {
        let mut admin: isize = 0;
        // SAFETY: выходной параметр валиден; контекст освобождается ниже.
        if unsafe { CryptCATAdminAcquireContext2(&mut admin, null(), alg, null(), 0) } == 0 {
            continue;
        }
        let mut hash = [0u8; 64];
        let mut hash_len = hash.len() as u32;
        // SAFETY: буфер и длина валидны, `h` — открытый файл.
        let ok = unsafe {
            CryptCATAdminCalcHashFromFileHandle2(admin, h, &mut hash_len, hash.as_mut_ptr(), 0)
        };
        let mut done = false;
        if ok != 0 && hash_len as usize <= hash.len() {
            let hash = &hash[..hash_len as usize];
            for_each_catalog(admin, hash, |cat| {
                done = keep_best(&mut best, catalog_member(admin, cat, h, path, hash));
                done
            });
        }
        // SAFETY: `admin` получен от AcquireContext2; контексты каталогов уже освобождены.
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
        if done {
            break;
        }
    }
    best.unwrap_or((SignatureStatus::Unsigned, Revocation::NotApplicable, None))
}

/// Проверка подписи по уже открытому файлу (тот же дескриптор, что и для хеша: без гонки «проверили одно — хешировали другое»).
pub fn verify_file(file: &File, path: &Path) -> SigOutcome {
    let w = wide(path.as_os_str());
    let (status, revocation, publisher) = file_signature(file, &w);
    if status != SignatureStatus::Unsigned {
        return SigOutcome {
            status,
            publisher,
            catalog: false,
            revocation,
        };
    }
    let (status, revocation, publisher) = catalog_signature(file, &w);
    SigOutcome {
        status,
        publisher,
        catalog: status == SignatureStatus::Signed,
        revocation,
    }
}

/// Корень тома (`C:\`, `\\?\Volume{…}\`, с завершающим нулём) — локальный фиксированный диск.
fn fixed_root(root: &[u16]) -> bool {
    // SAFETY: `root` — строка с завершающим нулём, живёт до конца вызова.
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
}

/// Буква диска из пути `X:\…` — фиксированный диск. Только ранний отсев (подключённые сетевые и съёмные диски не
/// открываем вовсе); решает `fixed_volume` по дескриптору.
pub fn fixed_drive(path: &Path) -> bool {
    let w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .take(3)
        .chain(Some(0))
        .collect();
    w.len() == 4 && fixed_root(&w)
}

/// Открытый файл лежит на локальном фиксированном томе. Том берётся по дескриптору — после разворота junction,
/// символических ссылок и подключённых дисков, а не по букве из строки пути. У сетевых файлов, каналов и устройств
/// нет GUID тома — `false`.
pub fn fixed_volume(file: &File) -> bool {
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: буфер и его длина валидны, дескриптор открыт на время вызова.
    let n = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            VOLUME_NAME_GUID,
        )
    } as usize;
    if n == 0 || n >= buf.len() {
        return false;
    }
    // `\\?\Volume{GUID}\путь` → `\\?\Volume{GUID}\`.
    let prefix: Vec<u16> = r"\\?\Volume{".encode_utf16().collect();
    if !buf[..n].starts_with(&prefix) {
        return false;
    }
    let Some(end) = buf[prefix.len()..n]
        .iter()
        .position(|&c| c == u16::from(b'\\'))
    else {
        return false;
    };
    let mut root = buf[..prefix.len() + end + 1].to_vec();
    root.push(0);
    fixed_root(&root)
}

/// Прервать синхронный ввод-вывод потока (зависшие `CreateFile`/`ReadFile`). Если поток сейчас не в вызове — ничего.
pub fn cancel_io<T>(thread: &JoinHandle<T>) {
    // SAFETY: дескриптор потока принадлежит `JoinHandle` и жив, пока жива ссылка; права THREAD_TERMINATE у него есть.
    unsafe { CancelSynchronousIo(thread.as_raw_handle()) };
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    #[test]
    fn revocation_codes() {
        use Revocation::*;
        use SignatureStatus::*;
        let cases = [
            (0, (Signed, Checked)),
            (CRYPT_E_FILE_ERROR, (Failed, NotApplicable)),
            (CRYPT_E_SECURITY_SETTINGS, (Failed, NotApplicable)),
            (TRUST_E_SYSTEM_ERROR, (Failed, NotApplicable)),
            (TRUST_E_ACTION_UNKNOWN, (Failed, NotApplicable)),
            (NTE_NO_MEMORY, (Failed, NotApplicable)),
            (NTE_PROVIDER_DLL_FAIL, (Failed, NotApplicable)),
            (NTE_PROV_DLL_NOT_FOUND, (Failed, NotApplicable)),
            (NTE_FAIL, (Failed, NotApplicable)),
            (0x8007000E_u32 as i32, (Failed, NotApplicable)), // E_OUTOFMEMORY
            (0x80070020_u32 as i32, (Failed, NotApplicable)), // ERROR_SHARING_VIOLATION
            (0x800703E3_u32 as i32, (Failed, NotApplicable)), // ERROR_OPERATION_ABORTED (CancelSynchronousIo)
            (0xC000009A_u32 as i32, (Failed, NotApplicable)), // STATUS_INSUFFICIENT_RESOURCES
            (0xD000009A_u32 as i32, (Failed, NotApplicable)), // HRESULT_FROM_NT(того же)
            // Неизвестное и общее — отказ по умолчанию, не «не удалось».
            (0x80004005_u32 as i32, (Invalid, NotApplicable)), // E_FAIL
            (0x8000FFFF_u32 as i32, (Invalid, NotApplicable)), // E_UNEXPECTED
            (0x8123_4567_u32 as i32, (Invalid, NotApplicable)),
            (0x800B0101_u32 as i32, (Invalid, NotApplicable)), // CERT_E_EXPIRED
            (0x800B0111_u32 as i32, (Invalid, NotApplicable)), // TRUST_E_EXPLICIT_DISTRUST
            (0x80096004_u32 as i32, (Invalid, NotApplicable)), // TRUST_E_CERT_SIGNATURE
            (0x80093100_u32 as i32, (Invalid, NotApplicable)), // CRYPT_E_ASN1_ERROR (битая подпись)
            (CRYPT_E_REVOKED, (Invalid, NotApplicable)),
            (CERT_E_REVOKED, (Invalid, NotApplicable)),
            (CRYPT_E_REVOCATION_OFFLINE, (Signed, Unchecked)),
            (CERT_E_REVOCATION_FAILURE, (Signed, Unchecked)),
            (TRUST_E_NOSIGNATURE, (Unsigned, NotApplicable)),
            (0x80070005_u32 as i32, (Failed, NotApplicable)),
            (0x800B0109_u32 as i32, (Invalid, NotApplicable)), // CERT_E_UNTRUSTEDROOT
            (0x80096010_u32 as i32, (Invalid, NotApplicable)), // TRUST_E_BAD_DIGEST
        ];
        for (hr, want) in cases {
            assert_eq!(classify(hr), want, "{:#x}", hr as u32);
        }
        assert_eq!(CRYPT_E_FILE_ERROR as u32, 0x80092003);
        assert_eq!(CRYPT_E_REVOKED as u32, 0x80092010);
        assert_eq!(CRYPT_E_REVOCATION_OFFLINE as u32, 0x80092013);
        assert_eq!(CERT_E_REVOCATION_FAILURE as u32, 0x800B010E);
    }

    #[test]
    fn volume_by_handle() {
        let sys = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let win_ini = sys.join("win.ini");
        assert!(fixed_drive(&win_ini));
        assert!(fixed_volume(&File::open(&win_ini).unwrap()));
        // Канал: не файл на томе — читать нельзя.
        let (r, _w) = std::io::pipe().unwrap();
        assert!(!fixed_volume(&File::from(
            std::os::windows::io::OwnedHandle::from(r)
        )));
        assert!(!fixed_drive(Path::new("relative")));
    }

    #[test]
    fn best_of_all_catalogs() {
        use Revocation::*;
        use SignatureStatus::*;
        let v = |s, r| (s, r, None);
        // Первый каталог — недействительная подпись, второй — без проверки отзыва, третий — действительная: ищем дальше
        // первого и останавливаемся на полностью действительной.
        let seq = [
            v(Invalid, NotApplicable),
            v(Signed, Unchecked),
            v(Signed, Checked),
            v(Invalid, NotApplicable),
        ];
        let mut best = None;
        let used = seq
            .into_iter()
            .take_while(|x| !keep_best(&mut best, x.clone()))
            .count();
        assert_eq!(used, 2, "остановились на третьем каталоге");
        assert_eq!(best, Some(v(Signed, Checked)));
        let mut best = None;
        for x in [
            v(Failed, NotApplicable),
            v(Invalid, NotApplicable),
            v(Unsigned, NotApplicable),
        ] {
            assert!(!keep_best(&mut best, x));
        }
        assert_eq!(best, Some(v(Invalid, NotApplicable)));
    }

    /// Настоящий перебор: у системного файла все каталоги перебираются до конца без зависания и падения
    /// (контексты освобождаются; на остановке — тоже).
    #[test]
    fn enumerates_all_catalogs() {
        let f = File::open(
            std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
                .join(r"System32\cmd.exe"),
        )
        .unwrap();
        let mut admin: isize = 0;
        // SAFETY: тест; контекст освобождается ниже.
        assert_ne!(
            unsafe { CryptCATAdminAcquireContext2(&mut admin, null(), null(), null(), 0) },
            0
        );
        let mut hash = [0u8; 64];
        let mut n = hash.len() as u32;
        // SAFETY: буфер и длина валидны.
        assert_ne!(
            unsafe {
                CryptCATAdminCalcHashFromFileHandle2(
                    admin,
                    f.as_raw_handle(),
                    &mut n,
                    hash.as_mut_ptr(),
                    0,
                )
            },
            0
        );
        let mut all = Vec::new();
        for_each_catalog(admin, &hash[..n as usize], |c| {
            all.push(c);
            false
        });
        assert!(!all.is_empty() && all.len() < 1000, "{}", all.len());
        let mut first = 0;
        for_each_catalog(admin, &hash[..n as usize], |_| {
            first += 1;
            true
        });
        assert_eq!(first, 1, "остановка на первом");
        // SAFETY: контекст получен выше.
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
    }

    /// Атрибуты файла (только для тестов signature.rs: облачная заглушка без OneDrive).
    pub fn set_attributes(path: &Path, attrs: u32) {
        let w = wide(path.as_os_str());
        // SAFETY: строка с завершающим нулём живёт до конца вызова.
        assert_ne!(
            unsafe {
                windows_sys::Win32::Storage::FileSystem::SetFileAttributesW(w.as_ptr(), attrs)
            },
            0
        );
    }
}
