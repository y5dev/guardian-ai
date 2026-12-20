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
    CERT_E_REVOCATION_FAILURE, CERT_E_REVOKED, CRYPT_E_REVOCATION_OFFLINE, CRYPT_E_REVOKED, HANDLE,
    INVALID_HANDLE_VALUE,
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

/// HRESULT → статус и проверка отзыва. Подписи нет → `Unsigned`; ошибки Win32 (доступ, файл занят и т. п.) — «не
/// удалось», а не «не подписан»; сертификат отозван или любая другая ошибка доверия (подмена, просрочка, ненадёжный
/// корень) → `Invalid`. Нет данных об отзыве в локальном кэше (офлайн) — подпись в остальном действительна:
/// `Signed` с `Revocation::Unchecked`, а не «подписан и проверен».
fn classify(hr: i32) -> (SignatureStatus, Revocation) {
    match hr {
        0 => (SignatureStatus::Signed, Revocation::Checked),
        CRYPT_E_REVOCATION_OFFLINE | CERT_E_REVOCATION_FAILURE => {
            (SignatureStatus::Signed, Revocation::Unchecked)
        }
        CRYPT_E_REVOKED | CERT_E_REVOKED => (SignatureStatus::Invalid, Revocation::NotApplicable),
        TRUST_E_NOSIGNATURE | TRUST_E_PROVIDER_UNKNOWN | TRUST_E_SUBJECT_FORM_UNKNOWN => {
            (SignatureStatus::Unsigned, Revocation::NotApplicable)
        }
        h if (h as u32) >> 16 == 0x8007 => (SignatureStatus::Failed, Revocation::NotApplicable),
        _ => (SignatureStatus::Invalid, Revocation::NotApplicable),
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

/// Каталожная подпись (системные файлы Windows): ищем каталог по хешу файла и проверяем его.
fn catalog_signature(file: &File, path: &[u16]) -> Verified {
    let h: HANDLE = file.as_raw_handle();
    let sha256: Vec<u16> = "SHA256\0".encode_utf16().collect();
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
        let mut result = None;
        if ok != 0 {
            // SAFETY: хеш посчитан выше; предыдущий каталог — null (первый).
            let cat = unsafe {
                CryptCATAdminEnumCatalogFromHash(admin, hash.as_ptr(), hash_len, 0, null_mut())
            };
            if cat != 0 {
                let mut ci = CATALOG_INFO {
                    cbStruct: std::mem::size_of::<CATALOG_INFO>() as u32,
                    wszCatalogFile: [0; 260],
                };
                // SAFETY: `ci` инициализирован, `cat` получен выше.
                if unsafe { CryptCATCatalogInfoFromContext(cat, &mut ci, 0) } != 0 {
                    let tag: Vec<u16> = hash[..hash_len as usize]
                        .iter()
                        .flat_map(|b| format!("{b:02X}").encode_utf16().collect::<Vec<_>>())
                        .chain(Some(0))
                        .collect();
                    let mut cinfo = WINTRUST_CATALOG_INFO {
                        cbStruct: std::mem::size_of::<WINTRUST_CATALOG_INFO>() as u32,
                        dwCatalogVersion: 0,
                        pcwszCatalogFilePath: ci.wszCatalogFile.as_ptr(),
                        pcwszMemberTag: tag.as_ptr(),
                        pcwszMemberFilePath: path.as_ptr(),
                        hMemberFile: h,
                        pbCalculatedFileHash: hash.as_mut_ptr(),
                        cbCalculatedFileHash: hash_len,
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
                    // SAFETY: все указатели в `cinfo` живы до конца вызова.
                    result = Some(unsafe { verify(&mut data) });
                }
                // SAFETY: `cat` получен от Enum и не освобождён.
                unsafe { CryptCATAdminReleaseCatalogContext(admin, cat, 0) };
            }
        }
        // SAFETY: `admin` получен от AcquireContext2.
        unsafe { CryptCATAdminReleaseContext(admin, 0) };
        if let Some(r) = result {
            return r;
        }
    }
    (SignatureStatus::Unsigned, Revocation::NotApplicable, None)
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
mod tests {
    use super::*;

    #[test]
    fn revocation_codes() {
        use Revocation::*;
        use SignatureStatus::*;
        let cases = [
            (0, (Signed, Checked)),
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
}
