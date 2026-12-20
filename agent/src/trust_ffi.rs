//! Узкий FFI-модуль: проверка Authenticode через `WinVerifyTrust` (встроенная и каталожная подпись). Единственное
//! место сборщика подписи с `unsafe`; логика, кэш и санитизация — в `signature.rs` (`#![forbid(unsafe_code)]`).
//! Сеть не используется: отзыв сертификатов не проверяется (`WTD_REVOKE_NONE`), URL — только из кэша
//! (`WTD_CACHE_ONLY_URL_RETRIEVAL`), UI отключён (`WTD_UI_NONE`). Файл не изменяется, его путь не логируется.
// data-inventory: DI-007 (docs/DATA_INVENTORY.md)

use crate::signature::{SigOutcome, SignatureStatus};
use std::fs::File;
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::AsRawHandle;
use std::path::Path;
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE};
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
    WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE, WTD_STATEACTION_CLOSE,
    WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};

const TRUST_E_NOSIGNATURE: i32 = 0x800B0100_u32 as i32;
const TRUST_E_PROVIDER_UNKNOWN: i32 = 0x800B0001_u32 as i32;
const TRUST_E_SUBJECT_FORM_UNKNOWN: i32 = 0x800B0003_u32 as i32;

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}

/// HRESULT → статус. Подписи нет → `Unsigned`; ошибки Win32 (доступ, файл занят и т. п.) — «не удалось»,
/// а не «не подписан»; любая другая ошибка доверия (подмена, просрочка, ненадёжный корень) → `Invalid`.
fn classify(hr: i32) -> SignatureStatus {
    match hr {
        0 => SignatureStatus::Signed,
        TRUST_E_NOSIGNATURE | TRUST_E_PROVIDER_UNKNOWN | TRUST_E_SUBJECT_FORM_UNKNOWN => {
            SignatureStatus::Unsigned
        }
        h if (h as u32) >> 16 == 0x8007 => SignatureStatus::Failed,
        _ => SignatureStatus::Invalid,
    }
}

/// Одна проверка `WinVerifyTrust`; `data.Anonymous` заполнен вызывающим. Возвращает статус и имя подписанта.
///
/// # Safety
/// Указатели внутри `data` должны быть валидны на время вызова.
unsafe fn verify(data: &mut WINTRUST_DATA) -> (SignatureStatus, Option<String>) {
    data.cbStruct = std::mem::size_of::<WINTRUST_DATA>() as u32;
    data.dwUIChoice = WTD_UI_NONE;
    data.fdwRevocationChecks = WTD_REVOKE_NONE;
    data.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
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
    let status = classify(hr);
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
    (status, publisher)
}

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

fn file_signature(file: &File, path: &[u16]) -> (SignatureStatus, Option<String>) {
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
fn catalog_signature(file: &File, path: &[u16]) -> (SignatureStatus, Option<String>) {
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
    (SignatureStatus::Unsigned, None)
}

/// Проверка подписи по уже открытому файлу (тот же дескриптор, что и для хеша: без гонки «проверили одно — хешировали другое»).
pub fn verify_file(file: &File, path: &Path) -> SigOutcome {
    let w = wide(path.as_os_str());
    let (status, publisher) = file_signature(file, &w);
    if status != SignatureStatus::Unsigned {
        return SigOutcome {
            status,
            publisher,
            catalog: false,
        };
    }
    let (status, publisher) = catalog_signature(file, &w);
    SigOutcome {
        status,
        publisher,
        catalog: status == SignatureStatus::Signed,
    }
}
