//! Сведения о версии в exe службы и помощника (T-0218): «Свойства» файла, диагностика и сравнение версий Windows
//! Installer. Читаются средствами Windows, exe не запускаются. Окно проверяет installer/build.ps1.
#![cfg(all(windows, target_env = "msvc"))]

use std::os::windows::ffi::OsStrExt;
use windows_sys::Win32::Storage::FileSystem::{
    GetFileVersionInfoSizeW, GetFileVersionInfoW, VerQueryValueW, VS_FIXEDFILEINFO,
};

fn wide(s: &str) -> Vec<u16> {
    std::ffi::OsStr::new(s).encode_wide().chain([0]).collect()
}

/// Указатель и длина значения внутри блока версии.
fn query(block: &[u8], key: &str) -> Option<(*const u16, usize)> {
    let (mut ptr, mut len) = (std::ptr::null_mut(), 0u32);
    // SAFETY: `block` заполнен GetFileVersionInfoW, ключ с нулём на конце.
    let ok = unsafe {
        VerQueryValueW(
            block.as_ptr().cast(),
            wide(key).as_ptr(),
            &mut ptr,
            &mut len,
        )
    };
    (ok != 0 && len > 0).then_some((ptr as *const u16, len as usize))
}

fn check(exe: &str, name: &str, description: &str) {
    let path = wide(exe);
    // SAFETY: путь с нулём на конце, буфер нужного размера.
    let block = unsafe {
        let size = GetFileVersionInfoSizeW(path.as_ptr(), std::ptr::null_mut());
        assert!(size > 0, "{name}: нет ресурса версии");
        let mut block = vec![0u8; size as usize];
        assert!(GetFileVersionInfoW(path.as_ptr(), 0, size, block.as_mut_ptr().cast()) != 0);
        block
    };
    let version = env!("CARGO_PKG_VERSION");
    let file_name = format!("{name}.exe");
    for (key, want) in [
        ("ProductName", "Guardian AI"),
        ("FileDescription", description),
        ("FileVersion", version),
        ("ProductVersion", version),
        ("OriginalFilename", &file_name),
        ("InternalName", name),
    ] {
        let (ptr, len) = query(&block, &format!("\\StringFileInfo\\040904B0\\{key}"))
            .unwrap_or_else(|| panic!("{name}: в ресурсе нет {key}"));
        // SAFETY: длина строки — в символах вместе с нулём.
        let got = String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(ptr, len) });
        assert_eq!(got.trim_end_matches('\0'), want, "{name}: {key}");
    }
    for key in ["CompanyName", "LegalCopyright", "Comments"] {
        let found = query(&block, &format!("\\StringFileInfo\\040904B0\\{key}"));
        assert!(found.is_none(), "{name}: лишнее поле {key}");
    }
    // Числовые поля — по ним Windows Installer сравнивает файлы.
    let (ptr, _) = query(&block, "\\").expect("VS_FIXEDFILEINFO");
    // SAFETY: корневое значение — VS_FIXEDFILEINFO.
    let f = unsafe { ptr.cast::<VS_FIXEDFILEINFO>().read_unaligned() };
    for (ms, ls) in [
        (f.dwFileVersionMS, f.dwFileVersionLS),
        (f.dwProductVersionMS, f.dwProductVersionLS),
    ] {
        let got = format!("{}.{}.{}", ms >> 16, ms & 0xffff, ls >> 16);
        assert_eq!((got.as_str(), ls & 0xffff), (version, 0), "{name}");
    }
}

#[test]
fn exes_have_version_information() {
    check(
        env!("CARGO_BIN_EXE_guardian-agent"),
        "guardian-agent",
        "Guardian AI: служба",
    );
    check(
        env!("CARGO_BIN_EXE_guardian-fix"),
        "guardian-fix",
        "Guardian AI: помощник исправлений",
    );
}
