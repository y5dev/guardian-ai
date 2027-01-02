//! Помощник исправлений собран с манифестом `requireAdministrator`, а служба — нет (T-0033). Exe не запускается:
//! проверяются только байты файлов (запуск помощника просил бы права администратора).

#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn only_the_helper_requires_administrator() {
    let has = |path: &str| {
        let b = std::fs::read(path).unwrap();
        b.windows(b"requireAdministrator".len())
            .any(|w| w == b"requireAdministrator")
    };
    assert!(has(env!("CARGO_BIN_EXE_guardian-fix")));
    assert!(!has(env!("CARGO_BIN_EXE_guardian-agent")));
}

/// Смещение поля `DependentLoadFlags` в файле образа PE32+ (`IMAGE_LOAD_CONFIG_DIRECTORY64`, +0x4E).
#[cfg(all(windows, target_env = "msvc"))]
fn load_flags_offset(b: &[u8]) -> Option<usize> {
    let u16_at = |o: usize| Some(u16::from_le_bytes(b.get(o..o + 2)?.try_into().ok()?));
    let u32_at = |o: usize| Some(u32::from_le_bytes(b.get(o..o + 4)?.try_into().ok()?) as usize);
    let pe = u32_at(0x3C)?;
    let (sections, opt_size, opt) = (u16_at(pe + 6)? as usize, u16_at(pe + 20)? as usize, pe + 24);
    if b.get(pe..pe + 4)? != b"PE\0\0" || u16_at(opt)? != 0x20B {
        return None;
    }
    let rva = u32_at(opt + 112 + 10 * 8)?;
    let off = (0..sections).find_map(|i| {
        let s = opt + opt_size + i * 40;
        let (va, raw_size, raw) = (u32_at(s + 12)?, u32_at(s + 16)?, u32_at(s + 20)?);
        (va..va + raw_size).contains(&rva).then(|| rva - va + raw)
    })?;
    (u32_at(off)? >= 0x50 && off + 0x50 <= b.len()).then_some(off + 0x4E)
}

#[cfg(all(windows, target_env = "msvc"))]
fn dependent_load_flags(b: &[u8]) -> Option<u16> {
    let o = load_flags_offset(b)?;
    Some(u16::from_le_bytes([b[o], b[o + 1]]))
}

/// Оба exe собраны с `/DEPENDENTLOADFLAG:0x800` (LOAD_LIBRARY_SEARCH_SYSTEM32): статические импорты не из KnownDLLs
/// загрузчик ищет только в System32, а не в каталоге exe.
#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn both_exes_resolve_imports_from_system32_only() {
    for exe in [
        env!("CARGO_BIN_EXE_guardian-fix"),
        env!("CARGO_BIN_EXE_guardian-agent"),
    ] {
        let flags = dependent_load_flags(&std::fs::read(exe).unwrap());
        assert_eq!(flags.map(|f| f & 0x800), Some(0x800), "{exe}");
    }
}

/// Загрузчик на деле, без прав администратора: рядом с копией `guardian-agent.exe` лежат файлы-заглушки с именами его
/// импортов не из KnownDLLs. Та же копия с обнулённым `DependentLoadFlags` падает на загрузке заглушки из каталога
/// exe (ошибка формата образа) — контроль; с флагом 0x800 exe грузит DLL только из System32 и запускается как обычно.
/// Помощник собран с тем же флагом (тест выше), но без прав администратора не запускается (`requireAdministrator`).
#[cfg(all(windows, target_env = "msvc"))]
#[test]
fn only_system_dlls_are_loaded_next_to_exe() {
    use std::process::Command;
    let d = std::env::temp_dir().join(format!("guardian-loader-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    for dll in [
        "bcryptprimitives.dll",
        "bcrypt.dll",
        "crypt32.dll",
        "iphlpapi.dll",
        "msi.dll",
        "wintrust.dll",
        "wtsapi32.dll",
    ] {
        std::fs::write(d.join(dll), b"MZ").unwrap();
    }
    let image = std::fs::read(env!("CARGO_BIN_EXE_guardian-agent")).unwrap();
    let mut no_flag = image.clone();
    let o = load_flags_offset(&no_flag).unwrap();
    no_flag[o..o + 2].copy_from_slice(&0u16.to_le_bytes());
    let (with, without) = (d.join("with-flag.exe"), d.join("without-flag.exe"));
    std::fs::write(&with, &image).unwrap();
    std::fs::write(&without, &no_flag).unwrap();

    let st = Command::new(&without).output().unwrap().status;
    // STATUS_INVALID_IMAGE_FORMAT или STATUS_INVALID_IMAGE_NOT_MZ: загрузчик взял DLL из каталога exe.
    let code = st.code().map(|c| c as u32);
    assert!(
        matches!(code, Some(0xC000_007B | 0xC000_0130)),
        "контроль: без флага DLL берётся из каталога exe, код {code:X?}"
    );
    let out = Command::new(&with).output().unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    assert!(String::from_utf8_lossy(&out.stdout).contains(env!("CARGO_PKG_VERSION")));
    let _ = std::fs::remove_dir_all(&d);
}
