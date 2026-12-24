//! Собранный `guardian-agent.exe` (ADR 0003, «Требования к PR 3»): манифест приложения внутри exe, зависимые DLL только
//! из System32, а подкоманда `update` вне `%ProgramFiles%\GuardianAI` или с лишними параметрами отказывает.
#![cfg(all(windows, target_env = "msvc"))]

const EXE: &str = env!("CARGO_BIN_EXE_guardian-agent");

/// `DependentLoadFlags` из `IMAGE_LOAD_CONFIG_DIRECTORY64` (смещение 78) — по заголовкам PE.
fn dependent_load_flags(b: &[u8]) -> u16 {
    let u16_at = |o: usize| u16::from_le_bytes([b[o], b[o + 1]]);
    let u32_at = |o: usize| u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]]);
    let pe = u32_at(0x3c) as usize;
    assert_eq!(&b[pe..pe + 4], b"PE\0\0");
    let coff = pe + 4;
    let (sections, opt_size) = (u16_at(coff + 2) as usize, u16_at(coff + 16) as usize);
    let opt = coff + 20;
    assert_eq!(u16_at(opt), 0x20b, "PE32+");
    // Каталог данных 10 — IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG.
    let rva = u32_at(opt + 112 + 10 * 8);
    let off = (0..sections)
        .find_map(|i| {
            let s = opt + opt_size + i * 40;
            let (vsize, va, raw) = (u32_at(s + 8), u32_at(s + 12), u32_at(s + 20));
            (rva >= va && rva < va + vsize).then(|| (rva - va + raw) as usize)
        })
        .expect("load config в секции");
    assert!(u32_at(off) >= 80, "load config без DependentLoadFlags");
    u16_at(off + 78)
}

#[test]
fn exe_loads_dependencies_only_from_system32_and_has_embedded_manifest() {
    let b = std::fs::read(EXE).unwrap();
    assert_eq!(
        dependent_load_flags(&b),
        0x800,
        "LOAD_LIBRARY_SEARCH_SYSTEM32"
    );
    let has = |s: &[u8]| b.windows(s.len()).any(|w| w == s);
    assert!(
        has(b"<assembly") && has(b"asInvoker"),
        "манифест приложения встроен в exe"
    );
    assert!(!has(b"requireAdministrator"));
}

#[test]
fn update_outside_install_dir_is_refused() {
    for args in [
        &["update"][..],
        &["update", "extra"],
        &["update", "--force"],
    ] {
        let out = std::process::Command::new(EXE).args(args).output().unwrap();
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        let err = String::from_utf8_lossy(&out.stderr);
        assert!(err.contains("Place"), "{args:?}: {err}");
    }
}
