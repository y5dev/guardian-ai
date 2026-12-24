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
