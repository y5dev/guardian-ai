// Проверки УГ-18 по конфигу без линковки tauri (на Windows тестовый exe с tauri требует manifest).
#[test]
fn csp_is_strict() {
    let conf = include_str!("../tauri.conf.json");
    let csp = conf.split("\"csp\"").nth(1).expect("csp задан");
    assert!(csp.contains("default-src 'self'"));
    assert!(!csp.contains("unsafe-"));
    assert!(!csp.contains("http://*") && !csp.contains("https:") && !csp.contains(" *"));
}

#[test]
fn no_risky_capabilities_or_devtools() {
    let caps = include_str!("../capabilities/default.json");
    for bad in ["shell", "fs:", "http:", "opener", "core:default"] {
        assert!(!caps.contains(bad), "capability {bad}");
    }
    assert!(!include_str!("../Cargo.toml").contains("devtools"));
}
