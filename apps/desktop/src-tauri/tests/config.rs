// Проверки УГ-18 по конфигу без линковки tauri (на Windows тестовый exe с tauri требует manifest).
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

#[test]
fn csp_is_exact() {
    let conf = include_str!("../tauri.conf.json");
    assert!(conf.contains(&format!("\"csp\": \"{CSP}\"")));
    assert!(!conf.contains("dangerousDisableAssetCspModification"));
    assert!(conf.contains("embedBootstrapper"));
    assert!(!conf.contains("downloadBootstrapper") && !conf.contains("fixedRuntime"));
}

#[test]
fn no_risky_capabilities_plugins_or_devtools() {
    let caps = include_str!("../capabilities/default.json");
    assert!(caps.contains("\"windows\": [\"main\"]"));
    for bad in [
        "shell",
        "fs:",
        "http:",
        "opener",
        "process",
        "updater",
        "core:default",
        "remote",
        "notification:",
    ] {
        assert!(!caps.contains(bad), "capability {bad}");
    }
    let manifest = include_str!("../Cargo.toml");
    assert!(!manifest.contains("devtools"));
    // Единственный плагин — уведомления (T-0035); показывает их ядро, окну прав на плагин не даётся (см. capabilities).
    let plugins: Vec<&str> = manifest
        .lines()
        .filter(|l| l.contains("tauri-plugin"))
        .collect();
    assert_eq!(plugins, ["tauri-plugin-notification = \"2\""]);
}

#[test]
fn isolation_pattern_is_enabled() {
    let conf = include_str!("../tauri.conf.json");
    assert!(
        conf.contains(r#""pattern": { "use": "isolation", "options": { "dir": "../isolation" } }"#)
    );
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.contains(r#"tauri = { version = "2", features = ["isolation"] }"#));
    let hook = include_str!("../../isolation/index.js");
    assert!(hook.contains("window.__TAURI_ISOLATION_HOOK__"));
    assert!(hook.contains(
        r#"Object.freeze(["service_status", "latest_report", "rescan", "cancel_scan", "notify_change", "enable_firewall", "action_log", "export_data", "forget_device"])"#
    ));
}
