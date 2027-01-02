// Проверки УГ-18 по конфигу без линковки tauri (на Windows тестовый exe с tauri требует manifest).
// JSON разбирается serde_json и сверяются значения полей: другое форматирование или порядок ключей проверку не обходят.
use serde_json::{json, Value};
use std::path::Path;

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const PERMISSIONS: [&str; 18] = [
    "allow-service-status",
    "allow-latest-report",
    "allow-rescan",
    "allow-cancel-scan",
    "allow-notify-prefs",
    "allow-enable-firewall",
    "allow-action-log",
    "allow-history",
    "allow-clear-history",
    "allow-export-data",
    "allow-forget-device",
    "allow-threat-data",
    "allow-threat-data-on",
    "allow-threat-data-off",
    "allow-update-status",
    "allow-update-checks-on",
    "allow-update-checks-off",
    "allow-update-install",
];
// Полный набор ключей: новое поле (devCsp, assetProtocol, capabilities, remote, webviews…) роняет проверку.
const SECURITY_KEYS: [&str; 3] = ["csp", "freezePrototype", "pattern"];
const CAPABILITY_KEYS: [&str; 5] = [
    "$schema",
    "description",
    "identifier",
    "permissions",
    "windows",
];

fn parse(text: &str) -> Value {
    serde_json::from_str(text).expect("валидный JSON")
}

fn conf() -> Value {
    parse(include_str!("../tauri.conf.json"))
}

fn caps() -> Value {
    parse(include_str!("../capabilities/default.json"))
}

fn keys(v: &Value) -> Vec<&str> {
    let mut k: Vec<&str> = v
        .as_object()
        .map_or(vec![], |m| m.keys().map(String::as_str).collect());
    k.sort_unstable();
    k
}

fn names(dir: &str) -> Vec<String> {
    let mut n: Vec<String> = std::fs::read_dir(Path::new(env!("CARGO_MANIFEST_DIR")).join(dir))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    n.sort();
    n
}

// Tauri подхватывает все файлы capabilities/ (и подкаталоги): кроме default.json там ничего нет.
fn check_caps_dir(names: &[String]) -> Result<(), String> {
    ensure(names == ["default.json"], "capabilities/")
}

// Tauri накладывает поверх tauri.conf.json tauri.<платформа>.conf.json(5), Tauri.<платформа>.toml и т.п.
fn check_config_files(names: &[String]) -> Result<(), String> {
    let tauri: Vec<&String> = names
        .iter()
        .filter(|n| n.to_lowercase().starts_with("tauri."))
        .collect();
    ensure(tauri == ["tauri.conf.json"], "файлы конфигурации Tauri")
}

fn ensure(ok: bool, what: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| what.to_string())
}

fn check_conf(c: &Value) -> Result<(), String> {
    let s = &c["app"]["security"];
    // Права окна — только из capabilities/default.json: встроенных capabilities в конфиге нет (SECURITY_KEYS).
    ensure(keys(s) == SECURITY_KEYS, "ключи app.security")?;
    ensure(s["csp"] == CSP, "csp")?;
    ensure(
        s["pattern"] == json!({ "use": "isolation", "options": { "dir": "../isolation" } }),
        "pattern",
    )?;
    ensure(s["freezePrototype"] == true, "freezePrototype")?;
    ensure(c["app"]["withGlobalTauri"] == false, "withGlobalTauri")?;
    // Окно создаётся в коде (lib.rs) с блокировкой внешней навигации; в конфиге окон и URL нет.
    ensure(c["app"]["windows"] == json!([]), "windows")?;
    // Без удалённого содержимого: фронтенд — локальная сборка, dev-сервер — localhost.
    ensure(c["build"]["frontendDist"] == "../dist", "frontendDist")?;
    ensure(c["build"]["devUrl"] == "http://localhost:1420", "devUrl")?;
    ensure(
        c["bundle"]["windows"]["webviewInstallMode"] == json!({ "type": "embedBootstrapper" }),
        "webviewInstallMode",
    )
}

fn check_caps(c: &Value) -> Result<(), String> {
    // Удалённым URL доступ к IPC не даётся: ключа remote нет (CAPABILITY_KEYS).
    ensure(keys(c) == CAPABILITY_KEYS, "ключи capability")?;
    ensure(c["windows"] == json!(["main"]), "windows")?;
    // Белый список: только команды приложения, без core:*, плагинов и уведомлений для окна.
    ensure(c["permissions"] == json!(PERMISSIONS), "permissions")
}

// Тот же JSON с обратным порядком ключей (сериализуется компактно — другое форматирование).
fn reordered(v: &Value) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .rev()
                .map(|(k, v)| (k.clone(), reordered(v)))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(reordered).collect()),
        _ => v.clone(),
    }
}

fn set(mut v: Value, pointer: &str, value: Value) -> Value {
    let (parent, key) = pointer.rsplit_once('/').unwrap();
    v.pointer_mut(parent).expect(parent)[key] = value;
    v
}

#[test]
fn config_is_locked_down() {
    check_conf(&conf()).unwrap();
    check_caps(&caps()).unwrap();
    check_caps_dir(&names("capabilities")).unwrap();
    check_config_files(&names(".")).unwrap();
}

#[test]
fn extra_capability_or_config_files_fail() {
    let with = |extra: &str| vec!["default.json".to_string(), extra.to_string()];
    for extra in ["extra.json", "remote.toml", "sub"] {
        assert!(check_caps_dir(&with(extra)).is_err(), "{extra}");
    }
    assert!(check_caps_dir(&[]).is_err());
    for extra in [
        "tauri.windows.conf.json",
        "tauri.windows.conf.json5",
        "tauri.linux.conf.json",
        "tauri.macos.conf.json",
        "tauri.conf.json5",
        "Tauri.toml",
        "Tauri.windows.toml",
    ] {
        let files = vec![
            "Cargo.toml".to_string(),
            "tauri.conf.json".to_string(),
            extra.to_string(),
        ];
        assert!(check_config_files(&files).is_err(), "{extra}");
    }
}

#[test]
fn equivalent_json_gives_same_result() {
    for (v, check) in [
        (conf(), check_conf as fn(&Value) -> Result<(), String>),
        (caps(), check_caps),
    ] {
        let compact = serde_json::to_string(&reordered(&v)).unwrap();
        check(&parse(&compact)).unwrap();
        let pretty = serde_json::to_string_pretty(&reordered(&v)).unwrap();
        check(&parse(&pretty)).unwrap();
    }
}

#[test]
fn weakened_config_fails() {
    let weak_csp = CSP.replace("script-src 'self'", "script-src 'self' 'unsafe-inline'");
    for (pointer, value) in [
        ("/app/security/csp", json!(weak_csp)),
        ("/app/security/csp", Value::Null),
        ("/app/security/devCsp", json!("default-src *")),
        (
            "/app/security/dangerousDisableAssetCspModification",
            json!(true),
        ),
        ("/app/security/pattern", json!({ "use": "brownfield" })),
        ("/app/security/freezePrototype", json!(false)),
        (
            "/app/security/capabilities",
            json!([{ "identifier": "x", "windows": ["*"], "permissions": ["core:default"] }]),
        ),
        ("/app/security/assetProtocol", json!({ "enable": true })),
        ("/app/withGlobalTauri", json!(true)),
        (
            "/app/windows",
            json!([{ "label": "main", "url": "https://example.com" }]),
        ),
        ("/build/frontendDist", json!("https://example.com")),
        ("/build/devUrl", json!("https://example.com")),
        ("/app/security/newField", json!(true)),
        (
            "/bundle/windows/webviewInstallMode",
            json!({ "type": "downloadBootstrapper" }),
        ),
    ] {
        assert!(
            check_conf(&set(conf(), pointer, value)).is_err(),
            "{pointer}"
        );
    }

    let mut extra = PERMISSIONS.map(Value::from).to_vec();
    extra.push(json!("core:default"));
    for (pointer, value) in [
        ("/windows", json!(["*"])),
        ("/windows", json!(["main", "other"])),
        ("/webviews", json!(["*"])),
        ("/remote", json!({ "urls": ["https://*.example.com"] })),
        ("/permissions", Value::Array(extra)),
        ("/permissions", json!(["notification:default"])),
        ("/permissions", Value::Null),
        ("/platforms", json!(["windows"])),
        ("/newField", json!(true)),
    ] {
        assert!(
            check_caps(&set(caps(), pointer, value)).is_err(),
            "{pointer}"
        );
    }
}

#[test]
fn no_devtools_and_single_plugin() {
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
fn isolation_feature_and_hook() {
    let manifest = include_str!("../Cargo.toml");
    assert!(manifest.contains(r#"tauri = { version = "2", features = ["isolation"] }"#));
    let hook = include_str!("../../isolation/index.js");
    assert!(hook.contains("window.__TAURI_ISOLATION_HOOK__"));
    assert!(hook.contains(
        r#"Object.freeze(["service_status", "latest_report", "rescan", "cancel_scan", "notify_prefs", "enable_firewall", "action_log", "history", "clear_history", "export_data", "forget_device", "threat_data", "threat_data_on", "threat_data_off", "update_status", "update_checks_on", "update_checks_off", "update_install"])"#
    ));
}
