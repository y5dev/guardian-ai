// Проверки УГ-18 по конфигу без линковки tauri (на Windows тестовый exe с tauri требует manifest).
// JSON разбирается serde_json и сверяются значения полей: другое форматирование или порядок ключей проверку не обходят.
use serde_json::{json, Value};

const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src ipc: http://ipc.localhost; object-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";
const PERMISSIONS: [&str; 7] = [
    "allow-service-status",
    "allow-latest-report",
    "allow-rescan",
    "allow-cancel-scan",
    "allow-notify-change",
    "allow-enable-firewall",
    "allow-action-log",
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

fn ensure(ok: bool, what: &str) -> Result<(), String> {
    ok.then_some(()).ok_or_else(|| what.to_string())
}

fn check_conf(c: &Value) -> Result<(), String> {
    let s = &c["app"]["security"];
    ensure(s["csp"] == CSP, "csp")?;
    ensure(s["devCsp"].is_null(), "devCsp")?;
    ensure(
        s["dangerousDisableAssetCspModification"].is_null(),
        "dangerousDisableAssetCspModification",
    )?;
    ensure(
        s["pattern"] == json!({ "use": "isolation", "options": { "dir": "../isolation" } }),
        "pattern",
    )?;
    ensure(s["freezePrototype"] == true, "freezePrototype")?;
    // Права окна — только из capabilities/default.json, без встроенных в конфиг.
    ensure(s["capabilities"].is_null(), "capabilities")?;
    ensure(s["assetProtocol"].is_null(), "assetProtocol")?;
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
    ensure(c["windows"] == json!(["main"]), "windows")?;
    ensure(c["webviews"].is_null(), "webviews")?;
    // Удалённым URL доступ к IPC не даётся.
    ensure(c["remote"].is_null(), "remote")?;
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
        r#"Object.freeze(["service_status", "latest_report", "rescan", "cancel_scan", "notify_change", "enable_firewall", "action_log"])"#
    ));
}
