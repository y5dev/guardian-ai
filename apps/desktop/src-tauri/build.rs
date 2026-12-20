fn main() {
    // Узкий allowlist: UI видит только перечисленные команды (УГ-18).
    let attrs = tauri_build::Attributes::new()
        .app_manifest(tauri_build::AppManifest::new().commands(&["service_status"]));
    tauri_build::try_build(attrs).expect("tauri build");
}
