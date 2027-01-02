fn main() {
    // Узкий allowlist: UI видит только перечисленные команды (УГ-18).
    let attrs =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "service_status",
            "latest_report",
            "rescan",
            "cancel_scan",
            "notify_prefs",
            "enable_firewall",
            "action_log",
            "history",
            "clear_history",
            "export_data",
            "forget_device",
            "cloud_status",
        ]));
    tauri_build::try_build(attrs).expect("tauri build");
}
