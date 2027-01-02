fn main() {
    // Узкий allowlist: UI видит только перечисленные команды (УГ-18).
    let attrs =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "service_status",
            "latest_report",
            "rescan",
            "cancel_scan",
            "notify_prefs",
            "notifications",
            "notifications_off",
            "notifications_on",
            "enable_firewall",
            "action_log",
            "history",
            "clear_history",
            "export_data",
            "forget_device",
            "threat_data",
            "threat_data_on",
            "threat_data_off",
        ]));
    tauri_build::try_build(attrs).expect("tauri build");
}
