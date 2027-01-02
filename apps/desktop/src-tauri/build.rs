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
            "threat_data",
            "threat_data_on",
            "threat_data_off",
            "update_status",
            "update_checks_on",
            "update_checks_off",
            "update_install",
        ]));
    tauri_build::try_build(attrs).expect("tauri build");
}
