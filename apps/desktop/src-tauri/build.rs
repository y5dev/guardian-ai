fn main() {
    // Узкий allowlist: UI видит только перечисленные команды (УГ-18).
    let attrs =
        tauri_build::Attributes::new().app_manifest(tauri_build::AppManifest::new().commands(&[
            "service_status",
            "latest_report",
            "rescan",
            "cancel_scan",
            "notify_change",
            "enable_firewall",
            "action_log",
            "export_data",
            "forget_device",
        ]));
    tauri_build::try_build(attrs).expect("tauri build");
}
