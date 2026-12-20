/// Навигация только на локальное содержимое приложения; внешние адреса блокируются.
/// Без зависимости от tauri — тестируется отдельно (tests/nav.rs).
pub fn is_local(scheme: &str, host: Option<&str>, debug: bool) -> bool {
    match scheme {
        "tauri" => true,
        "http" | "https" => host == Some("tauri.localhost") || (debug && host == Some("localhost")),
        _ => false,
    }
}
