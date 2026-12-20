mod nav;

/// Заглушка: подключение к службе появится позже (IPC со службой — отдельный тикет).
#[tauri::command]
fn service_status() -> &'static str {
    "не подключена"
}

pub fn run() {
    // Devtools: в release-сборке выключены (cargo-фича `devtools` не включена).
    tauri::Builder::default()
        .plugin(
            tauri::plugin::Builder::<tauri::Wry, ()>::new("nav-guard")
                .on_navigation(|_, url| {
                    nav::is_local(url.scheme(), url.host_str(), cfg!(debug_assertions))
                })
                .build(),
        )
        .invoke_handler(tauri::generate_handler![service_status])
        .run(tauri::generate_context!())
        .expect("ошибка запуска Guardian AI");
}
