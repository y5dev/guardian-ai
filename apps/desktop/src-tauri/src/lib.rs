mod nav;

use tauri::webview::NewWindowResponse;
use tauri::{WebviewUrl, WebviewWindowBuilder};

/// Состояние службы по защищённому каналу (`guardian_ipc`): сервер проверяется по SCM, ответ — по схеме.
/// Параметров нет; в UI уходит только строка из фиксированного набора. `async` — не блокировать главный поток.
#[tauri::command(async)]
fn service_status() -> &'static str {
    #[cfg(windows)]
    let up = guardian_ipc::pipe::service_running();
    #[cfg(not(windows))]
    let up = false;
    if up {
        "работает"
    } else {
        "недоступна — состояние неизвестно"
    }
}

pub fn run() {
    // Devtools: в release-сборке выключены (cargo-фича `devtools` не включена).
    tauri::Builder::default()
        .setup(|app| {
            // Окно создаётся в коде, чтобы заблокировать внешнюю навигацию и window.open в ядре.
            // WebviewUrl::default() — frontendDist; devUrl используется только в debug-сборке.
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("Guardian AI")
                .inner_size(960.0, 640.0)
                .on_navigation(|url| {
                    nav::is_local(url.scheme(), url.host_str(), cfg!(debug_assertions))
                })
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .build()?;
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![service_status])
        .run(tauri::generate_context!())
        .expect("ошибка запуска Guardian AI");
}
