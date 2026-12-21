mod nav;

use tauri::webview::NewWindowResponse;
use tauri::{WebviewUrl, WebviewWindowBuilder};

/// Состояние службы по защищённому каналу (`guardian_ipc`): сервер проверяется по SCM, ответ — по схеме.
/// Параметров нет; в UI уходит только код из фиксированного набора (текст — в `src/service.ts`):
/// `running`, `unavailable`, `foreign` — канал держит не служба (захват имени, УГ-02), это тревога.
/// `async` — не блокировать главный поток.
#[tauri::command(async)]
fn service_status() -> &'static str {
    link_code()
}

#[cfg(windows)]
fn link_code() -> &'static str {
    use guardian_ipc::pipe::{service_link, Link};
    match service_link() {
        Link::Running => "running",
        Link::Unavailable => "unavailable",
        Link::Foreign => "foreign",
    }
}

#[cfg(windows)]
fn report_code(rescan: bool) -> &'static str {
    use guardian_ipc::pipe::{latest_report, rescan as rescan_cmd, ReportReply};
    match if rescan {
        rescan_cmd()
    } else {
        latest_report()
    } {
        // Сам отчёт и прогресс покажет следующий PR (T-0022, десктоп); пока UI получает только код состояния.
        ReportReply::Answer(info) => guardian_ipc::state_code(info.state),
        ReportReply::Unavailable => "unavailable",
        ReportReply::Foreign => "foreign",
    }
}

#[cfg(not(windows))]
fn report_code(_rescan: bool) -> &'static str {
    "unavailable"
}

#[cfg(not(windows))]
fn link_code() -> &'static str {
    "unavailable"
}

/// Последний отчёт службы по тому же каналу. В UI уходит только код: состояние отчёта (`no_report` — отчёт не
/// строился, это не «в порядке»; `report`, `scan_running`, … — см. `guardian_ipc::state_code`), `unavailable`,
/// `foreign` (тревога). Отчёт и прогресс UI пока не получает; незнакомый код UI показывает как «не удалось получить».
#[tauri::command(async)]
fn latest_report() -> &'static str {
    report_code(false)
}

/// Повторная проверка: просьба службе, без параметров. Коды ответа те же, что у `latest_report`.
#[tauri::command(async)]
fn rescan() -> &'static str {
    report_code(true)
}

pub fn run() {
    // Devtools: в release-сборке выключены (cargo-фича `devtools` не включена).
    tauri::Builder::default()
        .setup(|app| {
            // Окно создаётся в коде, чтобы заблокировать внешнюю навигацию и window.open в ядре.
            // WebviewUrl::default() — frontendDist; devUrl берётся без фичи tauri/custom-protocol (её включает сборка релиза, см. installer/build.ps1).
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
        .invoke_handler(tauri::generate_handler![
            service_status,
            latest_report,
            rescan
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска Guardian AI");
}
