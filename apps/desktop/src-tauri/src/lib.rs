mod answer;
mod export;
mod nav;
mod notify;

use answer::{only, Answer};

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

#[cfg(not(windows))]
fn link_code() -> &'static str {
    "unavailable"
}

/// Последний отчёт службы по тому же каналу и состояние проверки (прогресс идущей).
#[tauri::command(async)]
fn latest_report() -> Answer {
    #[cfg(windows)]
    {
        answer::report_answer(guardian_ipc::pipe::latest_report())
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

/// Повторная проверка: просьба службе, без параметров. Служба сама ограничивает частоту (`too_often`) и не
/// дублирует идущую проверку (`scan_running`).
#[tauri::command(async)]
fn rescan() -> Answer {
    #[cfg(windows)]
    {
        answer::report_answer(guardian_ipc::pipe::rescan())
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

/// Отмена идущей проверки, без параметров. `scan_canceled` в ответе — просьба принята: идущий этап дорабатывает,
/// проверка закончится позже (её состояние — `latest_report`). Проверку после отменённой отменить нельзя.
#[tauri::command(async)]
fn cancel_scan() -> Answer {
    #[cfg(windows)]
    {
        answer::report_answer(guardian_ipc::pipe::cancel_scan())
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

static LIMITER: std::sync::Mutex<notify::Limiter> = std::sync::Mutex::new(notify::Limiter::new());

/// Показать уведомление категории (`defender`, `firewall`, `windows_update`, `autostart`,
/// `third_party_av`). Текст задаётся здесь
/// по коду, UI текст не присылает; неизвестный код — `false`. Не чаще одного уведомления на категорию за 10 минут, сверх — `false` без показа. Плагин вызывается из ядра: у окна прав на плагин нет.
#[tauri::command(async)]
fn notify_change(app: tauri::AppHandle, category: String) -> bool {
    use tauri_plugin_notification::NotificationExt;
    let Some((title, body)) = notify::text(&category) else {
        return false;
    };
    let allowed = LIMITER
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .allow(&category, std::time::Instant::now());
    if !allowed {
        return false;
    }
    app.notification()
        .builder()
        .title(title)
        .body(body)
        .show()
        .is_ok()
}

static FIX_LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Исправление «включить брандмауэр»: запуск помощника `guardian-fix.exe` через окно UAC Windows (T-0033), без
/// параметров от UI. Код действия вшит здесь (закрытый перечень), объект помощник определяет сам свежим чтением
/// системы; служба в исправлении не участвует. Не чаще раза в минуту: сверх — `too_often` без запуска.
#[tauri::command(async)]
fn enable_firewall() -> Answer {
    let allowed = answer::fix_allowed(
        &mut FIX_LAST.lock().unwrap_or_else(|e| e.into_inner()),
        std::time::Instant::now(),
    );
    if !allowed {
        return only("too_often");
    }
    #[cfg(windows)]
    {
        answer::action_answer(guardian_ipc::fix::launch(
            guardian_ipc::ActionId::EnableFirewall,
        ))
    }
    #[cfg(not(windows))]
    {
        only("not_started")
    }
}

/// Журнал действий (пишет помощник, отдаёт служба), без параметров.
#[tauri::command(async)]
fn action_log() -> Answer {
    #[cfg(windows)]
    {
        answer::log_answer(guardian_ipc::pipe::action_log())
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

/// Удалить учётные данные облака с этого устройства (T-0044), без параметров. Только локально: служба удаляет свой
/// файл учётных данных; в облако запрос не уходит (сетевого клиента нет). Ответ — `forgotten`, `none`, `failed`,
/// `unavailable` или `foreign`.
#[tauri::command(async)]
fn forget_device() -> Answer {
    #[cfg(windows)]
    {
        answer::forget_answer(guardian_ipc::pipe::forget_device())
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

/// Экспорт истории отчётов, журнала действий и настроек в файл (T-0044). Путь выбирает пользователь в окне
/// сохранения ядра — UI путь не присылает; аргумент — только флаги уведомлений (проверены здесь и в хуке изоляции).
/// Ответ — `{"state": "saved", "reports", "files", "unreadable"}`, `cancelled`, `unavailable`, `foreign` или
/// `failed` (недописанный файл удалён).
#[tauri::command(async)]
fn export_data(app: tauri::AppHandle, notifications: serde_json::Value) -> Answer {
    let Some(settings) = export::settings(&notifications) else {
        return only("failed");
    };
    #[cfg(windows)]
    {
        export_to_file(&app, &settings)
    }
    #[cfg(not(windows))]
    {
        let _ = (app, settings);
        only("unavailable")
    }
}

#[cfg(windows)]
fn export_to_file(app: &tauri::AppHandle, settings: &serde_json::Value) -> Answer {
    use guardian_ipc::pipe::{action_log, export_history, ServiceReply};
    use tauri::Manager;
    // Журнал — до окна сохранения: службы нет — не спрашиваем путь зря.
    let log = match action_log() {
        ServiceReply::Answer(l) => serde_json::to_value(l).unwrap_or_default(),
        ServiceReply::Unavailable => return only("unavailable"),
        ServiceReply::Foreign => return only("foreign"),
    };
    let mut dialog = rfd::FileDialog::new()
        .set_title("Сохранить данные Guardian AI")
        .set_file_name("guardian-ai-export.json")
        .add_filter("JSON", &["json"]);
    if let Some(w) = app.get_webview_window("main") {
        dialog = dialog.set_parent(&w);
    }
    let Some(path) = dialog.save_file() else {
        return only("cancelled");
    };
    let Ok(file) = std::fs::File::create(&path) else {
        return only("failed");
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let fetch = |o| match export_history(o) {
        ServiceReply::Answer(p) => export::Fetch::Page(export::Page {
            reports: p
                .reports
                .iter()
                .filter_map(|r| serde_json::to_value(r).ok())
                .collect(),
            total: p.total,
            next: p.next,
        }),
        ServiceReply::Unavailable => export::Fetch::Unavailable,
        ServiceReply::Foreign => export::Fetch::Foreign,
    };
    let mut out = std::io::BufWriter::new(file);
    let r = export::write(&mut out, fetch, &log, settings, now).and_then(|s| {
        let f = out.into_inner().map_err(|_| "failed")?;
        f.sync_all().map_err(|_| "failed")?;
        Ok(s)
    });
    match r {
        Ok(s) => {
            serde_json::json!({ "state": "saved", "reports": s.reports, "files": s.files, "unreadable": s.unreadable })
        }
        Err(code) => {
            let _ = std::fs::remove_file(&path); // файл создан выше этим вызовом: недописанный не оставляем
            only(code)
        }
    }
}

pub fn run() {
    // Devtools: в release-сборке выключены (cargo-фича `devtools` не включена).
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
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
            rescan,
            cancel_scan,
            notify_change,
            enable_firewall,
            action_log,
            export_data,
            forget_device
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска Guardian AI");
}
