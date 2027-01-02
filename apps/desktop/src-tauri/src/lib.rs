mod answer;
#[cfg(windows)]
mod confirm;
mod export;
mod nav;
#[cfg(windows)]
mod startup;

use std::path::PathBuf;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use answer::{only, Answer};
use guardian_notify::{Prefs, State};

use tauri::ipc::{InvokeBody, Request};
use tauri::webview::NewWindowResponse;
use tauri::{AppHandle, Manager, WebviewUrl, WebviewWindowBuilder};
use tauri_plugin_notification::NotificationExt;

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
fn latest_report(app: AppHandle) -> Answer {
    fetch_latest(&app)
}

fn fetch_latest(app: &AppHandle) -> Answer {
    observed(app, ask_latest())
}

fn ask_latest() -> Answer {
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
fn rescan(app: AppHandle) -> Answer {
    #[cfg(windows)]
    {
        observed(&app, answer::report_answer(guardian_ipc::pipe::rescan()))
    }
    #[cfg(not(windows))]
    {
        observed(&app, only("unavailable"))
    }
}

/// Отмена идущей проверки, без параметров. `scan_canceled` в ответе — просьба принята: идущий этап дорабатывает,
/// проверка закончится позже (её состояние — `latest_report`). Проверку после отменённой отменить нельзя.
#[tauri::command(async)]
fn cancel_scan(app: AppHandle) -> Answer {
    #[cfg(windows)]
    {
        observed(
            &app,
            answer::report_answer(guardian_ipc::pipe::cancel_scan()),
        )
    }
    #[cfg(not(windows))]
    {
        observed(&app, only("unavailable"))
    }
}

/// Уведомления (T-0040): решение «состояние сменилось» принимает ядро по отчётам, которые само получает от службы
/// (см. `guardian_notify`), что выключено — по словам службы (T-0196). Окно присылает только тихие часы, частоту и
/// отметки. Плагин вызывается из ядра: у окна прав на плагин нет.
struct Notices {
    state: Mutex<State>,
    path: PathBuf,
}

/// Как часто ядро само спрашивает отчёт, пока приложение открыто (в минутах). Ожидающее (тихие часы, частота)
/// проверяется раз в минуту.
const POLL_MINUTES: u32 = 15;

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// Минута местных суток — для тихих часов.
#[cfg(windows)]
fn local_minute() -> Option<u16> {
    use windows_sys::Win32::Foundation::SYSTEMTIME;
    use windows_sys::Win32::System::SystemInformation::GetLocalTime;
    let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
    // Безопасность: функция только заполняет переданную структуру.
    unsafe { GetLocalTime(&mut t) };
    Some(t.wHour * 60 + t.wMinute)
}

#[cfg(not(windows))]
fn local_minute() -> Option<u16> {
    None
}

/// Изменить состояние уведомлений, показать готовое и сохранить.
fn with_notices<T>(app: &AppHandle, change: impl FnOnce(&mut State) -> T) -> T {
    let notices = app.state::<Notices>();
    let mut state = notices.state.lock().unwrap_or_else(|e| e.into_inner());
    let result = change(&mut state);
    let now = unix_now();
    if let Some(toast) = state.due(now, local_minute()) {
        let shown = app
            .notification()
            .builder()
            .title(toast.title)
            .body(&toast.body)
            .show()
            .is_ok();
        if shown {
            state.shown(&toast, now);
        }
    }
    // Не записалось (диск, права): после перезапуска уведомление может повториться.
    let _ = state.save(&notices.path);
    result
}

/// Отчёт из ответа службы учитывается до того, как уйти в окно. Сначала — что выключено: служба не ответила —
/// остаётся последнее, что она сказала этому процессу, а если не говорила ничего, включено всё.
fn observed(app: &AppHandle, answer: Answer) -> Answer {
    if let Some(report) = answer.get("report") {
        with_off(app, ask_off);
        with_notices(app, |s| s.observe(report));
    }
    answer
}

/// Порядок ответов службы о выключенных уведомлениях: более ранний ответ не затирает более поздний.
static OFF_ORDER: Mutex<()> = Mutex::new(());

/// Спросить службу и учесть, какие категории выключены.
fn with_off(app: &AppHandle, ask: impl FnOnce() -> Answer) -> Answer {
    let _order = OFF_ORDER.lock().unwrap_or_else(|e| e.into_inner());
    let answer = ask();
    if let Some(off) = answer::off_categories(&answer) {
        with_notices(app, |s| s.set_off(off));
    }
    answer
}

fn ask_off() -> Answer {
    #[cfg(windows)]
    {
        answer::off_answer(guardian_ipc::pipe::notifications_off().map(Ok))
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

/// Какие уведомления выключены у этой учётной записи и с какого времени — по словам службы, без параметров.
#[tauri::command(async)]
fn notifications(app: AppHandle) -> Answer {
    with_off(&app, ask_off)
}

/// Выключить категорию или все (`{"category": код}`, другие аргументы — `bad_request`). Сначала системное окно
/// подтверждения из ядра; отказ — `cancelled`, к службе обращения нет.
#[tauri::command(async)]
fn notifications_off(app: AppHandle, request: Request<'_>) -> Answer {
    change_notifications(&app, &request, false)
}

/// Включить обратно, с тем же аргументом и без подтверждения.
#[tauri::command(async)]
fn notifications_on(app: AppHandle, request: Request<'_>) -> Answer {
    change_notifications(&app, &request, true)
}

static OFF_PROMPT: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

fn change_notifications(app: &AppHandle, request: &Request<'_>, enabled: bool) -> Answer {
    let InvokeBody::Json(args) = request.body() else {
        return only("bad_request");
    };
    #[cfg(windows)]
    {
        let Some(category) = answer::choice(args) else {
            return only("bad_request");
        };
        let Ok(change) = guardian_ipc::Change::new(category, enabled) else {
            return only("bad_request");
        };
        let send = || {
            with_off(app, || {
                answer::off_answer(guardian_ipc::pipe::set_notifications(change))
            })
        };
        if enabled {
            return send();
        }
        let owner = app
            .get_webview_window("main")
            .and_then(|w| w.hwnd().ok())
            .map_or(std::ptr::null_mut(), |h| h.0);
        answer::one_prompt(&OFF_PROMPT, answer::PROMPT_GAP, || {
            answer::turn_off(|| confirm::ask(owner, category), send)
        })
    }
    #[cfg(not(windows))]
    {
        let _ = (app, args, enabled, &OFF_PROMPT);
        only("unavailable")
    }
}

/// Настройки уведомлений из окна (без категорий: их хранит служба). Возвращает число уведомлений, показанных за 30 дней (локальная метрика).
#[tauri::command(async)]
fn notify_prefs(app: AppHandle, prefs: Prefs) -> u32 {
    with_notices(&app, |s| {
        s.set_prefs(prefs);
    });
    with_notices(&app, |s| s.shown_30d(unix_now()))
}

/// Фон: раз в минуту — показать отложенное, раз в [`POLL_MINUTES`] — взять свежий отчёт службы.
fn watch(app: AppHandle) {
    for minute in 1u32..=u32::MAX {
        std::thread::sleep(Duration::from_secs(60));
        if minute % POLL_MINUTES == 0 {
            fetch_latest(&app);
        } else {
            with_notices(&app, |_| ());
        }
    }
}

/// Нажатие на уведомление открывает окно на «Главных проблемах» (инцидент и рекомендация). Ссылок наружу и действий
/// в уведомлении нет (УГ-17).
fn open_problems(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.unminimize();
        let _ = window.set_focus();
        let _ = window.eval("location.hash = 'problems'");
    }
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
/// файл учётных данных; в облако запрос не уходит (отзыв — #330, T-0159). Ответ — `forgotten`, `none`, `failed`,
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

/// История находок за срок хранения (служба строит по своим отчётам), без параметров.
#[tauri::command(async)]
fn history() -> Answer {
    #[cfg(windows)]
    {
        answer::history_answer(guardian_ipc::pipe::history())
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

/// Экспорт истории отчётов, журнала действий и настроек в файл (T-0044), без аргументов. Путь выбирает пользователь
/// в окне сохранения ядра; настройки уведомлений — те, что хранит ядро (`notify.json`), выключенные — от службы. Ответ —
/// `{"state": "saved", "reports", "files", "unreadable"}`, `cancelled`, `unavailable`, `foreign` или `failed`
/// (прежний файл цел, временный удалён).
#[tauri::command(async)]
fn export_data(app: tauri::AppHandle) -> Answer {
    let off = with_off(&app, ask_off).get("off").cloned();
    let settings = {
        let notices = app.state::<Notices>();
        let state = notices.state.lock().unwrap_or_else(|e| e.into_inner());
        let prefs = serde_json::to_value(state.prefs()).unwrap_or_default();
        export::settings(prefs, off.unwrap_or_default())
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
    match export::save(&path, |mut out| {
        export::write(&mut out, fetch, &log, settings, now)
    }) {
        Ok(s) => {
            serde_json::json!({ "state": "saved", "reports": s.reports, "files": s.files, "unreadable": s.unreadable })
        }
        Err(code) => only(code),
    }
}

static CLEAR_LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Удаление истории по запросу пользователя: тот же помощник `guardian-fix.exe` и окно UAC (УГ-05), без параметров.
#[tauri::command(async)]
fn clear_history() -> Answer {
    let allowed = answer::fix_allowed(
        &mut CLEAR_LAST.lock().unwrap_or_else(|e| e.into_inner()),
        std::time::Instant::now(),
    );
    if !allowed {
        return only("too_often");
    }
    #[cfg(windows)]
    {
        answer::action_answer(guardian_ipc::fix::launch_clear_history())
    }
    #[cfg(not(windows))]
    {
        only("not_started")
    }
}

/// Согласие на загрузку данных об уязвимостях с CISA и NVD (T-0155), по словам службы: `on`, `off`, `unavailable`,
/// `foreign`. Без параметров.
#[tauri::command(async)]
fn threat_data() -> Answer {
    #[cfg(windows)]
    {
        answer::threat_data_answer(guardian_ipc::pipe::threat_data())
    }
    #[cfg(not(windows))]
    {
        only("unavailable")
    }
}

static CONSENT_LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

/// Дать согласие: помощник `guardian-fix.exe` и окно UAC (УГ-03: подтверждение вне WebView), без параметров.
#[tauri::command(async)]
fn threat_data_on() -> Answer {
    let allowed = answer::fix_allowed(
        &mut CONSENT_LAST.lock().unwrap_or_else(|e| e.into_inner()),
        std::time::Instant::now(),
    );
    if !allowed {
        return only("too_often");
    }
    set_threat_data(true)
}

/// Отозвать согласие: тем же путём, но без минутного ограничения — только общая для обеих команд пауза между окнами UAC.
#[tauri::command(async)]
fn threat_data_off() -> Answer {
    set_threat_data(false)
}

static CONSENT_PROMPT: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);

fn set_threat_data(on: bool) -> Answer {
    #[cfg(windows)]
    {
        answer::one_prompt(&CONSENT_PROMPT, answer::PROMPT_GAP, || {
            answer::action_answer(guardian_ipc::fix::launch_threat_data(on))
        })
    }
    #[cfg(not(windows))]
    {
        let _ = on;
        only("not_started")
    }
}

/// Единственный вход. Сначала права процесса (УГ-21), и только потом окно и связь со службой: порядок проверяет
/// tests/wiring.rs.
#[cfg(windows)]
pub fn run() {
    startup::start(guardian_ipc::elevation::current(), refuse, open);
}

#[cfg(not(windows))]
pub fn run() {
    open();
}

/// Сообщение и выход с ненулевым кодом.
#[cfg(windows)]
fn refuse(text: &str) {
    rfd::MessageDialog::new()
        .set_level(rfd::MessageLevel::Warning)
        .set_title("Guardian AI")
        .set_description(text)
        .show();
    std::process::exit(1);
}

fn open() {
    // Devtools: в release-сборке выключены (cargo-фича `devtools` не включена).
    tauri::Builder::default()
        .plugin(tauri_plugin_notification::init())
        .setup(|app| {
            let path = app.path().app_local_data_dir()?.join("notify.json");
            app.manage(Notices {
                state: Mutex::new(State::load(&path)),
                path,
            });
            let handle = app.handle().clone();
            app.notification().on_action(move |a| {
                if a.action_id() == "tap" {
                    open_problems(&handle);
                }
            })?;
            let handle = app.handle().clone();
            std::thread::spawn(move || watch(handle));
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
            notify_prefs,
            notifications,
            notifications_off,
            notifications_on,
            enable_firewall,
            action_log,
            history,
            clear_history,
            export_data,
            forget_device,
            threat_data,
            threat_data_on,
            threat_data_off
        ])
        .run(tauri::generate_context!())
        .expect("ошибка запуска Guardian AI");
}
