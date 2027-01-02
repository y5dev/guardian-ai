//! Жизненный цикл Windows-службы: start/stop, события питания (сон/пробуждение), сервер IPC для десктопа
//! (`guardian_ipc::pipe`) и подключение сборки отчёта: [`Scanner`] (проверка по запросу, отмена, ограничение
//! частоты) и перепроверка брандмауэра при смене сети — оба меняют отчёт только через `LiveReport` (T-0022).

use crate::anonymize::Identity;
use crate::baseline::{self, Baseline};
use crate::clock;
use crate::log::Log;
use crate::monitor::{self, Signal};
use crate::notifications::Notifications;
use crate::report_journal::Journal;
use crate::report_state::LiveReport;
use crate::report_store::ReportStore;
use crate::scan::{self, Scanner};
use crate::security_center::{self, Kind};
use guardian_ipc::pipe::{console_user, token_is_restricted, ClientPolicy, Server};
use guardian_ipc::{CloudDeviceState, HistoryPage, LocalData, ReportBackend};
use guardian_shared_types::{IpcError, NotificationChange, NotificationOff, ReportState};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, Instant};
use windows_service::service::{
    PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = guardian_ipc::SERVICE_NAME;

define_windows_service!(ffi_service_main, service_main);

/// Точка входа процесса в режиме службы (блокируется до остановки).
pub fn run() -> windows_service::Result<()> {
    service_dispatcher::start(SERVICE_NAME, ffi_service_main)
}

/// Каталоги журналов и отчётов в папке данных `known` (`CredentialStore::default_dir`: по известной папке Windows, а не по
/// переменной окружения). Папку узнать не удалось — код ошибки Win32; запасного пути нет.
fn data_dirs(known: Option<PathBuf>) -> Result<(PathBuf, PathBuf), u32> {
    let data = known.ok_or(windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND)?;
    Ok((data.join("logs"), data.join("reports")))
}

/// Каталог журналов. Неизвестен — пустой путь: такого каталога нет, и [`Log`] пишет в журнал событий Windows.
pub(crate) fn log_dir() -> PathBuf {
    data_dirs(crate::cloud_auth::store::CredentialStore::default_dir())
        .unwrap_or_default()
        .0
}

fn service_main(_args: Vec<OsString>) {
    let log = Log::new(&log_dir());
    if let Err(e) = serve(&log) {
        log_fatal(&log, &e);
    }
}

/// Только фиксированный текст и код ошибки ОС: текст ошибки может содержать пути и имя пользователя, а запасной
/// журнал Application читают все пользователи (DI-015). -1 — ошибка не от ОС.
fn log_fatal(log: &Log, e: &windows_service::Error) {
    let code = match e {
        windows_service::Error::Winapi(io) => io.raw_os_error().unwrap_or(-1),
        _ => -1,
    };
    log.line_code("fatal: service start failed", code);
}

/// Флаг `--dev-any-client` в ImagePath (его задаёт только администратор) отключает проверку пути и подписи
/// клиента — только в debug-сборке; в release флаг не читается.
fn ipc_policy() -> ClientPolicy {
    #[cfg(debug_assertions)]
    if std::env::args().any(|a| a == "--dev-any-client") {
        return ClientPolicy::DevAnyPath;
    }
    ClientPolicy::Installed
}

/// Данные на устройстве для экрана «Приватность» (T-0044): страницы истории — из хранилища отчётов, учётные данные
/// облака — файл `cloud_auth`. Только локальные файлы: `forget_device` в облако не обращается (отзыв через клиент
/// T-0146 — #330, T-0159).
struct LocalFiles {
    /// `None` — каталог данных не определён: всё включено, изменить нельзя.
    notifications: Option<Notifications>,
}

impl LocalData for LocalFiles {
    fn export_page(&self, client_sid: &str, offset: usize, budget: usize) -> Option<HistoryPage> {
        ReportStore::new(ReportStore::default_dir()?)
            .page(client_sid, offset, budget)
            .ok()
    }
    fn forget_device(&self) -> CloudDeviceState {
        let store = crate::cloud_auth::store::CredentialStore::default_dir()
            .map(crate::cloud_auth::store::CredentialStore::new);
        match store.map(|s| s.delete()) {
            Some(Ok(true)) => CloudDeviceState::Forgotten,
            Some(Ok(false)) => CloudDeviceState::None,
            _ => CloudDeviceState::Failed,
        }
    }
    fn notifications_off(&self, client_sid: &str) -> Vec<NotificationOff> {
        self.notifications
            .as_ref()
            .map(|n| n.off(client_sid))
            .unwrap_or_default()
    }
    fn set_notifications(
        &self,
        client_sid: &str,
        change: &NotificationChange,
    ) -> Result<Vec<NotificationOff>, IpcError> {
        self.notifications
            .as_ref()
            .ok_or(IpcError::NotSaved)?
            .set_now(client_sid, change)
    }
}

/// Сервер IPC до остановки службы. Имя канала занято (канал поднял кто-то другой) — пишем в журнал и пробуем снова.
fn ipc_thread(stop: Arc<AtomicBool>, reports: Scanner) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let log = Log::new(&log_dir());
        // ponytail: снимок — UUID на время работы службы; меняться будет, когда к IPC подключат сборщики.
        let files = LocalFiles {
            notifications: ReportStore::default_dir().map(|d| Notifications::new(d, log_dir())),
        };
        let Ok(snapshot) = guardian_ipc::new_uuid() else {
            log.line("ipc: no random source");
            return;
        };
        let policy = ipc_policy();
        if policy != ClientPolicy::Installed {
            log.line("ipc: dev mode, client path and signature are not checked");
        }
        let mut reported = false;
        while !stop.load(Ordering::Relaxed) {
            // Причину, если пользователь консоли не определён, пишет `serve` (при каждой её смене).
            let user = console_user().ok().map(|p| p.user_sid);
            match Server::create(guardian_ipc::PIPE_NAME, user.as_deref()) {
                Ok(server) => {
                    reported = false;
                    log.line(if token_is_restricted() {
                        "ipc: listening (restricted token)"
                    } else {
                        "ipc: listening (token is not restricted)"
                    });
                    let snap = || snapshot.clone();
                    if server
                        .serve(
                            console_user,
                            policy,
                            &snap,
                            &reports,
                            // Журнал действий пишет помощник исправлений; служба его только читает (T-0033).
                            &crate::journal::Reader(log_dir()),
                            &files,
                            &stop,
                            &|m| log.line(m),
                        )
                        .is_err()
                    {
                        log.line("ipc: pipe error");
                    }
                }
                Err(_) if !reported => {
                    log.line("ipc: pipe name taken or unavailable");
                    reported = true;
                }
                Err(_) => {}
            }
            if !stop.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_secs(1));
            }
        }
    })
}

/// Фоновый мониторинг (T-0037): расписание запускает обычную проверку; поток кончается по `Signal::Stop`.
fn monitor_thread(signals: mpsc::Receiver<Signal>, reports: Scanner) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        monitor::run(&signals, monitor::TICK, monitor::Timing::default(), || {
            reports.rescan().state == ReportState::ScanStarted
        })
    })
}

fn power_event_name(p: &PowerEventParam) -> &'static str {
    match p {
        PowerEventParam::Suspend => "power: suspend",
        PowerEventParam::ResumeAutomatic
        | PowerEventParam::ResumeSuspend
        | PowerEventParam::ResumeCritical => "power: resume",
        _ => "power: other",
    }
}

/// Исход перепроверки брандмауэра (без данных): сделано, не удалось (завис/упал) или место занято.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RecheckKind {
    Done,
    Failed,
    Busy,
}

impl RecheckKind {
    fn of<T>(got: &scan::Got<T>) -> Self {
        match got {
            scan::Got::Done(_) => Self::Done,
            scan::Got::Failed => Self::Failed,
            scan::Got::Busy => Self::Busy,
        }
    }
}

/// Что стало с вкладом в отчёт: заменил оценку; запомнен/отброшен как не новее; схема его отклонила.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Published {
    Updated,
    Kept,
    Rejected,
}

const RECHECK_DONE_UPDATED: &str = "netwatch: firewall rechecked, report updated";
const RECHECK_DONE_KEPT: &str = "netwatch: firewall rechecked, kept for the next report";
const RECHECK_FAILED_UPDATED: &str = "netwatch: firewall recheck failed, firewall marked unknown";
const RECHECK_FAILED_KEPT: &str = "netwatch: firewall recheck failed, kept for the next report";
const RECHECK_BUSY_UPDATED: &str =
    "netwatch: previous recheck still running, firewall marked unknown";
const RECHECK_BUSY_KEPT: &str =
    "netwatch: previous recheck still running, kept for the next report";
const RECHECK_REJECTED: &str = "netwatch: firewall recheck rejected";

/// Строка журнала перепроверки: только фиксированный текст, без данных (DI-015).
fn recheck_log_line(kind: RecheckKind, published: Published) -> &'static str {
    match (kind, published) {
        (_, Published::Rejected) => RECHECK_REJECTED,
        (RecheckKind::Done, Published::Updated) => RECHECK_DONE_UPDATED,
        (RecheckKind::Done, Published::Kept) => RECHECK_DONE_KEPT,
        (RecheckKind::Failed, Published::Updated) => RECHECK_FAILED_UPDATED,
        (RecheckKind::Failed, Published::Kept) => RECHECK_FAILED_KEPT,
        (RecheckKind::Busy, Published::Updated) => RECHECK_BUSY_UPDATED,
        (RecheckKind::Busy, Published::Kept) => RECHECK_BUSY_KEPT,
    }
}

fn status(
    state: ServiceState,
    accept: ServiceControlAccept,
    wait: Duration,
    exit_code: ServiceExitCode,
) -> ServiceStatus {
    ServiceStatus {
        service_type: ServiceType::OWN_PROCESS,
        current_state: state,
        controls_accepted: accept,
        exit_code,
        checkpoint: 0,
        wait_hint: wait,
        process_id: None,
    }
}

/// Итоговый статус при отказе от запуска: `SERVICE_STOPPED` с кодом. Для `com::init` — `ServiceSpecific(HRESULT)` (в SCM —
/// ошибка 1066).
fn failure_status(code: ServiceExitCode) -> ServiceStatus {
    status(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        Duration::default(),
        code,
    )
}

fn serve(log: &Log) -> windows_service::Result<()> {
    let (tx, rx) = mpsc::channel::<()>();
    let handler_log = Log::new(&log_dir());
    let (wake_tx, wake_rx) = mpsc::channel::<Signal>();
    let handler = move |ctrl| match ctrl {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = wake_tx.send(Signal::Stop);
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(p) => {
            handler_log.line(power_event_name(&p));
            if power_event_name(&p) == "power: resume" {
                let _ = wake_tx.send(Signal::Resumed);
            }
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, handler)?;
    let set = |state, accept, wait| {
        status_handle.set_service_status(status(state, accept, wait, ServiceExitCode::Win32(0)))
    };

    // Папка данных неизвестна — служба не работает: писать в другое место нельзя. Строка уходит в журнал событий Windows
    // (см. `log_dir`).
    let reports = match data_dirs(crate::cloud_auth::store::CredentialStore::default_dir()) {
        Ok((_, reports)) => reports,
        Err(code) => {
            log.line("fatal: data folder unknown");
            return status_handle.set_service_status(failure_status(ServiceExitCode::Win32(code)));
        }
    };

    // Безопасность COM — до любого WMI-запроса любого модуля (см. com.rs), но после `register`, чтобы сбой можно
    // было сообщить SCM. Не вышло — служба не стартует (иначе `wmi` задал бы процессу параметры по умолчанию,
    // пускающие входящие вызовы от кого угодно): `SERVICE_STOPPED` с кодом, а не ожидание таймаута 1053.
    let com = match crate::com::init() {
        Ok(com) => com,
        Err(hr) => {
            log.line_code("fatal: com security init failed", hr);
            return status_handle
                .set_service_status(failure_status(ServiceExitCode::ServiceSpecific(hr as u32)));
        }
    };

    // Состояние отчёта — один владелец (`LiveReport`): его меняют проверка по запросу и перепроверка брандмауэра.
    let live = Arc::new(LiveReport::new());
    let scan_live = live.clone();
    // Журнал отчётов (DI-011): политика записи — `Journal`; в журнал службы идёт только фиксированная строка.
    let saved_log = Log::new(&log_dir());
    let journal = Arc::new(Journal::new(reports.clone(), move |m| saved_log.line(m)));
    let offer_journal = journal.clone();
    // База фонового мониторинга — рядом с отчётами, под тем же ACL.
    let base = Arc::new(Baseline::load_logged(
        reports.join(baseline::FILE_NAME),
        |m| Log::new(&log_dir()).line(m),
    ));
    let delivery_base = base.clone();
    let threats = crate::threat_data::default_dir();
    let scanner = Scanner::new(
        live.clone(),
        Box::new(move |run| scan::full_scan(com, &scan_live, &base, threats.as_deref(), run)),
        Box::new(move |report| offer_journal.offer(report, Instant::now())),
    );
    scanner.watch_baseline(delivery_base);
    scanner.watch_history(crate::history::Reader::new(reports));
    if let Some(dir) = crate::threat_data::default_dir() {
        scanner.watch_threats(dir);
    }
    // Обновления программы (T-0116): без разрешения пользователя запросов нет; служба только скачивает, не ставит.
    let updates = crate::update_download::start(Log::new(&log_dir()));
    if let Some(u) = &updates {
        scanner.watch_updates(u.shared());
    }
    let ipc_stop = Arc::new(AtomicBool::new(false));
    let ipc = ipc_thread(ipc_stop.clone(), scanner.clone());
    let background = monitor_thread(wake_rx, scanner);
    // Смена сети → перепроверка брандмауэра (T-0026): результат заменяет устаревшую оценку в отчёте (более свежая
    // метка побеждает). Сбой запуска опроса NLM службу не останавливает (строка в журнале); в журнал идёт только
    // фиксированная строка.
    let watch_log = Log::new(&log_dir());
    let recheck_live = live.clone();
    let recheck_journal = journal.clone();
    let watch = {
        let w = crate::network_watch::start(
            com,
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(15 * 60),
            // Сбор — в потоке с пределом времени (`network_watch`): и брандмауэр, и Центр безопасности.
            move || {
                let fw = crate::firewall::collect(com);
                // Метка свежести — сразу после чтения брандмауэра, а не при публикации: полная проверка, прошедшая
                // между чтением и публикацией, не должна проиграть более старому чтению.
                let at = recheck_live.stamp();
                // Сторонний брандмауэр подтверждается так же, как при полной проверке.
                let wsc = security_center::collect(com, &Identity::from_system());
                scan::firewall_part(
                    &fw,
                    wsc.third_party(Kind::Firewall),
                    &clock::now(),
                    scan::new_id,
                )
                .map(|p| (at, p))
            },
            {
                let live = live.clone();
                move || live.stamp()
            },
            move |started, got| {
                // Не удалось (завис) или место занято (прежняя перепроверка висит) — прежний результат не свежий:
                // `check_failed`, а не «здорово»; метка — начало попытки. Исход различается строкой журнала.
                let kind = RecheckKind::of(&got);
                let published = scan::recheck_part(got, started, &clock::now(), scan::new_id)
                    .and_then(|(at, p)| live.publish_firewall(at, p, scan::new_id));
                let published = match published {
                    Ok(Some(r)) => {
                        // Перепроверка могла ухудшить статус: решение о записи — у журнала.
                        recheck_journal.offer(&r, Instant::now());
                        Published::Updated
                    }
                    Ok(None) => Published::Kept,
                    Err(_) => Published::Rejected,
                };
                watch_log.line(recheck_log_line(kind, published));
            },
        );
        if let Some(hr) = w.nlm_error {
            log.line_code("netwatch: nlm unavailable, timer only", hr);
        }
        w
    };
    // Облако (T-0146): выключено по умолчанию — тогда ни потока, ни транспорта, ни запроса. Иначе — свой поток,
    // не связанный с проверкой: сбой сети её не задерживает и итог не меняет. В журнал — фиксированные строки.
    let cloud = crate::cloud_auth::store::CredentialStore::default_dir().and_then(|dir| {
        let cloud_log = Log::new(&log_dir());
        crate::cloud_client::start(
            &crate::cloud_client::CONFIG,
            crate::winhttp::WinHttp::new,
            crate::cloud_auth::store::CredentialStore::new(dir),
            move |m| cloud_log.line(m),
        )
    });
    // Данные об уязвимостях (T-0155): без согласия поток только смотрит на файл согласия.
    let threats = crate::threat_data::start(Log::new(&log_dir()));
    log.line("service: started");
    set(
        ServiceState::Running,
        ServiceControlAccept::STOP
            | ServiceControlAccept::SHUTDOWN
            | ServiceControlAccept::POWER_EVENT,
        Duration::default(),
    )?;
    let _ = rx.recv(); // здесь будет основной цикл; пока ждём команду остановки
    set(
        ServiceState::StopPending,
        ServiceControlAccept::empty(),
        Duration::from_secs(20),
    )?;
    let _ = background.join(); // получил `Signal::Stop`; запуск проверки не блокирует
    ipc_stop.store(true, Ordering::Relaxed);
    let _ = ipc.join(); // не дольше опроса канала и таймаутов текущего клиента
    journal.flush_on_stop(Duration::from_secs(5)); // SCM ждёт: запись не дольше 5 с
    drop(watch); // отписка от NLM и остановка потока перепроверки
    drop(threats); // загрузка обрывается на ближайшей части, процесс разбора — сразу
    drop(updates); // загрузка обрывается на ближайшей части ответа
    drop(cloud); // поток облака выходит на ближайшем ожидании
    log.line("service: stopped");
    set(
        ServiceState::Stopped,
        ServiceControlAccept::empty(),
        Duration::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn fatal_logs_only_fixed_text_and_code() {
        let dir = std::env::temp_dir().join(format!("guardian-fatal-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log = Log::new(&dir);
        let secret = "C:\\Users\\alice\\AppData\\Local\\x.dat: access denied for alice";
        log_fatal(
            &log,
            &windows_service::Error::Winapi(std::io::Error::other(secret)),
        );
        log_fatal(
            &log,
            &windows_service::Error::Winapi(std::io::Error::from_raw_os_error(5)),
        );
        let text = std::fs::read_to_string(dir.join("agent.log")).unwrap();
        let _ = std::fs::remove_dir_all(&dir);
        assert!(!text.contains("alice") && !text.contains("Users"), "{text}");
        let lines: Vec<_> = text.lines().map(|l| l.split_once(' ').unwrap().1).collect();
        assert_eq!(
            lines,
            [
                "fatal: service start failed (code -1)",
                "fatal: service start failed (code 5)"
            ]
        );
    }

    #[test]
    fn com_init_failure_reports_stopped_with_service_specific_code() {
        let st = failure_status(ServiceExitCode::ServiceSpecific(0x8001_0119));
        assert_eq!(st.current_state, ServiceState::Stopped);
        assert_eq!(st.controls_accepted, ServiceControlAccept::empty());
        assert_eq!(st.exit_code, ServiceExitCode::ServiceSpecific(0x8001_0119));
        assert_eq!(st.wait_hint, Duration::default());
    }

    /// Папка данных неизвестна: код ошибки, а журнал по пустому пути файла не создаёт (запасного каталога нет).
    #[test]
    fn unknown_data_folder_is_an_error_without_files() {
        let got = data_dirs(None);
        assert_eq!(
            got,
            Err(windows_sys::Win32::Foundation::ERROR_PATH_NOT_FOUND)
        );
        Log::new(&got.unwrap_or_default().0).line("fatal: data folder unknown");
        assert!(!Path::new("agent.log").exists());
        let data = Path::new(r"X:\data").to_path_buf();
        assert_eq!(
            data_dirs(Some(data.clone())),
            Ok((data.join("logs"), data.join("reports")))
        );
    }

    /// Переменные `ProgramData`, `SystemDrive` и `SystemRoot` с другими путями не меняют каталоги. Окружение задаётся дочернему
    /// процессу — этому же тесту: менять его в процессе с другими потоками нельзя.
    #[test]
    fn program_data_variable_is_ignored() {
        const FAKE: &str = r"C:\guardian-fake-program-data";
        const EXPECT: &str = "GUARDIAN_TEST_DATA_DIRS";
        let expected = std::env::var(EXPECT);
        if expected.is_ok() {
            assert_eq!(std::env::var("ProgramData").as_deref(), Ok(FAKE));
            assert_eq!(std::env::var("SystemDrive").as_deref(), Ok("Q:"));
            crate::update::restore_system_env(); // как в `main`
        }
        let dirs = format!(
            "{}|{}",
            log_dir().display(),
            ReportStore::default_dir().expect("ProgramData").display()
        );
        if let Ok(expected) = expected {
            assert_eq!(dirs, expected);
            return;
        }
        assert!(
            dirs.contains(r"\GuardianAI\logs|") && dirs.ends_with(r"\GuardianAI\reports"),
            "{dirs}"
        );
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "service::tests::program_data_variable_is_ignored",
                "--exact",
            ])
            .env("ProgramData", FAKE)
            .env("SystemDrive", "Q:")
            .env("SystemRoot", r"Q:\Windows")
            .env(EXPECT, &dirs)
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(out.status.success() && text.contains("1 passed"), "{text}");
    }

    #[test]
    fn recheck_log_lines_differ_per_outcome() {
        use std::collections::HashSet;
        let kinds = [RecheckKind::Done, RecheckKind::Failed, RecheckKind::Busy];
        let pubs = [Published::Updated, Published::Kept];
        let lines: HashSet<_> = kinds
            .iter()
            .flat_map(|k| pubs.iter().map(|p| recheck_log_line(*k, *p)))
            .collect();
        assert_eq!(lines.len(), 6, "{lines:?}");
        assert_eq!(
            recheck_log_line(RecheckKind::Done, Published::Updated),
            "netwatch: firewall rechecked, report updated"
        );
        // Failed не выдаёт себя за успех.
        assert!(!recheck_log_line(RecheckKind::Failed, Published::Updated).contains("rechecked"));
        for k in kinds {
            assert_eq!(recheck_log_line(k, Published::Rejected), RECHECK_REJECTED);
        }
        assert_eq!(RecheckKind::of(&scan::Got::<u8>::Busy), RecheckKind::Busy);
        assert_eq!(
            RecheckKind::of(&scan::Got::<u8>::Failed),
            RecheckKind::Failed
        );
        assert_eq!(RecheckKind::of(&scan::Got::Done(1u8)), RecheckKind::Done);
    }

    #[test]
    fn power_events_are_named() {
        assert_eq!(
            power_event_name(&PowerEventParam::Suspend),
            "power: suspend"
        );
        assert_eq!(
            power_event_name(&PowerEventParam::ResumeAutomatic),
            "power: resume"
        );
    }
}
