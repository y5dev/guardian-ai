//! Жизненный цикл Windows-службы: start/stop, события питания (сон/пробуждение) и сервер IPC для десктопа
//! (`guardian_ipc::pipe`). Логики сбора состояния нет.

use crate::log::Log;
use guardian_ipc::pipe::{console_user, token_is_restricted, ClientPolicy, Server};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;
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

fn log_dir() -> PathBuf {
    PathBuf::from(std::env::var_os("ProgramData").unwrap_or_else(|| "C:\\ProgramData".into()))
        .join("GuardianAI")
        .join("logs")
}

fn service_main(_args: Vec<OsString>) {
    let log = Log::new(&log_dir());
    // Безопасность COM — до любого WMI-запроса любого модуля (см. com.rs). Не вышло — служба не стартует:
    // иначе `wmi` задаст процессу параметры по умолчанию, пускающие входящие вызовы от кого угодно.
    if let Err(hr) = crate::com::init() {
        log.line_code("fatal: com security init failed", hr);
        return;
    }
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

/// Сервер IPC до остановки службы. Имя канала занято (канал поднял кто-то другой) — пишем в журнал и пробуем снова.
fn ipc_thread(stop: Arc<AtomicBool>) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let log = Log::new(&log_dir());
        // ponytail: снимок — UUID на время работы службы; меняться будет, когда к IPC подключат сборщики.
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
                        .serve(console_user, policy, &snap, &stop, &|m| log.line(m))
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

fn power_event_name(p: &PowerEventParam) -> &'static str {
    match p {
        PowerEventParam::Suspend => "power: suspend",
        PowerEventParam::ResumeAutomatic
        | PowerEventParam::ResumeSuspend
        | PowerEventParam::ResumeCritical => "power: resume",
        _ => "power: other",
    }
}

fn serve(log: &Log) -> windows_service::Result<()> {
    let (tx, rx) = mpsc::channel::<()>();
    let handler_log = Log::new(&log_dir());
    let handler = move |ctrl| match ctrl {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            let _ = tx.send(());
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::PowerEvent(p) => {
            handler_log.line(power_event_name(&p));
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    };
    let status_handle = service_control_handler::register(SERVICE_NAME, handler)?;
    let set = |state, accept, wait| {
        status_handle.set_service_status(ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: wait,
            process_id: None,
        })
    };

    let ipc_stop = Arc::new(AtomicBool::new(false));
    let ipc = ipc_thread(ipc_stop.clone());
    // Смена сети → перепроверка брандмауэра (T-0026). Сбой запуска опроса NLM службу не останавливает (строка в
    // журнале). Состояние пока никуда не сохраняется (хранилища снимков в службе ещё нет): в журнал идёт только
    // фиксированная строка.
    let watch_log = Log::new(&log_dir());
    let watch = crate::com::init().ok().map(|com| {
        let w = crate::network_watch::start(
            com,
            Duration::from_secs(5),
            Duration::from_secs(2),
            Duration::from_secs(15 * 60),
            move |_| watch_log.line("netwatch: firewall rechecked"),
        );
        if let Some(hr) = w.nlm_error {
            log.line_code("netwatch: nlm unavailable, timer only", hr);
        }
        w
    });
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
    ipc_stop.store(true, Ordering::Relaxed);
    let _ = ipc.join(); // не дольше опроса канала и таймаутов текущего клиента
    drop(watch); // отписка от NLM и остановка потока перепроверки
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
