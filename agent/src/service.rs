//! Жизненный цикл Windows-службы: start/stop и события питания (сон/пробуждение). Логики сбора состояния нет.

use crate::log::Log;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::mpsc;
use std::time::Duration;
use windows_service::service::{
    PowerEventParam, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
    ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
use windows_service::{define_windows_service, service_dispatcher};

pub const SERVICE_NAME: &str = "GuardianAI";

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
    if let Err(e) = serve(&log) {
        log.line(&format!("fatal: {e}"));
    }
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
        Duration::from_secs(10),
    )?;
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
