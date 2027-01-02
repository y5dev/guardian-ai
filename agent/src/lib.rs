//! Локальное ядро Guardian AI (Windows-служба): сборщики состояния защиты, состояние отчёта (`report_state`),
//! полная проверка по запросу с отменой и ограничением частоты (`scan`), помощник безопасных исправлений из
//! закрытого перечня (`actions`, отдельный exe `guardian-fix` с окном UAC; служба только читает его журнал `journal`),
//! жизненный цикл службы и IPC для десктопа.

pub mod access;
pub mod actions;
pub mod anonymize;
pub mod autostart;
pub mod baseline;
#[cfg(test)]
mod build_time;
pub mod clock;
pub mod cloud_auth;
pub mod cloud_client;
pub mod cloud_events;
#[cfg(windows)]
pub mod com;
pub mod defender;
pub mod firewall;
pub mod history;
#[cfg(windows)]
pub mod identity;
pub mod journal;
pub mod log;
mod long_path;
pub mod monitor;
pub mod network;
pub mod network_watch;
pub mod notifications;
pub mod owner;
pub mod part;
pub mod process;
pub mod programs;
pub mod release_pins;
pub mod report_journal;
pub mod report_state;
pub mod report_store;
pub mod scan;
pub mod security_center;
#[cfg(windows)]
pub mod service;
pub mod signature;
pub mod smartscreen;
pub mod threat_data;
pub mod threat_parse;
#[cfg(windows)]
pub mod threat_sandbox;
#[cfg(windows)]
mod trust_ffi;
#[cfg(windows)]
pub mod update;
pub mod update_download;
pub mod update_manifest;
#[cfg(test)]
mod version_resource;
pub mod windows_update;
#[cfg(windows)]
pub mod winhttp;

/// Имя компонента для логов и диагностики.
pub fn name() -> &'static str {
    "guardian-agent"
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_stable() {
        assert_eq!(super::name(), "guardian-agent");
    }
}
