//! Локальное ядро Guardian AI (Windows-служба). Сейчас — каркас жизненного цикла: логики сбора состояния нет.

pub mod anonymize;
pub mod autostart;
#[cfg(windows)]
pub mod com;
pub mod defender;
pub mod firewall;
#[cfg(windows)]
pub mod identity;
pub mod log;
pub mod network;
pub mod network_watch;
pub mod part;
pub mod process;
pub mod programs;
pub mod report_store;
pub mod security_center;
#[cfg(windows)]
pub mod service;
pub mod signature;
#[cfg(windows)]
mod trust_ffi;
pub mod windows_update;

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
