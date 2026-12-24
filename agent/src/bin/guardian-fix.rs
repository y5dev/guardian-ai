//! Помощник исправлений Guardian (T-0033): `guardian-fix.exe <ActionId>`. Запускается из десктопа через окно UAC,
//! делает одно действие из закрытого перечня и выходит; итог — код выхода. Логика — `guardian_agent::actions`.
#![windows_subsystem = "windows"]

fn main() {
    #[cfg(windows)]
    std::process::exit(guardian_agent::actions::main() as i32);
    #[cfg(not(windows))]
    std::process::exit(guardian_ipc::fix::UNKNOWN_ACTION as i32);
}
