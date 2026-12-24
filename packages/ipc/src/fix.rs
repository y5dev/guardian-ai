//! Помощник исправлений `guardian-fix.exe` (T-0033): общий для помощника и десктопа договор о запуске и итоге.
//!
//! Служба работает без прав администратора и систему не меняет. Исправление — отдельный короткий запуск помощника
//! с манифестом `requireAdministrator`: десктоп запускает его через `ShellExecuteExW` с глаголом `runas`, и окно
//! UAC Windows — подтверждение пользователя вне WebView (УГ-03). Аргумент один — код действия из закрытого
//! перечня [`ActionId`]; объект действия помощник определяет сам свежим чтением системы. Итог — только код выхода
//! процесса из фиксированного набора ниже, без текста.

// data-inventory: DI-012 (docs/DATA_INVENTORY.md) — итог действия помощника (код выхода).

use guardian_shared_types::{ActionId, ActionOutcome};

/// Имя exe помощника; лежит в каталоге установки рядом со службой и десктопом.
pub const FIX_EXE: &str = "guardian-fix.exe";

/// Код выхода: аргумент не из перечня действий помощника (или аргументов не один). Ничего не делалось.
pub const UNKNOWN_ACTION: u32 = 50;

/// Итог ↔ код выхода. Коды не пересекаются с кодом паники Rust (101) и `STILL_ACTIVE` (259).
const CODES: [(ActionOutcome, u32); 9] = [
    (ActionOutcome::Done, 0),
    (ActionOutcome::AlreadyDone, 10),
    (ActionOutcome::NotApplicable, 11),
    (ActionOutcome::ManagedByPolicy, 12),
    (ActionOutcome::NotEffective, 20),
    (ActionOutcome::RolledBack, 21),
    (ActionOutcome::NoPermission, 30),
    (ActionOutcome::TooOften, 31),
    (ActionOutcome::Failed, 40),
];

pub fn exit_code(o: ActionOutcome) -> u32 {
    CODES.iter().find(|(x, _)| *x == o).map_or(40, |(_, c)| *c)
}

/// Итог по коду выхода; чужой код (паника, завершение извне, `UNKNOWN_ACTION`) — `None`: итог неизвестен.
pub fn outcome(code: u32) -> Option<ActionOutcome> {
    CODES.iter().find(|(_, c)| *c == code).map(|(o, _)| *o)
}

/// Аргумент командной строки помощника — код действия из схемы. `match` без `_`: новое действие не соберётся, пока
/// здесь не решат, как его передавать.
pub fn arg(id: ActionId) -> &'static str {
    match id {
        ActionId::EnableFirewall => "enable_firewall",
        ActionId::EnableDefenderRealtime => "enable_defender_realtime",
        ActionId::UpdateDefenderSignatures => "update_defender_signatures",
    }
}

/// Разбор аргумента помощника: только точное совпадение с кодом из перечня.
pub fn parse_arg(s: &str) -> Option<ActionId> {
    [
        ActionId::EnableFirewall,
        ActionId::EnableDefenderRealtime,
        ActionId::UpdateDefenderSignatures,
    ]
    .into_iter()
    .find(|a| arg(*a) == s)
}

/// Чем кончился запуск помощника для десктопа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Launch {
    /// Помощник отработал и вернул итог из набора.
    Finished(ActionOutcome),
    /// Пользователь отказал в окне UAC — помощник не запускался, ничего не изменено.
    Cancelled,
    /// Помощника нет рядом с десктопом или Windows не запустила его.
    NotStarted,
    /// Запустился, но итог неизвестен: не дождались, чужой код выхода.
    Unknown,
}

/// Сколько десктоп ждёт помощника: у каждого шага помощника свой предел, шагов конечное число.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Запуск помощника через окно UAC (`runas`) и ожидание итога. Путь — `guardian-fix.exe` в каталоге этого exe
/// (каталог установки: служба пускает по IPC только десктоп оттуда). Параметр — только код действия.
#[cfg(windows)]
pub fn launch(id: ActionId) -> Launch {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_CANCELLED, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};
    use windows_sys::Win32::UI::Shell::{
        ShellExecuteExW, SEE_MASK_FLAG_NO_UI, SEE_MASK_NOASYNC, SEE_MASK_NOCLOSEPROCESS,
        SHELLEXECUTEINFOW,
    };
    let wide = |s: &std::ffi::OsStr| s.encode_wide().chain(Some(0)).collect::<Vec<u16>>();
    let Some(helper) = std::env::current_exe()
        .ok()
        .map(|p| p.with_file_name(FIX_EXE))
        .filter(|p| p.is_file())
    else {
        return Launch::NotStarted;
    };
    let Some(dir) = helper.parent().map(|d| wide(d.as_os_str())) else {
        return Launch::NotStarted;
    };
    let (file, verb, params) = (
        wide(helper.as_os_str()),
        wide("runas".as_ref()),
        wide(arg(id).as_ref()),
    );
    // SAFETY: структура обнулена и заполнена указателями на буферы, живущие до конца функции; nShow 0 — SW_HIDE.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = verb.as_ptr();
    info.lpFile = file.as_ptr();
    info.lpParameters = params.as_ptr();
    info.lpDirectory = dir.as_ptr();
    // SAFETY: info валидна на время вызова.
    if unsafe { ShellExecuteExW(&mut info) } == 0 {
        // SAFETY: сразу после неудачного вызова.
        return if unsafe { GetLastError() } == ERROR_CANCELLED {
            Launch::Cancelled
        } else {
            Launch::NotStarted
        };
    }
    if info.hProcess.is_null() {
        return Launch::Unknown;
    }
    let mut code = 0u32;
    // SAFETY: hProcess — наш дескриптор процесса (SEE_MASK_NOCLOSEPROCESS), закрываем его ровно один раз.
    let done = unsafe {
        let done = WaitForSingleObject(info.hProcess, WAIT.as_millis() as u32) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        done
    };
    match (done, outcome(code)) {
        (true, Some(o)) => Launch::Finished(o),
        _ => Launch::Unknown,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exit_codes_are_distinct_and_round_trip() {
        let mut seen = std::collections::HashSet::new();
        for (o, c) in CODES {
            assert!(seen.insert(c), "код {c} повторяется");
            assert_eq!(exit_code(o), c);
            assert_eq!(outcome(c), Some(o));
        }
        // Паника, STILL_ACTIVE, неизвестное действие и прочее — итог неизвестен, а не «готово».
        for c in [1, 101, 259, UNKNOWN_ACTION, 0xC000_0005] {
            assert_eq!(outcome(c), None, "{c}");
        }
    }

    #[test]
    fn argument_is_an_exact_code_from_the_list() {
        for id in [
            ActionId::EnableFirewall,
            ActionId::EnableDefenderRealtime,
            ActionId::UpdateDefenderSignatures,
        ] {
            assert_eq!(parse_arg(arg(id)), Some(id));
            // Код совпадает с именем в схеме.
            assert_eq!(
                serde_json::to_value(id).unwrap(),
                serde_json::Value::from(arg(id))
            );
        }
        for bad in [
            "",
            "Enable_Firewall",
            "enable_firewall ",
            "enable_firewall;netsh",
            "disable_firewall",
            "C:\\Windows\\System32\\cmd.exe",
        ] {
            assert_eq!(parse_arg(bad), None, "{bad}");
        }
    }
}
