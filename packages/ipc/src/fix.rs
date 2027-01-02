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

/// Аргумент помощника «удалить историю проверок».
pub const CLEAR_HISTORY: &str = "clear_history";

/// Аргументы помощника: согласие на проверку обновлений программы (T-0116) и его отзыв.
pub const UPDATE_CHECKS_ON: &str = "update_checks_on";
pub const UPDATE_CHECKS_OFF: &str = "update_checks_off";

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
    /// Помощника нет рядом с десктопом, он не прошёл проверку пути и подписи ([`trusted_helper`]) или Windows не
    /// запустила его.
    NotStarted,
    /// Запустился, но итог неизвестен: не дождались, чужой код выхода.
    Unknown,
}

/// Сколько десктоп ждёт помощника: у каждого шага помощника свой предел, шагов конечное число.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// `%ProgramFiles%` по известной папке Windows (`SHGetKnownFolderPath`), а не по переменной среды: её задаёт
/// запустивший процесс.
#[cfg(windows)]
pub fn program_files() -> Option<std::path::PathBuf> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramFiles, SHGetKnownFolderPath};
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: выходной указатель валиден; строку освобождает CoTaskMemFree ниже в любом случае.
    let hr =
        unsafe { SHGetKnownFolderPath(&FOLDERID_ProgramFiles, 0, std::ptr::null_mut(), &mut p) };
    let out = (hr == 0 && !p.is_null()).then(|| {
        // SAFETY: функция вернула строку с завершающим нулём; читаем `len` символов до него.
        let len = (0..).take_while(|&i| unsafe { *p.add(i) } != 0).count();
        std::path::PathBuf::from(std::ffi::OsString::from_wide(unsafe {
            std::slice::from_raw_parts(p, len)
        }))
    });
    // SAFETY: память выделена SHGetKnownFolderPath (или null).
    unsafe { CoTaskMemFree(p as *const std::ffi::c_void) };
    out
}

/// `path` лежит внутри `root`: оба абсолютные, сравнение по компонентам без учёта регистра, после `root` — только
/// обычные имена (без `..`). Короткие имена 8.3 и другие записи того же пути не совпадут — это отказ, а не допуск.
#[cfg(windows)]
pub fn is_under(path: &std::path::Path, root: &std::path::Path) -> bool {
    use std::path::Component;
    let low = |c: Component| c.as_os_str().to_string_lossy().to_lowercase();
    let (mut p, r) = (path.components(), root.components());
    path.is_absolute()
        && root.is_absolute()
        && r.into_iter()
            .all(|rc| p.next().is_some_and(|pc| low(pc) == low(rc)))
        && p.clone().next().is_some()
        && p.all(|c| matches!(c, Component::Normal(_)))
}

/// Помощник можно запускать (T-0120): лежит под `program_files` (запись туда — только администраторам, файл не
/// подменить между проверкой и запуском) и подписан действительной подписью Authenticode **тем же сертификатом**,
/// что и `desktop` — так же служба проверяет десктоп (`pipe::signer`). Неподписанный десктоп не запускает ничего.
#[cfg(windows)]
pub fn trusted_helper(
    helper: &std::path::Path,
    desktop: &std::path::Path,
    program_files: &std::path::Path,
) -> bool {
    is_under(helper, program_files)
        && helper.is_file()
        && crate::pipe::signer(desktop)
            .is_some_and(|own| crate::pipe::signer(helper).as_deref() == Some(own.as_slice()))
}

/// Запуск помощника через окно UAC (`runas`) и ожидание итога. Путь — `guardian-fix.exe` в каталоге этого exe
/// (каталог установки: служба пускает по IPC только десктоп оттуда); до запуска — [`trusted_helper`]: не под
/// `%ProgramFiles%` или без подписи продукта — `NotStarted`, окно UAC не появляется. Параметр — только код действия.
#[cfg(windows)]
pub fn launch(id: ActionId) -> Launch {
    launch_arg(arg(id))
}

/// Удаление истории проверок по запросу пользователя: тем же помощником и с тем же окном UAC (УГ-05: ослабляет
/// видимость). Не действие из [`ActionId`]: правило движка и модель его рекомендовать не могут.
#[cfg(windows)]
pub fn launch_clear_history() -> Launch {
    launch_arg(CLEAR_HISTORY)
}

/// Согласие на проверку обновлений программы или отзыв — тем же помощником и с тем же окном UAC (УГ-03: решение о том, что
/// уходит с устройства, подтверждается вне WebView). Не действие из [`ActionId`].
#[cfg(windows)]
pub fn launch_update_checks(on: bool) -> Launch {
    launch_arg(if on {
        UPDATE_CHECKS_ON
    } else {
        UPDATE_CHECKS_OFF
    })
}

#[cfg(windows)]
fn launch_arg(action: &str) -> Launch {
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
    let Some(helper) = std::env::current_exe().ok().and_then(|me| {
        let helper = me.with_file_name(FIX_EXE);
        trusted_helper(&helper, &me, &program_files()?).then_some(helper)
    }) else {
        return Launch::NotStarted;
    };
    let Some(dir) = helper.parent().map(|d| wide(d.as_os_str())) else {
        return Launch::NotStarted;
    };
    let (file, verb, params) = (
        wide(helper.as_os_str()),
        wide("runas".as_ref()),
        wide(action.as_ref()),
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

    #[cfg(windows)]
    mod helper {
        use super::super::*;
        use std::path::{Path, PathBuf};
        use std::process::Command;

        fn tmp(name: &str) -> PathBuf {
            let d = std::env::temp_dir()
                .join(format!("guardian-fix-check-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        /// exe с действительной встроенной подписью (Microsoft, с меткой времени); на раннере есть PowerShell 7.
        fn signed_exe() -> Option<PathBuf> {
            let exe = program_files()?.join(r"PowerShell\7\pwsh.exe");
            if !exe.exists() {
                assert!(std::env::var_os("CI").is_none(), "в CI ожидается {exe:?}");
                eprintln!("пропуск: нет {exe:?}");
                return None;
            }
            Some(exe)
        }

        /// Подписать `file` новым самоподписанным сертификатом подписи кода (корень не доверен). Сертификат с ключом
        /// создаётся в хранилище текущего пользователя только на время подписи и сразу удаляется.
        fn sign_with_test_cert(file: &Path) {
            let script = "$ErrorActionPreference='Stop'; \
                Import-Module Microsoft.PowerShell.Security, PKI; \
                $c =New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Guardian AI test' \
                  -CertStoreLocation Cert:\\CurrentUser\\My -NotAfter (Get-Date).AddDays(1); \
                try { $null = Set-AuthenticodeSignature -LiteralPath $env:GUARDIAN_SIGN_FILE -Certificate $c; \
                  if ((Get-AuthenticodeSignature -LiteralPath $env:GUARDIAN_SIGN_FILE).SignerCertificate.Thumbprint -eq $c.Thumbprint) { 'signed' } } \
                finally { Remove-Item -LiteralPath (Join-Path Cert:\\CurrentUser\\My $c.Thumbprint) -DeleteKey }";
            let out = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", script])
                .env("GUARDIAN_SIGN_FILE", file)
                // Модули — из поставки Windows PowerShell, а не из PSModulePath запустившего (например, pwsh 7).
                .env_remove("PSModulePath")
                .output()
                .expect("powershell");
            assert_eq!(
                String::from_utf8_lossy(&out.stdout).trim(),
                "signed",
                "{}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        #[test]
        fn program_files_is_the_known_folder() {
            let pf = program_files().expect("Program Files");
            assert!(pf.is_absolute() && pf.is_dir(), "{pf:?}");
        }

        #[test]
        fn path_must_be_under_root() {
            let root = Path::new(r"C:\Program Files");
            assert!(is_under(
                Path::new(r"c:\program files\GuardianAI\guardian-fix.exe"),
                root
            ));
            for bad in [
                r"C:\Users\u\AppData\Local\Temp\GuardianAI\guardian-fix.exe",
                r"C:\Program Files (x86)\GuardianAI\guardian-fix.exe",
                r"C:\Program FilesX\guardian-fix.exe",
                r"C:\Program Files",
                r"C:\Program Files\..\Users\u\guardian-fix.exe",
                r"C:\PROGRA~1\GuardianAI\guardian-fix.exe",
                r"D:\Program Files\GuardianAI\guardian-fix.exe",
                r"\\server\share\Program Files\GuardianAI\guardian-fix.exe",
                r"Program Files\GuardianAI\guardian-fix.exe",
                r"guardian-fix.exe",
            ] {
                assert!(!is_under(Path::new(bad), root), "{bad}");
            }
        }

        /// Помощник вне `%ProgramFiles%` не запускается даже с подписью продукта.
        #[test]
        fn helper_outside_program_files_is_refused() {
            let Some(desktop) = signed_exe() else { return };
            let d = tmp("outside");
            let helper = d.join(FIX_EXE);
            std::fs::copy(&desktop, &helper).unwrap();
            // Та же подпись, что у «десктопа»: допускается, только если корнем объявлен этот каталог.
            assert!(trusted_helper(&helper, &desktop, &d));
            assert!(!trusted_helper(
                &helper,
                &desktop,
                &program_files().unwrap()
            ));
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Помощник без подписи продукта не запускается: без подписи, подписан тестовым сертификатом, изменён после
        /// подписи; и любой помощник — при неподписанном десктопе.
        #[test]
        fn helper_without_product_signature_is_refused() {
            let Some(desktop) = signed_exe() else { return };
            let d = tmp("unsigned");
            let helper = d.join(FIX_EXE);

            std::fs::copy(std::env::current_exe().unwrap(), &helper).unwrap();
            assert!(!trusted_helper(&helper, &desktop, &d), "без подписи");

            sign_with_test_cert(&helper);
            assert!(
                !trusted_helper(&helper, &desktop, &d),
                "тестовый сертификат"
            );
            // Десктоп подписан тем же тестовым сертификатом — недоверенная подпись не равна «подписи продукта».
            let test_desktop = d.join("guardian-desktop.exe");
            std::fs::copy(&helper, &test_desktop).unwrap();
            assert!(
                !trusted_helper(&helper, &test_desktop, &d),
                "оба на тестовом"
            );

            let mut data = std::fs::read(&desktop).unwrap();
            let mid = data.len() / 2;
            data[mid] ^= 0xff;
            std::fs::write(&helper, &data).unwrap();
            assert!(
                !trusted_helper(&helper, &desktop, &d),
                "изменён после подписи"
            );

            std::fs::copy(&desktop, &helper).unwrap();
            let unsigned_desktop = std::env::current_exe().unwrap();
            assert!(
                !trusted_helper(&helper, &unsigned_desktop, &d),
                "десктоп без подписи"
            );
            assert!(
                !trusted_helper(&d.join("missing.exe"), &desktop, &d),
                "нет файла"
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}
