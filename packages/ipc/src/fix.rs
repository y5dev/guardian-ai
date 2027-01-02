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

/// exe службы: его подкоманда `update` ставит обновление (T-0115), десктоп только запускает её через окно UAC.
pub const AGENT_EXE: &str = "guardian-agent.exe";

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

/// Аргументы помощника: согласие на загрузку данных об уязвимостях (T-0155) и его отзыв.
pub const THREAT_DATA_ON: &str = "threat_data_on";
pub const THREAT_DATA_OFF: &str = "threat_data_off";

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
    /// Службы или помощника нет, он не прошёл проверку каталога и подписи ([`trusted_helper`]) или Windows не
    /// запустила его.
    NotStarted,
    /// Запустился, но итог неизвестен: не дождались, чужой код выхода.
    Unknown,
}

/// Сколько десктоп ждёт помощника: у каждого шага помощника свой предел, шагов конечное число.
pub const WAIT: std::time::Duration = std::time::Duration::from_secs(120);

/// Каталог установки — каталог exe службы `GuardianAI` по её конфигурации в SCM (`ImagePath` в HKLM: менять его
/// может только администратор), а не каталог запущенного десктопа и не весь `%ProgramFiles%`. Службы нет или путь
/// не в кавычках — `None`.
#[cfg(windows)]
pub fn install_dir() -> Option<std::path::PathBuf> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::System::Services::{
        CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceConfigW,
        QUERY_SERVICE_CONFIGW, SC_MANAGER_CONNECT, SERVICE_QUERY_CONFIG,
    };
    let name: Vec<u16> = crate::SERVICE_NAME.encode_utf16().chain(Some(0)).collect();
    let mut cmd = None;
    // SAFETY: имя завершено нулём; дескрипторы закрываются ровно один раз; буфер не меньше запрошенного размера и
    // выровнен под QUERY_SERVICE_CONFIGW; при успехе строки лежат внутри буфера и завершены нулём.
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc = OpenServiceW(scm, name.as_ptr(), SERVICE_QUERY_CONFIG);
        if !svc.is_null() {
            let mut needed = 0u32;
            QueryServiceConfigW(svc, null_mut(), 0, &mut needed);
            let mut buf = vec![0u64; needed as usize / 8 + 1];
            if needed > 0
                && needed <= 64 * 1024
                && QueryServiceConfigW(
                    svc,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                    &mut needed,
                ) != 0
            {
                let p = (*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()).lpBinaryPathName;
                if !p.is_null() {
                    let len = (0..).take_while(|&i| *p.add(i) != 0).count();
                    cmd = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)));
                }
            }
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
    }
    exe_dir(&cmd?)
}

/// Каталог exe из командной строки службы `"<абсолютный путь к exe>" <аргументы>` — так её пишет установщик.
#[cfg(windows)]
fn exe_dir(cmd: &str) -> Option<std::path::PathBuf> {
    let exe = std::path::Path::new(cmd.strip_prefix('"')?.split_once('"')?.0);
    exe.is_absolute()
        .then(|| exe.parent())
        .flatten()
        .map(|d| d.to_path_buf())
}

/// Открыть файл или каталог на чтение с режимом общего доступа `share` и вернуть дескриптор и конечный путь по
/// нему (после всех ссылок и junction, в нижнем регистре).
#[cfg(windows)]
fn open_final(path: &std::path::Path, share: u32) -> Option<(std::fs::File, String)> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        GetFinalPathNameByHandleW, FILE_FLAG_BACKUP_SEMANTICS,
    };
    let f = std::fs::OpenOptions::new()
        .read(true)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(path)
        .ok()?;
    let mut buf = vec![0u16; 32 * 1024];
    // SAFETY: буфер и длина валидны, дескриптор открыт. Флаги 0: FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
    let n = unsafe {
        GetFinalPathNameByHandleW(f.as_raw_handle(), buf.as_mut_ptr(), buf.len() as u32, 0)
    } as usize;
    (n > 0 && n < buf.len()).then(|| (f, String::from_utf16_lossy(&buf[..n]).to_lowercase()))
}

/// `exe` — ровно `<install>\guardian-fix.exe` по конечным путям дескрипторов: проверка, что это помощник из каталога
/// установки. Ею пользуется сам помощник при запуске.
#[cfg(windows)]
pub fn is_installed_helper(exe: &std::path::Path, install: &std::path::Path) -> bool {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let any = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    match (open_final(exe, any), open_final(install, any)) {
        (Some((_, file)), Some((_, dir))) => file == format!(r"{dir}\{FIX_EXE}"),
        _ => false,
    }
}

/// Помощник можно запускать (T-0120): десктоп и помощник лежат ровно в каталоге установки `install` (конечные пути
/// по дескрипторам, а не текст пути: копия под тем же корнем, ссылка или junction не пройдут) и помощник подписан
/// действительной подписью Authenticode **тем же сертификатом**, что и `desktop`, — так же служба проверяет десктоп
/// (`pipe::signer`). Неподписанный десктоп не запускает ничего.
///
/// Возвращает дескриптор помощника, открытый без `FILE_SHARE_WRITE` и `FILE_SHARE_DELETE`: пока он жив, файл не
/// переписать, не переименовать и не удалить. Держать его до конца запуска.
#[cfg(windows)]
pub fn trusted_helper(
    helper: &std::path::Path,
    desktop: &std::path::Path,
    install: &std::path::Path,
) -> Option<std::fs::File> {
    trusted_exe(FIX_EXE, helper, desktop, install)
}

#[cfg(windows)]
fn trusted_exe(
    name: &str,
    helper: &std::path::Path,
    desktop: &std::path::Path,
    install: &std::path::Path,
) -> Option<std::fs::File> {
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    };
    let any = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let (held, file) = open_final(helper, FILE_SHARE_READ)?;
    let (_, dir) = open_final(install, any)?;
    let (_, desktop_dir) = open_final(desktop.parent()?, any)?;
    let ok = desktop_dir == dir
        && file == format!(r"{dir}\{name}")
        && crate::pipe::signer(desktop)
            .is_some_and(|own| crate::pipe::signer(helper).as_deref() == Some(own.as_slice()));
    ok.then_some(held)
}

/// Запуск помощника через окно UAC (`runas`) и ожидание итога. Путь — `guardian-fix.exe` в каталоге установки
/// ([`install_dir`]); до запуска — [`trusted_helper`]: десктоп или помощник не оттуда либо без подписи продукта —
/// `NotStarted`, окно UAC не появляется. Параметр — только код действия.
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

/// Согласие на загрузку данных об уязвимостях или отзыв — тем же помощником и с тем же окном UAC (УГ-03: решение о
/// том, что уходит с устройства, подтверждается вне WebView). Не действие из [`ActionId`].
#[cfg(windows)]
pub fn launch_threat_data(on: bool) -> Launch {
    launch_arg(if on { THREAT_DATA_ON } else { THREAT_DATA_OFF })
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

/// Установить скачанное обновление: `guardian-agent.exe update` из каталога установки с той же проверкой и окном UAC,
/// что у помощника. Без согласия в этом окне ничего не запускается; сам `update` заново проверяет выпуск и никому не
/// верит. `Finished(Done)` — установка запущена (не «установлена»), `Finished(Failed)` — отказ `update`.
#[cfg(windows)]
pub fn launch_update() -> Launch {
    match elevate(AGENT_EXE, "update") {
        Ok(Some(0)) => Launch::Finished(ActionOutcome::Done),
        Ok(Some(1)) => Launch::Finished(ActionOutcome::Failed),
        Ok(_) => Launch::Unknown,
        Err(l) => l,
    }
}

#[cfg(windows)]
fn launch_arg(action: &str) -> Launch {
    match elevate(FIX_EXE, action) {
        Ok(code) => code
            .and_then(outcome)
            .map_or(Launch::Unknown, Launch::Finished),
        Err(l) => l,
    }
}

/// `runas` exe из каталога установки и ожидание кода выхода (`None` — не дождались).
#[cfg(windows)]
fn elevate(exe: &str, action: &str) -> Result<Option<u32>, Launch> {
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
    let (Some(me), Some(install)) = (std::env::current_exe().ok(), install_dir()) else {
        return Err(Launch::NotStarted);
    };
    let helper = install.join(exe);
    // Держим до возврата ShellExecuteExW: файл не меняется между проверкой и запуском.
    let Some(_held) = trusted_exe(exe, &helper, &me, &install) else {
        return Err(Launch::NotStarted);
    };
    let dir = wide(install.as_os_str());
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
        return Err(if unsafe { GetLastError() } == ERROR_CANCELLED {
            Launch::Cancelled
        } else {
            Launch::NotStarted
        });
    }
    if info.hProcess.is_null() {
        return Ok(None);
    }
    let mut code = 0u32;
    // SAFETY: hProcess — наш дескриптор процесса (SEE_MASK_NOCLOSEPROCESS), закрываем его ровно один раз.
    let done = unsafe {
        let done = WaitForSingleObject(info.hProcess, WAIT.as_millis() as u32) == WAIT_OBJECT_0
            && GetExitCodeProcess(info.hProcess, &mut code) != 0;
        CloseHandle(info.hProcess);
        done
    };
    Ok(done.then_some(code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(windows)]
    #[test]
    fn update_is_not_started_outside_the_installation() {
        // Тестовый exe — не десктоп из каталога установки: ни окна UAC, ни запуска `update`.
        assert_eq!(launch_update(), Launch::NotStarted);
    }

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
            let exe =
                PathBuf::from(std::env::var_os("ProgramFiles")?).join(r"PowerShell\7\pwsh.exe");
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
        fn install_dir_comes_from_quoted_service_command_line() {
            assert_eq!(
                exe_dir(r#""C:\Program Files\GuardianAI\guardian-agent.exe" service"#),
                Some(PathBuf::from(r"C:\Program Files\GuardianAI"))
            );
            for bad in [
                r"C:\Program Files\GuardianAI\guardian-agent.exe service",
                r#""C:\Program Files\GuardianAI\guardian-agent.exe service"#,
                r#""guardian-agent.exe" service"#,
                r#""""#,
                "",
            ] {
                assert_eq!(exe_dir(bad), None, "{bad}");
            }
            // Служба есть — каталог абсолютный; нет — None, а не каталог десктопа.
            if let Some(d) = install_dir() {
                assert!(d.is_absolute(), "{d:?}");
            }
        }

        /// Подписанные копии десктопа и помощника вне каталога установки (подкаталог `d`) — отказ без окна UAC: запуск
        /// только из каталога установки службы, сверка по дескрипторам, а не по тексту пути.
        #[test]
        fn copy_outside_install_dir_is_refused() {
            use crate::pipe::DESKTOP_EXE;
            let Some(signed) = signed_exe() else { return };
            let d = tmp("outside");
            let copy = d.join("writable");
            std::fs::create_dir_all(&copy).unwrap();
            for name in [DESKTOP_EXE, FIX_EXE] {
                std::fs::copy(&signed, copy.join(name)).unwrap();
            }
            std::fs::copy(&signed, d.join(DESKTOP_EXE)).unwrap();
            let (helper, desktop) = (copy.join(FIX_EXE), copy.join(DESKTOP_EXE));
            assert!(
                trusted_helper(&helper, &desktop, &d).is_none(),
                "копия внутри каталога установки, а не в нём"
            );
            assert!(
                trusted_helper(&helper, &d.join(DESKTOP_EXE), &d).is_none(),
                "десктоп из каталога установки, помощник — нет"
            );
            assert!(
                trusted_helper(&d.join(FIX_EXE), &desktop, &d).is_none(),
                "помощник из каталога установки, десктоп — копия"
            );
            // Тот же каталог, записанный иначе (`.`), — тот же конечный путь: допуск.
            assert!(
                trusted_helper(&helper, &desktop, &copy.join(".")).is_some(),
                "из каталога установки запуск разрешён"
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Соседний каталог с тем же началом имени (`GuardianAI` и `GuardianAI-x`) и junction внутри каталога установки,
        /// ведущий в другой каталог, — отказ: текст пути совпадает, конечный путь нет. Junction
        /// `d\alias` в сам каталог установки — допуск: сверяется конечный объект, а не запись пути.
        #[test]
        fn prefix_sibling_and_junction_are_refused() {
            use crate::pipe::DESKTOP_EXE;
            let Some(signed) = signed_exe() else { return };
            let d = tmp("prefix");
            let (install, sibling) = (d.join("GuardianAI"), d.join("GuardianAI-x"));
            for dir in [&install, &sibling] {
                std::fs::create_dir_all(dir).unwrap();
                for name in [DESKTOP_EXE, FIX_EXE] {
                    std::fs::copy(&signed, dir.join(name)).unwrap();
                }
            }
            let (helper, desktop) = (sibling.join(FIX_EXE), sibling.join(DESKTOP_EXE));
            assert!(
                trusted_helper(&helper, &desktop, &install).is_none(),
                "префикс"
            );
            assert!(
                !is_installed_helper(&helper, &install),
                "префикс: сам помощник"
            );

            let link = install.join("link");
            let st = Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&link)
                .arg(&sibling)
                .output()
                .unwrap()
                .status;
            assert!(st.success(), "mklink /J");
            let (helper, desktop) = (link.join(FIX_EXE), link.join(DESKTOP_EXE));
            assert!(
                trusted_helper(&helper, &desktop, &install).is_none(),
                "junction"
            );
            assert!(
                !is_installed_helper(&helper, &install),
                "junction: сам помощник"
            );

            // Настоящий каталог установки — допуск (и для десктопа, и для самого помощника).
            let helper = install.join(FIX_EXE);
            assert!(trusted_helper(&helper, &install.join(DESKTOP_EXE), &install).is_some());
            assert!(is_installed_helper(&helper, &install));
            // Junction d\alias → каталог установки: конечный путь тот же — допуск. Сверяется объект, а не запись пути
            // (сам launch всё равно запускает по пути из SCM).
            let alias = d.join("alias");
            let st = Command::new("cmd.exe")
                .args(["/d", "/c", "mklink", "/J"])
                .arg(&alias)
                .arg(&install)
                .output()
                .unwrap()
                .status;
            assert!(st.success(), "mklink /J alias");
            let via = alias.join(FIX_EXE);
            assert!(
                trusted_helper(&via, &alias.join(DESKTOP_EXE), &install).is_some(),
                "junction в каталог установки"
            );
            assert!(
                is_installed_helper(&via, &install),
                "junction в каталог установки: сам помощник"
            );
            assert!(
                !is_installed_helper(&install.join(DESKTOP_EXE), &install),
                "не помощник"
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Проверенный помощник удерживается до запуска: записать, переименовать или удалить его нельзя.
        #[test]
        fn helper_cannot_be_replaced_until_launch() {
            use crate::pipe::DESKTOP_EXE;
            let Some(signed) = signed_exe() else { return };
            let d = tmp("held");
            for name in [DESKTOP_EXE, FIX_EXE] {
                std::fs::copy(&signed, d.join(name)).unwrap();
            }
            let helper = d.join(FIX_EXE);
            let held = trusted_helper(&helper, &d.join(DESKTOP_EXE), &d);
            assert!(held.is_some());
            let write = std::fs::OpenOptions::new().write(true).open(&helper);
            assert!(write.is_err(), "запись");
            assert!(
                std::fs::rename(&helper, d.join("old.exe")).is_err(),
                "переименование"
            );
            assert!(std::fs::remove_file(&helper).is_err(), "удаление");
            drop(held);
            assert!(
                std::fs::remove_file(&helper).is_ok(),
                "после запуска файл отпущен"
            );
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Удержание не мешает Windows запустить сам файл (проверка без UAC: тот же режим общего доступа).
        #[test]
        fn held_file_still_starts() {
            let d = tmp("start");
            let exe = d.join("run.exe");
            let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap());
            std::fs::copy(system.join(r"System32\cmd.exe"), &exe).unwrap();
            let held = open_final(
                &exe,
                windows_sys::Win32::Storage::FileSystem::FILE_SHARE_READ,
            );
            assert!(held.is_some());
            let st = Command::new(&exe)
                .args(["/d", "/c", "exit 7"])
                .status()
                .unwrap();
            assert_eq!(st.code(), Some(7));
            drop(held);
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Помощник без подписи продукта не запускается: без подписи, подписан тестовым сертификатом, изменён после
        /// подписи; и любой помощник — при неподписанном десктопе. Все файлы — в каталоге установки `d`.
        #[test]
        fn helper_without_product_signature_is_refused() {
            let Some(signed) = signed_exe() else { return };
            let d = tmp("unsigned");
            let helper = d.join(FIX_EXE);
            let desktop = d.join(crate::pipe::DESKTOP_EXE);
            std::fs::copy(&signed, &desktop).unwrap();

            std::fs::copy(std::env::current_exe().unwrap(), &helper).unwrap();
            assert!(
                trusted_helper(&helper, &desktop, &d).is_none(),
                "без подписи"
            );

            sign_with_test_cert(&helper);
            assert!(
                trusted_helper(&helper, &desktop, &d).is_none(),
                "тестовый сертификат"
            );
            // Десктоп подписан тем же тестовым сертификатом — недоверенная подпись не равна «подписи продукта».
            let test_desktop = d.join("test-desktop.exe");
            std::fs::copy(&helper, &test_desktop).unwrap();
            assert!(
                trusted_helper(&helper, &test_desktop, &d).is_none(),
                "оба на тестовом"
            );

            let mut data = std::fs::read(&signed).unwrap();
            let mid = data.len() / 2;
            data[mid] ^= 0xff;
            std::fs::write(&helper, &data).unwrap();
            assert!(
                trusted_helper(&helper, &desktop, &d).is_none(),
                "изменён после подписи"
            );

            std::fs::copy(&signed, &helper).unwrap();
            assert!(
                trusted_helper(&helper, &desktop, &d).is_some(),
                "подпись продукта"
            );
            let unsigned_desktop = d.join("unsigned-desktop.exe");
            std::fs::copy(std::env::current_exe().unwrap(), &unsigned_desktop).unwrap();
            assert!(
                trusted_helper(&helper, &unsigned_desktop, &d).is_none(),
                "десктоп без подписи"
            );
            assert!(
                trusted_helper(&d.join("missing.exe"), &desktop, &d).is_none(),
                "нет файла"
            );
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}
