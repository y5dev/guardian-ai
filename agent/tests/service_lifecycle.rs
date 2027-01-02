//! Интеграционный тест жизненного цикла службы на Windows: install → start → stop → uninstall.
//! Ставит настоящую службу, поэтому идёт только при `GUARDIAN_SERVICE_IT=1` (задаёт CI в job agent-windows) **и** на
//! одноразовом раннере GitHub (docs/TEST_POLICY.md, правило 5): переменные `CI`/`RUNNER_ENVIRONMENT` и признаки самой
//! машины — ВМ Azure (Model, Manufacturer), локальная учётная запись `runneradmin`, повышенный процесс, а сама машина
//! чистая (ни службы GuardianAI, ни её каталогов: очистка удаляет данные). С флагом вне раннера тест
//! падает до установки службы; без флага на машине разработчика пропускается, а на раннере падает — проверку
//! restricted sidtype и IPC на настоящей службе не отключить молча.
#![cfg(windows)]

use std::path::Path;
use std::process::{Command, Output};
use std::thread::sleep;
use std::time::{Duration, Instant};

const NAME: &str = "GuardianAI";

fn sc(args: &[&str]) -> String {
    let o: Output = Command::new("sc.exe").args(args).output().expect("sc.exe");
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn ps_ok(script: &str, args: &[&str]) -> bool {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join(script);
    let st = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(path)
        .args(args)
        .status()
        .expect("powershell");
    st.success()
}

fn ps(script: &str, args: &[&str]) {
    assert!(ps_ok(script, args), "{script} failed");
}

/// Скрипт с разбираемым выводом: успех и текст вместе с предупреждениями и ошибкой (UTF-8, без переноса строк).
/// `prelude` — команды PowerShell перед запуском скрипта.
fn ps_text(prelude: &str, script: &str, args: &str) -> (bool, String) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join(script);
    let cmd = format!(
        "[Console]::OutputEncoding = New-Object Text.UTF8Encoding($false); {prelude}
try {{ & '{}' {args} 3>&1 | ForEach-Object {{ \"$_\" }} }} catch {{ \"$_\"; exit 1 }}; exit 0",
        path.display()
    );
    let o = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", &cmd])
        .output()
        .expect("powershell");
    let text =
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    (o.status.success(), text)
}

/// Открытый дескриптор службы: пока он жив, Windows удалённую службу только помечает к удалению.
fn hold_service() -> windows_service::service::Service {
    use windows_service::service::ServiceAccess;
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)
        .and_then(|m| m.open_service(NAME, ServiceAccess::QUERY_STATUS))
        .expect("дескриптор службы")
}

/// После закрытия дескриптора Windows убирает службу, помеченную к удалению, сама.
fn wait_service_gone() {
    let end = Instant::now() + Duration::from_secs(15);
    while !sc(&["query", NAME]).contains("1060") {
        assert!(Instant::now() < end, "служба осталась");
        sleep(Duration::from_millis(300));
    }
}

/// PowerShell: выдать «Пользователям» право SetValue на раздел службы (без Set-Acl: модули 5.1 не грузятся под PSModulePath
/// от pwsh 7).
const GRANT_KEY: &str = r"$k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\CurrentControlSet\Services\GuardianAI', 'ReadWriteSubTree', 'ReadPermissions, ChangePermissions'); $a = $k.GetAccessControl('Access'); $a.AddAccessRule((New-Object Security.AccessControl.RegistryAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-545')), 'SetValue', 'Allow'))); $k.SetAccessControl($a); $k.Close()";

/// Ссылка реестра в разделе службы на раздел `UPDATE_KEY`: обновление убирает её саму, а не цель.
fn link_in_service_key() {
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegSetValueExW, HKEY_LOCAL_MACHINE, KEY_CREATE_LINK,
        KEY_WRITE, REG_LINK, REG_OPTION_CREATE_LINK,
    };
    let wide = |s: &str| s.encode_utf16().chain(Some(0)).collect::<Vec<u16>>();
    let path = wide(r"SYSTEM\CurrentControlSet\Services\GuardianAI\link");
    let value = wide("SymbolicLinkValue");
    let target: Vec<u16> = r"\Registry\Machine\SOFTWARE\GuardianAI\Update"
        .encode_utf16()
        .collect();
    let mut key = std::ptr::null_mut();
    // SAFETY: строки с нулём, длина данных — в байтах, ключ закрывается.
    unsafe {
        let r = RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            path.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_CREATE_LINK,
            KEY_WRITE | KEY_CREATE_LINK,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        );
        assert_eq!(r, 0, "ссылка реестра");
        let r = RegSetValueExW(
            key,
            value.as_ptr(),
            0,
            REG_LINK,
            target.as_ptr().cast(),
            (target.len() * 2) as u32,
        );
        RegCloseKey(key);
        assert_eq!(r, 0, "цель ссылки реестра");
    }
}

/// Все настройки службы: вывод `sc` и значения её ключа реестра. Пустые и нулевые значения опущены: «не задано» Windows
/// хранит и так, и отсутствием значения. Из подразделов — только имена непустых (`Security`, `TriggerInfo`).
fn service_config() -> String {
    let script = r"$ErrorActionPreference = 'Stop'; $k = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\GuardianAI'
foreach ($n in $k.GetValueNames() | Sort-Object) { $v = $k.GetValue($n) -join ','; if ($v -notin '', '0') { $n + '=' + $v } }
Get-ChildItem -LiteralPath $k.PSPath -Recurse | Where-Object ValueCount | ForEach-Object { '[' + $_.Name + ']' } | Sort-Object";
    let o = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("powershell");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let sc_part: String = [
        "qc",
        "qdescription",
        "qfailure",
        "qfailureflag",
        "qsidtype",
        "qprivs",
        "qtriggerinfo",
        "sdshow",
    ]
    .iter()
    .map(|q| sc(&[q, NAME]))
    .collect();
    sc_part + &String::from_utf8_lossy(&o.stdout)
}

/// Строка в лог прогона. Прямо в stderr, а не `eprintln!`: вывод макросов у пройденного теста libtest не показывает.
fn log(text: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stderr(), "{text}");
}

fn sc_ok(args: &[&str]) {
    let o = Command::new("sc.exe").args(args).output().expect("sc.exe");
    assert!(
        o.status.success(),
        "sc {args:?}: {}",
        String::from_utf8_lossy(&o.stdout)
    );
}

fn install_sddl() -> String {
    let src = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/install-service.ps1"),
    )
    .unwrap();
    let start = src.find("$ServiceSddl = '").expect("$ServiceSddl") + "$ServiceSddl = '".len();
    src[start..start + src[start..].find('\'').unwrap()].to_string()
}

/// Значение `SERVICE_SID_TYPE` из вывода `sc qsidtype` (точное: `UNRESTRICTED` ≠ `RESTRICTED`).
fn sid_type(out: &str) -> &str {
    out.lines()
        .find_map(|l| l.trim().strip_prefix("SERVICE_SID_TYPE:"))
        .map_or("", str::trim)
}

/// Права обычных пользователей в DACL службы: только чтение настроек и состояния. Всё, что вне списка (смена настроек
/// `DC`, остановка `WP`, запуск `RP`, пауза `DT`, удаление `SD`, смена прав `WD` и владельца `WO`, общие права), — отказ.
fn check_service_dacl(sddl: &str) -> Result<(), String> {
    const READ: [&str; 6] = ["CC", "LC", "SW", "LO", "CR", "RC"];
    let aces = sddl.strip_prefix("D:").ok_or("нет DACL")?;
    let aces = aces
        .strip_prefix('(')
        .and_then(|a| a.strip_suffix(')'))
        .ok_or("DACL не по форме")?;
    for ace in aces.split(")(") {
        let f: Vec<&str> = ace.split(';').collect();
        let [kind, "", rights, "", "", who] = f[..] else {
            return Err(format!("запись не по форме: {ace}"));
        };
        if kind == "A" && ["SY", "BA"].contains(&who) {
            continue;
        }
        let only_read = rights.len() % 2 == 0
            && rights
                .as_bytes()
                .chunks(2)
                .all(|r| READ.iter().any(|x| x.as_bytes() == r));
        if kind != "A" || !only_read {
            return Err(format!("лишние права: {ace}"));
        }
    }
    Ok(())
}

/// Владелец и права раздела службы в реестре и его подразделов: строки `O|SID` и `Allow|SID|права|наследование`.
/// Только чтение.
fn service_key_acl() -> String {
    let script = r"$ErrorActionPreference = 'Stop'
$root = 'HKLM:\SYSTEM\CurrentControlSet\Services\GuardianAI'
$sid = [Security.Principal.SecurityIdentifier]
@(Get-Item -LiteralPath $root) + @(Get-ChildItem -LiteralPath $root -Recurse) | ForEach-Object {
    $acl = $_.GetAccessControl()
    'O|' + $acl.GetOwner($sid).Value
    $acl.GetAccessRules($true, $true, $sid) | ForEach-Object {
        '{0}|{1}|{2}|{3}' -f $_.AccessControlType, $_.IdentityReference.Value, [int]$_.RegistryRights, $_.PropagationFlags
    }
}";
    let o = Command::new("powershell.exe")
        .args(["-NoProfile", "-Command", script])
        .output()
        .expect("powershell");
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Менять раздел службы могут только SYSTEM, администраторы и TrustedInstaller (УГ-12).
fn check_service_key(acl: &str) -> Result<(), String> {
    const TRUSTED: [&str; 3] = [
        "S-1-5-18",
        "S-1-5-32-544",
        "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464",
    ];
    // SetValue, CreateSubKey, CreateLink, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
    const WRITE: u32 =
        0x2 | 0x4 | 0x20 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x1000_0000 | 0x4000_0000;
    let (mut owners, mut rules) = (0, 0);
    for line in acl.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let f: Vec<&str> = line.split('|').collect();
        let ok = match f[..] {
            ["O", sid] => {
                owners += 1;
                TRUSTED.contains(&sid)
            }
            ["Allow", sid, rights, flags] => {
                rules += 1;
                let rights = rights.parse::<i32>().map_err(|_| line.to_string())?;
                // CREATOR OWNER действует только на новые подразделы, а создать их может лишь доверенный.
                let creator = sid == "S-1-3-0" && flags.contains("InheritOnly");
                TRUSTED.contains(&sid) || creator || rights as u32 & WRITE == 0
            }
            ["Deny", ..] => true,
            _ => false,
        };
        if !ok {
            return Err(format!("раздел службы: {line}"));
        }
    }
    if owners == 0 || rules == 0 {
        return Err("раздел службы: права не прочитаны".into());
    }
    Ok(())
}

/// Права из вывода `sc qprivs` (`PRIVILEGES : …` и строки продолжения), по порядку.
fn privileges(out: &str) -> Vec<&str> {
    out.split(|c: char| c.is_whitespace() || c == ':')
        .filter(|w| w.starts_with("Se") && w.ends_with("Privilege"))
        .collect()
}

/// Запись подкоманды `update` о принятых манифестах (`agent/src/update.rs`, `RECORD_KEY`), 64-битный раздел.
const UPDATE_KEY: &str = r"HKLM\SOFTWARE\GuardianAI\Update";

fn reg_ok(args: &[&str]) -> bool {
    Command::new("reg.exe")
        .args(args)
        .output()
        .expect("reg.exe")
        .status
        .success()
}

fn icacls_of(p: &Path) -> String {
    let o = Command::new("icacls.exe").arg(p).output().unwrap();
    String::from_utf8_lossy(&o.stdout).into_owned()
}

/// Каталог staging подкоманды `update` с junction наружу: `staging\abc\jct` → `outside` (в нём `keep.txt`).
fn staging_with_junction(outside: &Path) -> std::path::PathBuf {
    let _ = std::fs::remove_dir_all(outside);
    std::fs::create_dir_all(outside).unwrap();
    std::fs::write(outside.join("keep.txt"), "x").unwrap();
    let staging = Path::new(r"C:\Program Files\GuardianAI\staging");
    std::fs::create_dir_all(staging.join("abc").join("tmp")).unwrap();
    std::fs::write(staging.join("update.lock"), "").unwrap();
    std::fs::write(staging.join("abc").join("GuardianAI-0.2.0.msi"), "x").unwrap();
    assert!(Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .arg(staging.join("abc").join("jct"))
        .arg(outside)
        .status()
        .unwrap()
        .success());
    staging.to_path_buf()
}

/// Что передаёт скрипту действие MSI `id`: скрипт и ключи из `installer/Package.wxs` (без `-Exe`) и вид действия.
fn msi_action(id: &str) -> (String, Vec<String>, String) {
    let wxs = package_wxs();
    let tag = wxs
        .split("<CustomAction ")
        .find(|t| t.starts_with(&format!("Id=\"{id}\"")))
        .unwrap_or_else(|| panic!("нет действия {id}"));
    let attr = |name: &str| {
        let t = tag.split(&format!("{name}=\"")).nth(1).expect(name);
        t.split('"').next().unwrap().to_owned()
    };
    let define = |name: &str| {
        let t = wxs.split(&format!("<?define {name}='")).nth(1).expect(name);
        t.split("'?>").next().unwrap().to_owned()
    };
    let command = attr("ExeCommand")
        .replace("$(Inst)", &define("Inst"))
        .replace("$(Uninst)", &define("Uninst"));
    let mut words = command.split_whitespace().filter(|w| *w != "$(Run)");
    let script = words.next().unwrap().trim_matches('"');
    let script = script
        .strip_prefix("[scriptsdir]")
        .expect("скрипт из каталога установки");
    let keys = words.filter(|w| *w != "-Exe" && !w.contains("[installfolder]"));
    (
        script.to_owned(),
        keys.map(str::to_owned).collect(),
        attr("Execute"),
    )
}

fn package_wxs() -> String {
    std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../installer/Package.wxs"))
        .unwrap()
}

/// T-0116: порядок действий MSI при обновлении — тот, который `failed_update_returns_previous_version` повторяет на
/// настоящей службе.
#[test]
fn msi_update_actions_are_as_tested() {
    let wxs = package_wxs();
    assert!(wxs.contains(r#"<MajorUpgrade Schedule="afterInstallInitialize""#));
    let sequence = [
        r#"Action="RestoreService" Before="RemoveServiceKeepData" Condition="REMOVE=&quot;ALL&quot; AND UPGRADINGPRODUCTCODE""#,
        r#"Action="RemoveServiceKeepData" Before="RemoveFiles" Condition="REMOVE=&quot;ALL&quot; AND UPGRADINGPRODUCTCODE""#,
        r#"Action="RollbackUpgrade" After="InstallFiles" Condition="NOT Installed AND WIX_UPGRADE_DETECTED""#,
        r#"Action="UpgradeService" After="RollbackUpgrade" Condition="NOT Installed AND WIX_UPGRADE_DETECTED""#,
    ];
    for s in sequence {
        assert!(wxs.contains(s), "{s}");
    }
    let (inst, uninst) = ("install-service.ps1", "uninstall-service.ps1");
    for (id, script, keys, execute) in [
        (
            "RemoveServiceKeepData",
            uninst,
            &["-KeepFiles", "-KeepService"][..],
            "deferred",
        ),
        (
            "UpgradeService",
            inst,
            &["-Start", "-KeepFiles", "-KeepData"],
            "deferred",
        ),
        (
            "RollbackUpgrade",
            uninst,
            &["-KeepFiles", "-KeepService", "-OnlyIfInstalled"],
            "rollback",
        ),
        (
            "RestoreService",
            inst,
            &["-Start", "-KeepFiles", "-KeepData"],
            "rollback",
        ),
    ] {
        let want = keys.iter().map(|k| k.to_string()).collect();
        assert_eq!(
            msi_action(id),
            (script.into(), want, execute.into()),
            "{id}"
        );
    }
}

/// T-0241: ремонт MSI службу не меняет, а кнопок «Восстановить» и «Изменить» в списке приложений нет. Готовый MSI сверяет
/// installer/build.ps1.
#[test]
fn msi_repair_leaves_service_alone() {
    let wxs = package_wxs();
    for id in ["ARPNOREPAIR", "ARPNOMODIFY"] {
        assert!(
            wxs.contains(&format!(r#"<Property Id="{id}" Value="1" />"#)),
            "{id}"
        );
    }
    // При ремонте Installed истинно, а REMOVE пусто: ни одно действие не выполняется.
    let mut actions = 0;
    for tag in wxs.split("<Custom ").skip(1) {
        let tag = tag.split("/>").next().unwrap();
        let condition = tag.split("Condition=\"").nth(1).expect("условие действия");
        assert!(
            condition.starts_with("NOT Installed AND ")
                || condition.starts_with("REMOVE=&quot;ALL&quot; AND "),
            "{tag}"
        );
        assert!(!condition.contains(" OR "), "{tag}");
        actions += 1;
    }
    assert_eq!(actions, wxs.matches("<CustomAction ").count());
}

/// Команда для администратора из раздела «Если служба не работает».
fn documented_command(doc: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join(doc);
    let text = std::fs::read_to_string(path).unwrap().replace('\r', "");
    let section = text
        .split("# Если служба не работает\n")
        .nth(1)
        .unwrap_or_else(|| panic!("{doc}: нет раздела"));
    let block = section.split("```powershell\n").nth(1).expect(doc);
    block.split("```").next().unwrap().to_owned()
}

/// T-0241: команда из документов вместо «Восстановить». Остановленная и отключённая служба с чужими параметрами снова
/// работает с настройками установщика, исправной службе команда не вредит, сбой — ошибка; отчёты на месте.
fn documented_command_restores_service() {
    let command = documented_command("installer/README.md");
    assert_eq!(command, documented_command("docs/user/GUIDE.md"));
    let prog = Path::new(r"C:\Program Files\GuardianAI");
    let scripts = prog.join("scripts");
    std::fs::create_dir_all(&scripts).unwrap();
    for name in ["install-service.ps1", "uninstall-service.ps1"] {
        let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts");
        std::fs::copy(from.join(name), scripts.join(name)).unwrap();
    }
    let run = || {
        let o = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", &command])
            // От pwsh 7 (шаг CI) достаётся его путь модулей, а в окне администратора он обычный.
            .env_remove("PSModulePath")
            .output()
            .expect("powershell");
        let text =
            String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        (o.status.success(), text)
    };
    let marker = Path::new(
        r"C:\ProgramData\GuardianAI\reports\report-22222222-2222-4222-8222-222222222222.json",
    );
    std::fs::write(marker, "{}").unwrap();
    let clean = service_config();

    wait_state("STOPPED");
    set_image_path("service --it");
    sc_ok(&["config", NAME, "start=", "disabled", "depend=", "EventLog"]);
    sc_ok(&["sidtype", NAME, "none"]);
    assert_ne!(service_config(), clean);
    // Второй раз — на исправной работающей службе.
    for step in ["испорченная служба", "исправная служба"] {
        let (ok, text) = run();
        assert!(ok, "{step}:\n{text}");
        wait_state("RUNNING");
        assert_eq!(service_config(), clean, "{step}");
        assert!(marker.exists(), "{step}: отчёты");
    }

    // Сбой: исполняемого файла нет. Команда завершается ошибкой, служба остановлена и отключена; файл вернулся — чинит.
    let (exe, away) = (prog.join("guardian-agent.exe"), prog.join("agent.it"));
    sc_ok(&["stop", NAME]);
    wait_state("STOPPED");
    std::fs::rename(&exe, &away).unwrap();
    let (ok, text) = run();
    std::fs::rename(&away, &exe).unwrap();
    assert!(!ok, "{text}");
    wait_state("STOPPED");
    start_type("DISABLED");
    assert!(marker.exists(), "сбой: отчёты");
    let (ok, text) = run();
    assert!(ok, "{text}");
    wait_state("RUNNING");
    assert_eq!(service_config(), clean);

    sc_ok(&["stop", NAME]);
    wait_state("STOPPED");
    std::fs::remove_file(marker).unwrap();
    std::fs::remove_dir_all(&scripts).unwrap();
}

/// T-0116: неудачное обновление возвращает прежнюю версию. Действия MSI при обновлении (ключи — из Package.wxs) на
/// настоящей службе: новая версия не запускается, после действий отката снова работает прежняя, её данные и ответ
/// пользователя целы. Не вернулась (RestoreService не смог) — служба остаётся остановленной и отключённой, данные целы, а
/// повторная настройка её чинит. Файлы вместо Windows Installer меняет тест; весь MSI проверяет S3 на ВМ (#170).
fn failed_update_returns_previous_version() {
    let exe = Path::new(r"C:\Program Files\GuardianAI\guardian-agent.exe");
    let consent = Path::new(r"C:\ProgramData\GuardianAI\updates\consent");
    let run = |id: &str| {
        let (script, keys, _) = msi_action(id);
        let mut args: Vec<&str> = keys.iter().map(String::as_str).collect();
        if script == "install-service.ps1" {
            args.extend(["-Exe", exe.to_str().unwrap()]);
        }
        ps_ok(&script, &args)
    };
    // Exe только что остановленной службы бывает ещё занят.
    let put = |data: &[u8]| {
        let end = Instant::now() + Duration::from_secs(15);
        while let Err(e) = std::fs::write(exe, data) {
            assert!(Instant::now() < end, "замена exe: {e}");
            sleep(Duration::from_millis(300));
        }
    };
    let reports = || {
        let dir = std::fs::read_dir(r"C:\ProgramData\GuardianAI\reports").unwrap();
        dir.map(|e| e.unwrap().file_name()).collect::<Vec<_>>()
    };
    // Служба с ответом «да» (его дал scan_checks) при каждом запуске пишет эту строку: ключей выпуска в сборке нет.
    const ALIVE: &str = "update: no release keys in this build, nothing is requested";
    let alive = || agent_log().matches(ALIVE).count();

    let (old, answer, history) = (
        std::fs::read(exe).unwrap(),
        std::fs::read(consent).unwrap(),
        reports(),
    );
    assert!(!history.is_empty(), "отчёт прежней версии есть");
    assert!(Command::new("sc.exe")
        .args(["start", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("RUNNING");
    wait_log(ALIVE);

    // Служба не удаляется (T-0166), но и не работает: остановлена и отключена, данные и ответ на месте.
    let parked = |step: &str| {
        wait_state("STOPPED");
        start_type("DISABLED");
        assert_eq!(std::fs::read(consent).unwrap(), answer, "{step}: ответ");
        let now = reports();
        assert!(history.iter().all(|f| now.contains(f)), "{step}: отчёты");
    };
    assert!(run("RemoveServiceKeepData"), "прежняя версия остановлена");
    parked("RemoveServiceKeepData");
    put(&std::fs::read(r"C:\Windows\System32\whoami.exe").unwrap());
    assert!(!run("UpgradeService"), "негодная новая версия не ставится");
    parked("UpgradeService");
    assert!(run("RollbackUpgrade"));
    parked("RollbackUpgrade");
    // Откат не вернул прежний файл: RestoreService не может запустить службу.
    let before = alive();
    assert!(!run("RestoreService"), "негодный файл службой не станет");
    parked("RestoreService");
    assert_eq!(alive(), before, "служба не запускалась");
    put(&old);
    assert!(run("RestoreService"), "прежняя версия вернулась");
    wait_state("RUNNING");
    start_type("AUTO_START");
    let end = Instant::now() + Duration::from_secs(15);
    while alive() == before {
        assert!(
            Instant::now() < end,
            "прежняя версия не работает:\n{}",
            agent_log()
        );
        sleep(Duration::from_millis(300));
    }
    assert_eq!(
        std::fs::read(consent).unwrap(),
        answer,
        "ответ пользователя цел"
    );
    assert!(history.iter().all(|f| reports().contains(f)), "отчёты целы");
    assert!(Command::new("sc.exe")
        .args(["stop", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("STOPPED");
    assert_eq!(update_checks_by_helper(false), Some(0)); // дальше тест начинается с пустого updates
}

/// Помощник `guardian-fix.exe` с настоящим каталогом данных: тест идёт от администратора, окна UAC нет. Код выхода.
/// Вне каталога установки помощник ничего не делает (код 50), поэтому запускается его копия там.
fn update_checks_by_helper(on: bool) -> Option<i32> {
    let arg = if on {
        "update_checks_on"
    } else {
        "update_checks_off"
    };
    let run = |exe: &Path| {
        let status = Command::new(exe).arg(arg).status();
        status.expect("помощник запускается").code()
    };
    let built = Path::new(env!("CARGO_BIN_EXE_guardian-fix"));
    assert_eq!(run(built), Some(50), "помощник вне каталога установки");
    let installed = Path::new(r"C:\Program Files\GuardianAI\guardian-fix.exe");
    std::fs::copy(built, installed).expect("помощник в каталоге установки");
    let code = run(installed);
    std::fs::remove_file(installed).expect("убрать помощника");
    code
}

/// T-0116: обычный пользователь (настоящая учётная запись) не может ни разрешить проверку обновлений, ни запретить её,
/// ни подменить файлы службы. Вход — в этом потоке, олицетворением.
fn updates_are_closed_to_ordinary_user(user: &str, password: &str, updates: &Path) {
    use std::fs::{self, File, OpenOptions};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        ImpersonateLoggedOnUser, LogonUserW, RevertToSelf, LOGON32_LOGON_NETWORK,
        LOGON32_PROVIDER_DEFAULT,
    };
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (u, d, p) = (wide(user), wide("."), wide(password));
    let mut token = std::ptr::null_mut();
    // SAFETY: строки живут до конца вызова; токен закрывается ниже.
    let ok = unsafe {
        LogonUserW(
            u.as_ptr(),
            d.as_ptr(),
            p.as_ptr(),
            LOGON32_LOGON_NETWORK,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    assert_ne!(ok, 0, "вход: {}", std::io::Error::last_os_error());
    let consent = updates.join("consent");
    let as_user = |tries: &[(&'static str, &dyn Fn() -> std::io::Result<()>)]| {
        // SAFETY: токен открыт; RevertToSelf — до любой проверки, которая может упасть.
        assert_ne!(unsafe { ImpersonateLoggedOnUser(token) }, 0);
        let control = File::open(r"C:\Windows\System32\drivers\etc\hosts").is_ok();
        let got: Vec<_> = tries.iter().map(|(what, f)| (*what, f())).collect();
        unsafe { RevertToSelf() };
        assert!(control, "вход обычного пользователя работает");
        for (what, r) in got {
            let code = r.err().and_then(|e| e.raw_os_error());
            assert_eq!(code, Some(5), "обычный пользователь: {what}");
        }
    };
    let rename = || fs::rename(updates, updates.with_extension("old"));
    as_user(&[
        ("разрешить", &|| {
            fs::write(&consent, "guardian update checks consent 1\n")
        }),
        ("подменить память службы", &|| {
            fs::write(updates.join("state.json"), "{}")
        }),
        ("переименовать каталог", &rename),
    ]);
    assert!(!consent.exists());
    assert_eq!(update_checks_by_helper(true), Some(0));
    let given = fs::read(&consent).expect("согласие дал помощник");
    as_user(&[
        ("запретить удалением", &|| {
            fs::remove_file(&consent)
        }),
        ("запретить записью", &|| {
            OpenOptions::new().write(true).open(&consent).map(drop)
        }),
        ("прочитать", &|| File::open(&consent).map(drop)),
        ("переименовать каталог", &rename),
    ]);
    assert_eq!(fs::read(&consent).unwrap(), given);
    unsafe { CloseHandle(token) };
}

/// Сколько раз служба записала `msg` в журнал Application (источник GuardianAI не зарегистрирован, поэтому
/// читаем XML события: текст лежит в `EventData/Data`, без файла сообщений).
fn app_events(msg: &str) -> usize {
    let o = Command::new("wevtutil.exe")
        .args([
            "qe",
            "Application",
            "/q:*[System[Provider[@Name='GuardianAI']]]",
            "/f:xml",
        ])
        .output()
        .expect("wevtutil");
    assert!(o.status.success(), "wevtutil: {o:?}");
    String::from_utf8_lossy(&o.stdout)
        .matches(&format!("<Data>{msg}</Data>"))
        .count()
}

/// Источник событий GuardianAI зарегистрирован в журнале Application (ставит установщик, убирает деинсталляция).
fn event_source_registered() -> bool {
    Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI",
        ])
        .output()
        .expect("reg.exe")
        .status
        .success()
}

fn start_stop() {
    for (cmd, state) in [("start", "RUNNING"), ("stop", "STOPPED")] {
        assert!(Command::new("sc.exe")
            .args([cmd, NAME])
            .status()
            .unwrap()
            .success());
        wait_state(state);
    }
}

#[test]
fn sid_type_is_exact() {
    assert_eq!(sid_type("[SC] QueryServiceConfig2 SUCCESS\r\nSERVICE_NAME: GuardianAI\r\nSERVICE_SID_TYPE:  RESTRICTED\r\n"), "RESTRICTED");
    assert_eq!(sid_type("SERVICE_SID_TYPE:  UNRESTRICTED"), "UNRESTRICTED");
    assert_eq!(sid_type("[SC] OpenService FAILED 1060"), "");
}

#[test]
fn service_dacl_gives_users_only_read() {
    let ok = install_sddl();
    check_service_dacl(&ok).unwrap();
    // Права, с которыми обычный пользователь подменил бы или остановил службу, — каждому из получателей.
    for who in ["IU", "SU", "WD", "AU", "BU"] {
        for right in ["DC", "WD", "WO", "SD", "WP", "RP", "DT", "GA", "GW"] {
            let bad = format!("{ok}(A;;CCLC{right};;;{who})");
            assert!(check_service_dacl(&bad).is_err(), "{who} {right}");
        }
    }
    for bad in [
        "",
        "D:",
        "O:SYD:(A;;CC;;;IU)",
        "D:(A;;0xF01FF;;;WD)",
        "D:(OA;;CC;;;IU)",
    ] {
        assert!(check_service_dacl(bad).is_err(), "{bad}");
    }
}

#[test]
fn service_key_check_rejects_foreign_writers() {
    let ok = "O|S-1-5-18\r\nAllow|S-1-5-18|983103|None\r\nAllow|S-1-5-32-545|131097|None\r\n\
              Allow|S-1-5-32-545|-2147483648|InheritOnly\r\nAllow|S-1-3-0|268435456|InheritOnly\r\n";
    check_service_key(ok).unwrap();
    for bad in [
        "Allow|S-1-5-32-545|131103|None", // запись значений и подразделов
        "Allow|S-1-1-0|262144|None",      // WRITE_DAC
        "Allow|S-1-5-11|524288|None",     // WRITE_OWNER
        "Allow|S-1-5-4|1073741824|InheritOnly",
        "Allow|S-1-3-0|983103|None",
        "O|S-1-5-21-1-2-3-1001",
        "мусор",
    ] {
        assert!(
            check_service_key(&format!("{ok}{bad}\r\n")).is_err(),
            "{bad}"
        );
    }
    assert!(check_service_key("").is_err());
}

fn wait_state(state: &str) {
    let end = Instant::now() + Duration::from_secs(30);
    while Instant::now() < end {
        if sc(&["query", NAME]).contains(state) {
            return;
        }
        sleep(Duration::from_millis(300));
    }
    panic!("служба не перешла в {state}: {}", sc(&["query", NAME]));
}

/// Тип запуска службы: `AUTO_START` или `DISABLED`.
fn start_type(t: &str) {
    let qc = sc(&["qc", NAME]);
    assert!(qc.contains(t), "{qc}");
}

/// Убирает ссылки, которые тест ставит в каталоге данных (ссылки с чужими именами `uninstall-service.ps1` оставляет, а с
/// ними и каталог). Удаляется только сама ссылка, не её цель: `remove_dir` у junction, `remove_file` у жёсткой ссылки.
fn remove_test_links(data: &Path) {
    for dir in [data.join("reports").join("jct"), data.join("updates")] {
        if dir.is_symlink() {
            let _ = std::fs::remove_dir(&dir);
        }
    }
    let _ = std::fs::remove_file(data.join("logs").join("agent.log"));
}

#[test]
fn cleanup_removes_links_not_targets() {
    let work = Path::new(env!("CARGO_TARGET_TMPDIR")).join("service-test-links");
    let _ = std::fs::remove_dir_all(&work);
    let (data, outside) = (work.join("data"), work.join("outside"));
    for d in [data.join("reports"), data.join("logs"), outside.clone()] {
        std::fs::create_dir_all(d).unwrap();
    }
    let (kept, log) = (outside.join("a.txt"), data.join("logs").join("agent.log"));
    std::fs::write(&kept, "x").unwrap();
    std::fs::hard_link(&kept, &log).unwrap();
    let junctions = [data.join("reports").join("jct"), data.join("updates")];
    for j in &junctions {
        assert!(Command::new("cmd.exe")
            .args(["/c", "mklink", "/J"])
            .args([j, &outside])
            .status()
            .unwrap()
            .success());
    }
    remove_test_links(&data);
    for l in junctions.iter().chain([&log]) {
        assert!(l.symlink_metadata().is_err(), "ссылка осталась: {l:?}");
    }
    assert_eq!(std::fs::read_to_string(&kept).unwrap(), "x");
    // Обычный каталог updates — не ссылка теста: его убирает uninstall-service.ps1.
    std::fs::create_dir(data.join("updates")).unwrap();
    remove_test_links(&data);
    assert!(data.join("updates").is_dir());
    let _ = std::fs::remove_dir_all(&work);
}

/// Убирает всё, что меняет тест (TEST_POLICY, правило 5), даже при его падении: службу с данными, учётную запись
/// `guardianit` и каталоги в %TEMP%.
struct Cleanup;
impl Drop for Cleanup {
    fn drop(&mut self) {
        remove_test_links(Path::new(r"C:\ProgramData\GuardianAI"));
        let _ = std::fs::remove_file(ESU_OUT);
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/uninstall-service.ps1"))
            .arg("-PurgeLogs")
            .status();
        let _ = Command::new("net.exe")
            .args(["user", "guardianit", "/delete"])
            .output();
        for d in ["guardian-it-outside", "guardian-it-staging-outside"] {
            let _ = std::fs::remove_dir_all(std::env::temp_dir().join(d));
        }
    }
}

fn agent_log() -> String {
    std::fs::read_to_string(r"C:\ProgramData\GuardianAI\logs\agent.log").unwrap_or_default()
}

fn wait_log(line: &str) -> String {
    let end = Instant::now() + Duration::from_secs(15);
    while Instant::now() < end {
        let log = agent_log();
        if log.contains(line) {
            return log;
        }
        sleep(Duration::from_millis(300));
    }
    panic!("нет строки «{line}» в журнале службы:\n{}", agent_log());
}

/// Копия тестового exe рядом с `guardian-agent.exe` и её ответ (T-0206, [`esu_license_check`]).
const ESU_EXE: &str = r"C:\Program Files\GuardianAI\esu-probe.exe";
const ESU_OUT: &str = r"C:\ProgramData\GuardianAI\logs\esu-probe.txt";

/// Не тест, а тело пробы: его запускает диспетчер служб под токеном службы ([`esu_license_check`]).
#[test]
#[ignore = "запускает esu_license_check от имени службы"]
fn esu_probe_in_service() {
    use windows_sys::Win32::Security::Authentication::Identity::{SLClose, SLOpen};
    let mut h = std::ptr::null_mut();
    // SAFETY: h — выходной параметр; закрывается сразу при успехе.
    let hr = unsafe { SLOpen(&mut h) };
    if hr >= 0 {
        // SAFETY: h открыт выше.
        unsafe { SLClose(h) };
    }
    let license = guardian_agent::windows_update::esu_license();
    let text = format!(
        "SLOpen: {hr:#010x}\nESU: {license:?}\nuser: {:?}\nrestricted: {}\nend\n",
        guardian_ipc::pipe::current_user().map(|p| p.user_sid),
        guardian_ipc::pipe::token_is_restricted()
    );
    std::fs::write(ESU_OUT, text).unwrap();
}

/// T-0206: отвечает ли служба лицензирования Windows под учётной записью службы Guardian. ImagePath на время пробы
/// указывает на копию этого теста, поэтому токен (LocalService, restricted SID, список прав) настоящий. Диспетчеру проба
/// не отвечает, и `sc start` заканчивается ошибкой — это ожидаемо. На раннере Windows Server проверяется только сам
/// вызов: лицензии ESU для Windows 10 там нет. Чужие службы тест не трогает.
fn esu_license_check() {
    std::fs::copy(std::env::current_exe().unwrap(), ESU_EXE).unwrap();
    log(&format!("sppsvc до пробы:\n{}", sc(&["query", "sppsvc"])));
    let bin = format!("\"{ESU_EXE}\" esu_probe_in_service --exact --ignored --nocapture");
    sc_ok(&["config", NAME, "binPath=", &bin]);
    let started = sc(&["start", NAME]);
    let end = Instant::now() + Duration::from_secs(60);
    let text = loop {
        let t = std::fs::read_to_string(ESU_OUT).unwrap_or_default();
        if t.ends_with("end\n") {
            break t;
        }
        assert!(
            Instant::now() < end,
            "проба ESU не ответила: {started}\n{}",
            sc(&["query", NAME])
        );
        sleep(Duration::from_millis(300));
    };
    log(&format!("ESU под учётной записью службы:\n{text}"));
    wait_state("STOPPED");
    set_image_path("service");
    std::fs::remove_file(ESU_OUT).unwrap();
    std::fs::remove_file(ESU_EXE).unwrap();
    for line in [
        "SLOpen: 0x00000000\n",
        "user: Some(\"S-1-5-19\")\n",
        "restricted: true\n",
    ] {
        assert!(text.contains(line), "нет «{line}»:\n{text}");
    }
    assert!(
        !text.contains("ESU: Unknown"),
        "служба лицензирования не отвечает под LocalService:\n{text}"
    );
}

fn set_image_path(args: &str) {
    let bin = format!("\"C:\\Program Files\\GuardianAI\\guardian-agent.exe\" {args}");
    assert!(Command::new("sc.exe")
        .args(["config", NAME, "binPath=", &bin])
        .status()
        .unwrap()
        .success());
}

/// IPC (граница Г2) на настоящей службе: канал создан службой под LocalService с restricted SID, DACL — только
/// SYSTEM и пользователь консоли, клиент проверяет сервер по SCM, служба проверяет клиента, токен не повторить.
fn ipc_checks() {
    use guardian_ipc::pipe::{
        current_user, is_guardian_service, request, sddl_trustee, service_link, Conn, Link, Server,
    };
    use guardian_ipc::PIPE_NAME;
    use guardian_shared_types::{
        parse_ipc_hello, parse_ipc_response, IpcCommand, IpcError, IpcRequest, SchemaVersion,
        ServiceState,
    };

    let me = current_user().expect("пользователь теста");
    // 1. Релизная политика (без флага): тестовый exe не guardian-desktop.exe из каталога установки → отказ по пути.
    //    Строка «path» (а не «process») доказывает, что служба под своим токеном читает путь exe клиента.
    assert!(Command::new("sc.exe")
        .args(["start", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("RUNNING");
    wait_log("ipc: listening (restricted token)");
    assert!(request(PIPE_NAME, IpcCommand::ServiceStatus, is_guardian_service).is_err());
    wait_log("ipc: client rejected: path");
    assert!(Command::new("sc.exe")
        .args(["stop", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("STOPPED");

    // 2. Debug-сборка с явным флагом: путь и подпись не проверяются, сессия и пользователь — да.
    //    Сначала имя канала занято до старта службы (УГ-02): служба пишет об этом в журнал, десктоп видит тревогу,
    //    а не «служба недоступна». Захватчик ушёл — служба занимает канал сама.
    set_image_path("service --dev-any-client");
    let squatter = Server::create(PIPE_NAME, Some(&me.user_sid)).expect("занять имя канала");
    assert!(Command::new("sc.exe")
        .args(["start", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("RUNNING");
    wait_log("ipc: pipe name taken or unavailable");
    assert_eq!(service_link(), Link::Foreign);
    drop(squatter);
    wait_log("ipc: dev mode");
    // Сервер ждёт запрос (dev-политика), поэтому DACL канала можно прочитать, пока соединение открыто.
    // Канал появляется чуть позже строки «dev mode» — ждём его.
    let end = Instant::now() + Duration::from_secs(15);
    let c = loop {
        match Conn::open(PIPE_NAME, is_guardian_service) {
            Ok(c) => break c,
            Err(e) if Instant::now() > end => {
                panic!("канал службы; сервер — служба GuardianAI: {e}")
            }
            Err(_) => sleep(Duration::from_millis(300)),
        }
    };
    let sd = c.security().unwrap();
    // Владелец — LocalService: канал создан службой под её (restricted) токеном.
    assert!(sd.starts_with("O:LS"), "{sd}");
    let dacl = &sd[sd.find("D:").unwrap()..];
    assert!(dacl.starts_with("D:P"), "{sd}");
    assert_eq!(dacl.matches("(A;").count(), 2, "{sd}");
    assert!(dacl.contains(";;;SY)"), "{sd}");
    assert!(
        dacl.contains(&format!("(A;;0x120183;;;{})", sddl_trustee(&me.user_sid))),
        "{sd}"
    );
    drop(c);
    let r =
        request(PIPE_NAME, IpcCommand::ServiceStatus, is_guardian_service).expect("ответ службы");
    assert_eq!(r.service_state(), Some(ServiceState::Running));
    assert_eq!(service_link(), Link::Running);
    // Чужой «сервер» клиент не принимает.
    assert!(request(PIPE_NAME, IpcCommand::ServiceStatus, |_| false).is_err());
    // Токен из одного соединения в другом не работает.
    let c1 = Conn::open(PIPE_NAME, is_guardian_service).unwrap();
    let h1 = parse_ipc_hello(std::str::from_utf8(&c1.recv().unwrap()).unwrap()).unwrap();
    drop(c1);
    let c2 = Conn::open(PIPE_NAME, is_guardian_service).unwrap();
    c2.recv().unwrap();
    let replay = IpcRequest::new(
        SchemaVersion::V20,
        h1.token().into(),
        h1.snapshot_id().into(),
        IpcCommand::ServiceStatus,
        None,
    )
    .unwrap();
    c2.send(&serde_json::to_vec(&replay).unwrap()).unwrap();
    let r = parse_ipc_response(std::str::from_utf8(&c2.recv().unwrap()).unwrap()).unwrap();
    assert_eq!(r.error(), Some(IpcError::BadToken));
    drop(c2);
    assert!(Command::new("sc.exe")
        .args(["stop", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("STOPPED");
    set_image_path("service");
}

/// T-0017 (замер, docs/PERF_BASELINE.md): только если CI задал `GUARDIAN_PERF_DIR`. `hold == false` — кладёт маркер
/// «отчёт готов» (с него сэмплер считает фазу «простой»); `hold == true` — держит службу в простое
/// `GUARDIAN_PERF_IDLE_SECS` секунд, не пересоздавая её. Без переменных не делает ничего.
fn perf_phase(hold: bool) {
    let Some(dir) = std::env::var_os("GUARDIAN_PERF_DIR") else {
        return;
    };
    if !hold {
        std::fs::write(Path::new(&dir).join("perf.report-ready"), b"").expect("маркер замера");
        return;
    }
    let secs: u64 = std::env::var("GUARDIAN_PERF_IDLE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    sleep(Duration::from_secs(secs));
}

/// `EditionID` из реестра (`reg query`); не прочитан — пустая строка, и проверка идёт как для клиентской Windows
/// (строже: молча пропускать утверждение нельзя).
fn edition_id() -> String {
    let out = Command::new("reg.exe")
        .args([
            "query",
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
            "/v",
            "EditionID",
        ])
        .output()
        .expect("reg.exe");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| l.trim().strip_prefix("EditionID"))
        .and_then(|r| r.trim().strip_prefix("REG_SZ"))
        .map(|v| v.trim().to_owned())
        .unwrap_or_default()
}

/// Полная проверка на настоящей службе (LocalService, ограниченный токен): rescan → ожидание конца → разбор отчёта.
/// То, что служба под этим токеном прочитать не может (пути процессов других сеансов, HKCU), не должно попасть в
/// `checked`; файл отчёта записан и разбирается. Клиент — в dev-режиме (путь и подпись клиента не проверяются).
fn scan_checks() {
    use guardian_ipc::pipe::{latest_report, rescan, Conn, ReportReply};
    use guardian_ipc::PIPE_NAME;
    use guardian_rules_engine::report::Weights;
    use guardian_shared_types::{Component, EventKind, ReportState};

    // Ключ записи обновлений — с теми же правами, что создаёт `update`: процесс разбора не должен его прочитать.
    assert!(guardian_agent::update::create_record_key(), "ключ записи");
    set_image_path("service --dev-any-client --dev-check-threat-parser");
    assert!(Command::new("sc.exe")
        .args(["start", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("RUNNING");
    wait_log("ipc: dev mode");
    // T-0155: процесс разбора в AppContainer запускается под настоящим токеном службы (LocalService, restricted, одна
    // привилегия). Согласия нет — в сеть служба не ходит, что и пишет в журнал.
    wait_log("threat data: parser sandbox ok");
    let journal = wait_log("threat data: no consent, nothing is downloaded");
    // T-0172: служба спрашивает Windows, лимитное ли подключение. В серверной Windows раннера ответа нет, но код —
    // именно «нет интерфейса», а не отказ в доступе под этим токеном.
    let no_manager = format!(
        "threat data: connection cost unknown, treated as unmetered (code {})",
        guardian_agent::threat_data::NO_COST_MANAGER
    );
    assert!(
        journal.contains("threat data: connection cost readable") || journal.contains(&no_manager),
        "{journal}"
    );
    assert!(!journal.contains("threat data: update"), "{journal}");
    // Изнутри контейнера под этим токеном: каталог данных, ключ и канал IPC существуют (иначе код был бы 2 или 3), но
    // закрыты.
    for probe in guardian_agent::threat_sandbox::PROBES {
        assert!(
            journal.contains(&format!("{probe} (code 5)")),
            "{probe}:\n{journal}"
        );
    }
    assert!(reg_ok(&["delete", r"HKLM\SOFTWARE\GuardianAI", "/f"]));
    let end = Instant::now() + Duration::from_secs(15);
    while Conn::open(PIPE_NAME, guardian_ipc::pipe::is_guardian_service).is_err() {
        assert!(Instant::now() < end, "канал службы не появился");
        sleep(Duration::from_millis(300));
    }
    let answer = |r: ReportReply| match r {
        ReportReply::Answer(a) => *a,
        other => panic!("служба не ответила по схеме: {other:?}"),
    };
    assert_eq!(
        guardian_ipc::pipe::threat_data(),
        guardian_ipc::pipe::ServiceReply::Answer(false)
    );
    // Отчёта до первой проверки нет — это не «в порядке».
    assert_eq!(answer(latest_report()).state, ReportState::NoReport);
    // Журнал действий (T-0033) — по настоящему каналу. Служба действий не выполняет (команды нет в схеме), журнал
    // пишет помощник исправлений; в CI его не запускают (система не меняется), поэтому журнал пуст.
    assert_eq!(
        guardian_ipc::pipe::action_log(),
        guardian_ipc::pipe::ServiceReply::Answer(vec![])
    );
    // Обновления (T-0116): без согласия служба молчит; по IPC его не дать, а файл помощника она читает под своим настоящим
    // токеном. Ключей выпуска в сборке нет, поэтому запросов нет и после «да».
    {
        use guardian_ipc::pipe::{update_status, ServiceReply};
        use guardian_ipc::{UpdateChecks, UpdateResult, UpdateStatus};
        let want = |checks| {
            let s = UpdateStatus::new(checks, UpdateResult::Unconfirmed, None, None).unwrap();
            ServiceReply::Answer(s)
        };
        wait_log("update: checks are not allowed, nothing is requested");
        assert_eq!(update_status(), want(UpdateChecks::Off));
        for (on, state) in [
            (true, UpdateChecks::On),
            (false, UpdateChecks::Off),
            (true, UpdateChecks::On),
        ] {
            assert_eq!(update_checks_by_helper(on), Some(0));
            assert_eq!(update_status(), want(state));
        }
    }
    let started = answer(rescan());
    assert!(
        matches!(
            started.state,
            ReportState::ScanStarted | ReportState::ScanRunning
        ),
        "{:?}",
        started.state
    );
    // Ждём конца: полная проверка идёт вне потока канала, `latest_report` отвечает всё это время.
    let end = Instant::now() + Duration::from_secs(240);
    let done = loop {
        let a = answer(latest_report());
        match a.state {
            ReportState::Report => break a,
            ReportState::ScanRunning | ReportState::ScanStarted => {}
            other => panic!(
                "проверка закончилась не отчётом: {other:?}\n{}",
                agent_log()
            ),
        }
        assert!(
            Instant::now() < end,
            "проверка не закончилась:\n{}",
            agent_log()
        );
        sleep(Duration::from_millis(500));
    };
    let report = done.report.expect("отчёт");
    assert!(
        report.vulnerabilities().is_none(),
        "согласия на загрузку нет"
    );
    perf_phase(false); // T-0017: маркер «отчёт готов» для сэмплера

    // УГ-13 (T-0201): сеансы процессов читаются под токеном службы (LocalService, restricted SID).
    let text = wait_log("process: sessions read");
    assert!(!text.contains("process: sessions not read"), "{text}");
    for line in text.lines().filter(|l| l.contains("process: sessions")) {
        log(&format!("журнал службы: {line}"));
    }

    let (checked, incomplete) = (report.checked_components(), report.incomplete_components());
    for c in checked {
        assert!(
            !incomplete.contains(c),
            "{c:?} одновременно проверен и неполон"
        );
    }
    // Под LocalService пути процессов других сеансов недоступны: процессы — «неполно», процессы и сеть не «проверены».
    assert!(
        incomplete.contains(&Component::Process),
        "Process должен быть в incomplete: {incomplete:?}"
    );
    assert!(
        !checked.contains(&Component::Process) && !checked.contains(&Component::Network),
        "Process и Network не должны быть в checked: {checked:?}"
    );
    // Правила брандмауэра (источник признака «серверы обновлений закрыты», T-0093) читаются под LocalService:
    // иначе Windows Update был бы «неполон». Выводим виды и метки событий.
    let wu: Vec<String> = report
        .events()
        .iter()
        .filter(|e| e.component() == Component::WindowsUpdate)
        .map(|e| format!("{:?}/{}", e.kind(), e.subject().map_or("-", |s| s.name())))
        .collect();
    assert!(
        !incomplete.contains(&Component::WindowsUpdate),
        "правила брандмауэра под LocalService не читаются: события Windows Update: {wu:?}"
    );
    // На клиентской Windows у Windows Update нет `check_failed`: `Err` из `windows_update::collect()` и «неизвестно»
    // по любому полю дают его, а `incomplete` при этом пуст — одной проверки выше мало. Причина (имя поля) — в
    // журнале службы строкой `windows_update: unknown <Поле>`. На Server (`edition_from_id` == `NoTerm`, не `ServerRdsh`; образ GitHub-hosted)
    // срок поддержки неизвестен по построению (`Edition::NoTerm`), там `check_failed` штатен: утверждение пропущено.
    use guardian_agent::windows_update::{edition_from_id, Edition};
    let edition = edition_id();
    if edition_from_id(Some(&edition)) == Edition::NoTerm {
        eprintln!(
            "scan_checks: EditionID={edition}: утверждение «у windows_update нет check_failed» ПРОПУЩЕНО (Server); события: {wu:?}"
        );
    } else {
        assert!(
            !wu.iter().any(|e| e.starts_with("CheckFailed")),
            "EditionID={edition}: у windows_update не должно быть check_failed: {wu:?}\n{}",
            agent_log()
        );
        assert!(
            checked.contains(&Component::WindowsUpdate),
            "EditionID={edition}: windows_update должен быть проверен: checked={checked:?}"
        );
    }
    // SmartScreen (T-0197): политики и параметр компьютера под LocalService читаются (нет `check_failed`), личные
    // настройки — нет, поэтому «не полностью», а не «проверен».
    let ss: Vec<String> = report
        .events()
        .iter()
        .filter(|e| e.component() == Component::Smartscreen)
        .map(|e| format!("{:?}/{}", e.kind(), e.subject().map_or("-", |s| s.name())))
        .collect();
    // Вид полей служба пишет в журнал сама: этот тест работает под другой учётной записью.
    let journal = agent_log();
    let kinds: Vec<&str> = journal
        .lines()
        .filter_map(|l| l.split_once(" smartscreen: ").map(|(_, kind)| kind))
        .collect();
    self::log(&format!(
        "scan_checks: SmartScreen под LocalService: {kinds:?}, incomplete={}, checked={}, события: {ss:?}",
        incomplete.contains(&Component::Smartscreen),
        checked.contains(&Component::Smartscreen)
    ));
    assert!(
        !ss.iter().any(|e| e.starts_with("CheckFailed")),
        "SmartScreen под LocalService не читается: {kinds:?}, {ss:?}"
    );
    for field in ["apps_policy", "apps_machine", "edge_policy"] {
        assert!(
            kinds.iter().any(|k| k.starts_with(field)),
            "нет вида поля {field} в журнале службы:\n{journal}"
        );
    }
    assert!(
        incomplete.contains(&Component::Smartscreen) && !checked.contains(&Component::Smartscreen),
        "Smartscreen: в incomplete, не в checked: {incomplete:?} / {checked:?}"
    );
    // Каждый обязательный компонент отмечен: проверен, неполон или есть `check_failed` — иначе он молча пропал.
    let failed: Vec<Component> = report
        .events()
        .iter()
        .filter(|e| e.kind() == EventKind::CheckFailed)
        .map(|e| e.component())
        .collect();
    for c in &Weights::builtin().required_components {
        assert!(
            checked.contains(c) || incomplete.contains(c) || failed.contains(c),
            "обязательный компонент {c:?} пропал из отчёта без отметки: checked={checked:?} incomplete={incomplete:?} failed={failed:?}"
        );
    }
    // HKCU не читается: Autostart и Program неполны и не «проверены», пока константы выключены.
    if !guardian_agent::autostart::USER_SOURCES_COLLECTED {
        assert!(
            incomplete.contains(&Component::Autostart) && !checked.contains(&Component::Autostart),
            "Autostart: в incomplete, не в checked: {incomplete:?} / {checked:?}"
        );
    }
    if !guardian_agent::programs::USER_SOURCE_COLLECTED {
        assert!(
            incomplete.contains(&Component::Program) && !checked.contains(&Component::Program),
            "Program: в incomplete, не в checked: {incomplete:?} / {checked:?}"
        );
    }
    // Файл отчёта записан и разбирается тем же парсером.
    let path = Path::new(r"C:\ProgramData\GuardianAI\reports")
        .join(format!("report-{}.json", report.report_id()));
    let saved = guardian_agent::report_store::read_report(&path).expect("файл отчёта разбирается");
    // УГ-13: владелец данных пользователя — учётная запись этого сеанса; в ответе службы SID нет.
    let me = guardian_ipc::pipe::current_user().unwrap().user_sid;
    assert!(saved.owner().is(&me), "владелец отчёта не определён");
    assert!(!serde_json::to_string(&report).unwrap().contains(&me));
    let saved = saved.for_viewer(&me);
    assert_eq!(saved.report_id(), report.report_id());
    assert_eq!(
        saved.incomplete_components(),
        incomplete,
        "incomplete в файле расходится с ответом службы"
    );
    // Сразу вторая проверка — слишком часто, и это отдельный код.
    assert_eq!(answer(rescan()).state, ReportState::TooOften);
    perf_phase(true);
    assert!(Command::new("sc.exe")
        .args(["stop", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("STOPPED");
    set_image_path("service");
}

/// T-0155: обычный пользователь (настоящая учётная запись) не может ни изменить загруженные данные, ни дать согласие за
/// владельца компьютера, ни прочитать их. Вход — в этом потоке, олицетворением.
fn threats_are_closed_to_ordinary_user(user: &str, password: &str, threats: &Path) {
    use std::fs::{self, File, OpenOptions};
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        ImpersonateLoggedOnUser, LogonUserW, RevertToSelf, LOGON32_LOGON_NETWORK,
        LOGON32_PROVIDER_DEFAULT,
    };
    let set = format!("kev-{}.jsonl", "a".repeat(64));
    for f in [&set, "index.json"] {
        fs::write(threats.join(f), "x").unwrap();
    }
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (u, d, p) = (wide(user), wide("."), wide(password));
    let mut token = std::ptr::null_mut();
    // SAFETY: строки живут до конца вызова; токен закрывается ниже.
    let ok = unsafe {
        LogonUserW(
            u.as_ptr(),
            d.as_ptr(),
            p.as_ptr(),
            LOGON32_LOGON_NETWORK,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    assert_ne!(ok, 0, "вход: {}", std::io::Error::last_os_error());
    // SAFETY: токен открыт; RevertToSelf — до любой проверки, которая может упасть.
    assert_ne!(unsafe { ImpersonateLoggedOnUser(token) }, 0);
    let control = File::open(r"C:\Windows\System32\drivers\etc\hosts").is_ok();
    let write = |n: &str| {
        OpenOptions::new()
            .write(true)
            .open(threats.join(n))
            .map(drop)
    };
    let tried = [
        ("изменить набор", write(&set)),
        ("изменить индекс", write("index.json")),
        ("удалить набор", fs::remove_file(threats.join(&set))),
        ("дать согласие", fs::write(threats.join("consent"), "x")),
        ("прочитать набор", File::open(threats.join(&set)).map(drop)),
        (
            "переименовать каталог",
            fs::rename(threats, threats.with_extension("old")),
        ),
    ];
    unsafe {
        RevertToSelf();
        CloseHandle(token);
    }
    assert!(control, "вход обычного пользователя работает");
    for (what, r) in tried {
        let code = r.err().and_then(|e| e.raw_os_error());
        assert_eq!(code, Some(5), "обычный пользователь: {what}");
    }
    assert!(threats.join(&set).exists() && !threats.join("consent").exists());
}

/// T-0166: удаление и обновление, когда дескриптор службы держит другой процесс (например, открыто `services.msc`), —
/// с теми же параметрами скриптов, что у MSI (`installer/Package.wxs`).
fn held_handle_checks() {
    const PENDING: &str = "помечена к удалению";
    let exe = env!("CARGO_BIN_EXE_guardian-agent");
    let data = Path::new(r"C:\ProgramData\GuardianAI");

    // Удаление: предупреждение, код 0; дескриптор закрыт — службы нет.
    ps("install-service.ps1", &["-Exe", exe, "-Start"]);
    let held = hold_service();
    let (ok, text) = ps_text("", "uninstall-service.ps1", "-PurgeLogs -KeepFiles");
    assert!(
        ok && text.contains(PENDING),
        "удаление при открытом дескрипторе:\n{text}"
    );
    assert!(!data.exists(), "данные удалены");
    assert!(!sc(&["query", NAME]).contains("1060"), "дескриптор держит");
    drop(held);
    wait_service_gone();

    // Служба осталась и к удалению не помечена (sc.exe подменён и ничего не делает) — ошибка.
    ps("install-service.ps1", &["-Exe", exe, "-Start"]);
    let clean = service_config();
    let clean_acl = service_key_acl();
    let (ok, text) = ps_text(
        "function global:sc.exe { $global:LASTEXITCODE = 0 }",
        "uninstall-service.ps1",
        "-KeepFiles",
    );
    assert!(
        !ok && text.contains("Удаление не завершено") && !text.contains(PENDING),
        "оставшаяся служба — ошибка:\n{text}"
    );

    // Обновление: служба не удаляется, а останавливается и настраивается заново, поэтому дескриптор не мешает.
    let upgrade = |exe: &str| {
        ps("uninstall-service.ps1", &["-KeepFiles", "-KeepService"]);
        wait_state("STOPPED");
        start_type("DISABLED");
        ps_text(
            "",
            "install-service.ps1",
            &format!("-Exe '{exe}' -Start -KeepFiles -KeepData"),
        )
    };
    // Переменные ProgramData и SystemDrive в настройках службы не уводят её журнал: он там же, и чужого каталога нет. (Путь
    // ProgramData записан в реестре как %SystemDrive%\ProgramData.)
    const FAKE: &str = r"C:\guardian-it-program-data";
    let started = || agent_log().matches("service: started").count();
    wait_state("STOPPED"); // остановил прерванный uninstall выше
    let before = started();
    let key = format!(r"HKLM\SYSTEM\CurrentControlSet\Services\{NAME}");
    let env = format!(r"ProgramData={FAKE}\0SystemDrive=Q:\0SystemRoot=Q:\Windows");
    assert!(reg_ok(&[
        "add",
        &key,
        "/v",
        "Environment",
        "/t",
        "REG_MULTI_SZ",
        "/d",
        &env,
        "/f"
    ]));
    sc_ok(&["start", NAME]);
    wait_state("RUNNING");
    assert!(started() > before, "{}", agent_log());
    assert!(!Path::new(FAKE).exists());

    let held = hold_service();
    // Прежние настройки службы не сохраняются: установщик задаёт их заново.
    for args in [
        &["failureflag", NAME, "1"][..],
        &["failure", NAME, "command=", "cmd.exe /c rem"],
        &[
            "config",
            NAME,
            "group=",
            "guardian-it",
            "start=",
            "delayed-auto",
        ],
        &["triggerinfo", NAME, "start/networkon"],
    ] {
        sc_ok(args);
    }
    let params = format!(r"{key}\Parameters\x");
    for (k, v, t, d) in [
        (&key, "Foreign", "REG_SZ", "1"),
        (&params, "y", "REG_SZ", "1"),
        (&key, "PreshutdownTimeout", "REG_DWORD", "5000"),
    ] {
        assert!(reg_ok(&["add", k, "/v", v, "/t", t, "/d", d, "/f"]));
    }
    // Ссылка реестра — последней: цель, запись о манифестах, должна уцелеть.
    assert!(reg_ok(&["add", UPDATE_KEY, "/v", "it", "/d", "1", "/f"]));
    link_in_service_key();
    assert!(
        reg_ok(&["query", &format!(r"{key}\link"), "/v", "it"]),
        "ссылка ведёт к цели"
    );
    let granted = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", GRANT_KEY])
        .status()
        .unwrap();
    assert!(granted.success());
    assert!(
        check_service_key(&service_key_acl()).is_err(),
        "«Пользователям» выдано право SetValue"
    );
    let spoiled = service_config();
    for want in [
        "Environment=ProgramData=",
        "FailureActionsOnNonCrashFailures=1",
        "FailureCommand=cmd.exe",
        "Group=guardian-it",
        "DelayedAutostart=1",
        r"\TriggerInfo\",
        "PreshutdownTimeout=5000",
        "Foreign=1",
        r"\Parameters\x]",
    ] {
        assert!(spoiled.contains(want), "нет «{want}»:\n{spoiled}");
    }
    set_image_path("service --dev-any-client");
    for args in [
        &["sidtype", NAME, "none"][..],
        &[
            "privs",
            NAME,
            "SeChangeNotifyPrivilege/SeSystemtimePrivilege",
        ],
        &["config", NAME, "obj=", "LocalSystem", "depend=", "EventLog"],
    ] {
        assert!(Command::new("sc.exe")
            .args(args)
            .status()
            .unwrap()
            .success());
    }
    let all = service_config();
    let diff: Vec<&str> = all.lines().filter(|l| !clean.contains(l)).collect();
    log(&format!(
        "испорченные настройки службы:\n{}",
        diff.join("\n")
    ));
    let (ok, text) = upgrade(exe);
    assert!(ok, "обновление при открытом дескрипторе:\n{text}");
    wait_state("RUNNING");
    start_type("AUTO_START");
    let qc = sc(&["qc", NAME]);
    assert!(
        qc.contains("\"C:\\Program Files\\GuardianAI\\guardian-agent.exe\" service\r")
            && qc.contains("NT AUTHORITY\\LocalService")
            && !qc.contains("EventLog"),
        "{qc}"
    );
    assert_eq!(sid_type(&sc(&["qsidtype", NAME])), "RESTRICTED");
    assert_eq!(
        privileges(&sc(&["qprivs", NAME])),
        ["SeChangeNotifyPrivilege"]
    );
    let sd = sc(&["sdshow", NAME]);
    assert_eq!(sd.split("S:").next().unwrap().trim(), install_sddl());

    // Настройки и права раздела после обновления — те же, что после чистой установки; цель ссылки реестра цела.
    assert_eq!(service_config(), clean);
    assert_eq!(service_key_acl(), clean_acl);
    check_service_key(&clean_acl).unwrap();
    assert!(reg_ok(&["query", UPDATE_KEY, "/v", "it"]));
    assert!(reg_ok(&["delete", UPDATE_KEY, "/f"]));

    // Учётная запись, зависимость, DACL или права раздела реестра после настройки не те (подменённый sc.exe портит их после failureflag, последней настройки) —
    // ошибка и откат: прежняя служба остановлена и отключена. Следующее обновление её чинит.
    let spoil = |args: &str| {
        format!(
            "function global:sc.exe {{ $real = Join-Path ([Environment]::SystemDirectory) 'sc.exe'; & $real @args
if ($args[0] -eq 'failureflag') {{ {args} | Out-Null; if ($LASTEXITCODE) {{ throw 'подмена не удалась' }} }} }}"
        )
    };
    let bad_dacl = format!("& $real sdset {NAME} '{}(A;;RP;;;BU)'", install_sddl());
    let bad = [
        (
            format!("& $real config {NAME} obj= LocalSystem"),
            "Учётная запись службы не та",
        ),
        (
            format!("& $real config {NAME} depend= EventLog"),
            "У службы есть зависимости",
        ),
        (bad_dacl, "DACL службы не тот"),
        (GRANT_KEY.into(), "Раздел службы могут менять посторонние"),
        (
            "[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\GuardianAI', 'ServiceSidType', 1, 'DWord')".into(),
            "Значение ServiceSidType службы не то",
        ),
        (
            "[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\GuardianAI', 'FailureCommand', 'cmd.exe /c rem')".into(),
            "Значение FailureCommand службы не то",
        ),
        (
            "[Microsoft.Win32.Registry]::SetValue('HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\GuardianAI', 'FailureActions', [byte[]](@(0) * 44), 'Binary')".into(),
            "Значение FailureActions службы не то",
        ),
    ];
    for (args, why) in &bad {
        ps("uninstall-service.ps1", &["-KeepFiles", "-KeepService"]);
        let (ok, text) = ps_text(
            &spoil(args),
            "install-service.ps1",
            &format!("-Exe '{exe}' -Start -KeepFiles -KeepData"),
        );
        assert!(!ok && text.contains(why), "{args}:\n{text}");
        wait_state("STOPPED");
        start_type("DISABLED");
    }

    // То же после сверки, перед самым запуском (`sc config start= auto`): раздел открыт до обновления, и сброс прав этот
    // дескриптор не закрывает. Повторная сверка не даёт службе запуститься: строки о запуске в журнале нет.
    let late = |change: &str| {
        format!(
            "$global:held = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\\CurrentControlSet\\Services\\{NAME}', $true)
function global:sc.exe {{ $real = Join-Path ([Environment]::SystemDirectory) 'sc.exe'; & $real @args
if ($args[0] -eq 'config' -and $args -contains 'start=') {{
if (-not $global:held) {{ $global:held = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey('SYSTEM\\CurrentControlSet\\Services\\{NAME}', $true) }}
{change} | Out-Null; Write-Warning 'подмена после сверки'; $global:LASTEXITCODE = 0 }} }}"
        )
    };
    let late_bad = [
        (
            r#"$global:held.SetValue('ImagePath', '"C:\Program Files\GuardianAI\guardian-agent.exe" service --it', 'ExpandString')"#.to_string(),
            "ImagePath службы не тот",
        ),
        (
            "$global:held.SetValue('ObjectName', 'LocalSystem')".into(),
            "Учётная запись службы не та",
        ),
        (
            "$global:held.SetValue('Environment', [string[]]@('GUARDIAN_IT=1'), 'MultiString')".into(),
            "В разделе службы лишнее: Environment",
        ),
        (
            "$global:held.CreateSubKey('Parameters')".into(),
            "В разделе службы лишнее: Parameters",
        ),
        (bad[2].0.clone(), "DACL службы не тот"),
        (
            "$global:held.SetValue('ServiceSidType', 0, 'DWord')".into(),
            "Значение ServiceSidType службы не то",
        ),
        (
            "$global:held.SetValue('RequiredPrivileges', [string[]]@('SeChangeNotifyPrivilege', 'SeSystemtimePrivilege'), 'MultiString')".into(),
            "Значение RequiredPrivileges службы не то",
        ),
        (
            "$global:held.SetValue('FailureCommand', 'cmd.exe /c rem')".into(),
            "Значение FailureCommand службы не то",
        ),
    ];
    for (change, why) in &late_bad {
        ps("uninstall-service.ps1", &["-KeepFiles", "-KeepService"]);
        let before = started();
        let (ok, text) = ps_text(
            &late(change),
            "install-service.ps1",
            &format!("-Exe '{exe}' -Start -KeepFiles -KeepData"),
        );
        log(&format!("испорчено после сверки: {change}"));
        assert!(
            !ok && text.contains("подмена после сверки") && text.contains(why),
            "{change}:\n{text}"
        );
        wait_state("STOPPED");
        start_type("DISABLED");
        assert_eq!(started(), before, "{change}: служба запускалась");
    }
    let (ok, text) = upgrade(exe);
    assert!(ok, "{text}");
    wait_state("RUNNING");
    assert_eq!(service_config(), clean);

    // Сбой между сбросом раздела и sdset: у службы прежний DACL (лишняя безобидная запись отличает его от нашего). sdset идёт
    // сразу после сброса: постороннее значение уже убрано, а прежний ImagePath ещё не перенастроен.
    let old_dacl = format!("{}(A;;LC;;;BU)", install_sddl());
    sc_ok(&["sdset", NAME, &old_dacl]);
    assert!(reg_ok(&[
        "add", &key, "/v", "Foreign", "/t", "REG_SZ", "/d", "1", "/f"
    ]));
    set_image_path("service --it");
    ps("uninstall-service.ps1", &["-KeepFiles", "-KeepService"]);
    let (ok, text) = ps_text(
        "function global:sc.exe { if ($args[0] -eq 'sdset') { $global:LASTEXITCODE = 5; return }
& (Join-Path ([Environment]::SystemDirectory) 'sc.exe') @args }",
        "install-service.ps1",
        &format!("-Exe '{exe}' -Start -KeepFiles -KeepData"),
    );
    assert!(!ok && text.contains("sc sdset"), "{text}");
    wait_state("STOPPED");
    start_type("DISABLED");
    let sd = sc(&["sdshow", NAME]);
    assert_eq!(sd.split("S:").next().unwrap().trim(), old_dacl);
    let left = service_config();
    assert!(
        left.contains("service --it") && !left.contains("Foreign="),
        "sdset не сразу после сброса раздела:\n{left}"
    );
    let (ok, text) = upgrade(exe);
    assert!(ok, "{text}");
    wait_state("RUNNING");
    assert_eq!(service_config(), clean);

    // Сорванное обновление (новый exe не служба) прежнюю службу не удаляет, и откат MSI (RollbackUpgrade, RestoreService)
    // возвращает её в работу, хотя дескриптор всё ещё открыт.
    let (ok, text) = upgrade(r"C:\Windows\System32\whoami.exe");
    assert!(!ok, "{text}");
    wait_state("STOPPED");
    start_type("DISABLED");
    ps(
        "uninstall-service.ps1",
        &["-KeepFiles", "-KeepService", "-OnlyIfInstalled"],
    );
    ps(
        "install-service.ps1",
        &["-Exe", exe, "-Start", "-KeepFiles", "-KeepData"],
    );
    wait_state("RUNNING");
    start_type("AUTO_START");

    // Служба помечена к удалению ещё до обновления: отказ до изменений, прежняя служба работает.
    assert!(Command::new("sc.exe")
        .args(["delete", NAME])
        .status()
        .unwrap()
        .success());
    for (script, args) in [
        ("uninstall-service.ps1", "-KeepFiles -KeepService".into()),
        (
            "install-service.ps1",
            format!("-Exe '{exe}' -Start -KeepFiles -KeepData"),
        ),
    ] {
        let (ok, text) = ps_text("", script, &args);
        assert!(!ok && text.contains(PENDING), "{script}:\n{text}");
        wait_state("RUNNING");
    }
    // Удаление уже помеченной службы (sc delete отвечает 1072) — тоже предупреждение. Посторонний файл оставляет каталог
    // данных на месте, и об этом есть своё предупреждение.
    let foreign = data.join("foreign.txt");
    std::fs::write(&foreign, "x").unwrap();
    let (ok, text) = ps_text("", "uninstall-service.ps1", "-PurgeLogs -KeepFiles");
    assert!(
        ok && text.contains(PENDING) && text.contains("Каталог данных остался"),
        "{text}"
    );
    assert!(foreign.exists());
    drop(held);
    wait_service_gone();
    std::fs::remove_file(&foreign).unwrap();
    let (ok, text) = ps_text("", "uninstall-service.ps1", "-PurgeLogs");
    assert!(
        ok && !text.contains("остался") && !data.exists(),
        "чистая машина — без предупреждения об остатке:\n{text}"
    );

    // То же при чистой установке: ошибка, службы и данных нет.
    let fresh = bad.iter().map(|(a, why)| (spoil(a), why));
    for (args, why) in fresh.chain(late_bad.iter().map(|(a, why)| (late(a), why))) {
        let (ok, text) = ps_text(
            &args,
            "install-service.ps1",
            &format!("-Exe '{exe}' -Start"),
        );
        assert!(!ok && text.contains(why), "{args}:\n{text}");
        wait_service_gone();
        assert!(!data.exists(), "{args}: откат убирает данные");
    }

    // DACL новой службы ещё до sdset (его задаёт Windows): обычный пользователь менять её не может.
    let (ok, text) = ps_text(
        "function global:sc.exe { $real = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
if ($args[0] -eq 'sdset') { Write-Warning ('до sdset=' + ((& $real sdshow $args[1]) -join '')) }; & $real @args }",
        "install-service.ps1",
        &format!("-Exe '{exe}' -Start"),
    );
    assert!(ok, "{text}");
    let first = text
        .lines()
        .find_map(|l| l.split_once("до sdset="))
        .expect("DACL до sdset")
        .1;
    log(&format!("DACL новой службы до sdset: {first}"));
    check_service_dacl(first.split("S:").next().unwrap().trim()).unwrap();

    // Очистка данных сверх общего предела (он уменьшен до одной записи): предупреждение с путём, код 0, служба удалена.
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/uninstall-service.ps1");
    let limit = format!(
        "$ast = [Management.Automation.Language.Parser]::ParseFile('{}', [ref]$null, [ref]$null)
$f = $ast.Find({{ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] -and $args[0].Name -eq 'Initialize-GuardianPurge' }}, $true)
. ([scriptblock]::Create($f.Extent.Text)); Initialize-GuardianPurge; [GuardianPurge]::MaxTotal = 1",
        script.display()
    );
    let (ok, text) = ps_text(&limit, "uninstall-service.ps1", "-PurgeLogs");
    assert!(
        ok && text.contains("общий предел") && text.contains(data.to_str().unwrap()),
        "{text}"
    );
    wait_service_gone();
    assert!(data.exists(), "очистка остановлена");
    ps("uninstall-service.ps1", &["-PurgeLogs"]);
    assert!(!data.exists());
}

const GATE_REFUSED: &str = "не одноразовый раннер GitHub; службу не ставлю";

/// Что известно о среде прогона. Переменные окружения — лишь часть: их легко подставить на машине разработчика,
/// поэтому допуск требует ещё признаков самой машины.
struct RunnerProbe {
    ci: String,
    runner_environment: String,
    /// Сбой самой пробы (PowerShell, WMI): без неё о машине ничего не известно.
    probe_error: Option<String>,
    model: String,
    manufacturer: String,
    /// Учётная запись целиком (`МАШИНА\имя`), из токена процесса, а не из переменных окружения.
    account: String,
    machine: String,
    elevated: bool,
    /// Что от GuardianAI уже есть на машине (служба, каталоги данных и установки). Очистка теста (`-PurgeLogs`) снесла
    /// бы настоящую установку, поэтому допуск — только на чистой машине.
    leftovers: Vec<String>,
}

fn probe_runner() -> RunnerProbe {
    let var = |k: &str| std::env::var(k).unwrap_or_default();
    // Каталоги — через GetFolderPath, как в uninstall-service.ps1, а не из переменных окружения. Вывод — ASCII.
    let script = "$ErrorActionPreference = 'Stop'; $c = Get-CimInstance Win32_ComputerSystem
$id = [Security.Principal.WindowsIdentity]::GetCurrent()
[string]$c.Model; [string]$c.Manufacturer; $id.Name; [Environment]::MachineName
([Security.Principal.WindowsPrincipal]$id).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$left = @(); if (Get-Service -Name GuardianAI -ErrorAction SilentlyContinue) { $left += 'service GuardianAI' }
foreach ($f in 'CommonApplicationData', 'ProgramFiles') {
    $d = Join-Path ([Environment]::GetFolderPath($f)) 'GuardianAI'; if (Test-Path -LiteralPath $d) { $left += $d } }
'end'; $left";
    let o = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .expect("powershell");
    let out = String::from_utf8_lossy(&o.stdout);
    let lines: Vec<String> = out.lines().map(|l| l.trim().to_string()).collect();
    let end = lines.iter().position(|l| l == "end");
    let probe_error = match end {
        Some(5) if o.status.success() => None,
        _ => Some(format!(
            "{}: {}",
            o.status,
            String::from_utf8_lossy(&o.stderr).trim()
        )),
    };
    let at = |i: usize| lines.get(i).cloned().unwrap_or_default();
    RunnerProbe {
        ci: var("CI"),
        runner_environment: var("RUNNER_ENVIRONMENT"),
        model: at(0),
        manufacturer: at(1),
        account: at(2),
        machine: at(3),
        // IsInRole(Administrator) истинно только для повышенного токена: у отфильтрованного UAC — ложно.
        elevated: probe_error.is_none() && at(4) == "True",
        leftovers: lines[end.map_or(lines.len(), |e| e + 1)..].to_vec(),
        probe_error,
    }
}

/// Допуск к установке службы (TEST_POLICY, правило 5): все условия сразу, иначе — причина отказа.
fn runner_verdict(p: &RunnerProbe) -> Result<(), String> {
    if p.ci != "true" || p.runner_environment != "github-hosted" {
        return Err(format!(
            "нужен раннер GitHub (CI={:?}, RUNNER_ENVIRONMENT={:?})",
            p.ci, p.runner_environment
        ));
    }
    runner_machine_verdict(p)?;
    // Не в runner_machine_verdict: на раннере service_test_refuses_outside_runner выходит по машине, пока рядом идёт
    // настоящий тест и служба уже стоит.
    if !p.leftovers.is_empty() {
        return Err(format!(
            "машина не чистая, GuardianAI уже есть: {}",
            p.leftovers.join("; ")
        ));
    }
    Ok(())
}

/// Часть допуска без переменных окружения: сама машина похожа на одноразовый раннер GitHub (ВМ Azure, `runneradmin`,
/// повышенный процесс).
fn runner_machine_verdict(p: &RunnerProbe) -> Result<(), String> {
    if let Some(e) = &p.probe_error {
        return Err(format!("проба машины не удалась ({e})"));
    }
    if p.model != "Virtual Machine" || p.manufacturer != "Microsoft Corporation" {
        return Err(format!(
            "не ВМ Azure (Model={:?}, Manufacturer={:?})",
            p.model, p.manufacturer
        ));
    }
    if !account_local(p) || !account_user(p).eq_ignore_ascii_case("runneradmin") {
        return Err(format!(
            "учётная запись не локальная runneradmin ({:?}, локальная: {})",
            account_user(p),
            account_local(p)
        ));
    }
    if !p.elevated {
        return Err("процесс без прав администратора (не повышен)".into());
    }
    Ok(())
}

/// Имя пользователя без имени машины или домена: их в лог не печатаем.
fn account_user(p: &RunnerProbe) -> &str {
    p.account.rsplit('\\').next().unwrap_or_default()
}

/// Учётная запись этой машины, а не домена или другой машины.
fn account_local(p: &RunnerProbe) -> bool {
    !p.machine.is_empty()
        && p.account.len() > p.machine.len()
        && p.account.as_bytes()[p.machine.len()] == b'\\'
        && p.account[..p.machine.len()].eq_ignore_ascii_case(&p.machine)
}

/// Значения допуска — в лог прогона (имя машины — нет). Прямо в stderr, а не `eprintln!`: вывод макросов у пройденного теста libtest
/// перехватывает и не показывает.
fn log_gate(p: &RunnerProbe, v: &Result<(), String>) {
    use std::io::Write;
    let _ = writeln!(
        std::io::stderr(),
        "допуск теста службы: CI={:?} RUNNER_ENVIRONMENT={:?} Model={:?} Manufacturer={:?} account={:?} local={} elevated={} leftovers={:?} → {}",
        p.ci,
        p.runner_environment,
        p.model,
        p.manufacturer,
        account_user(p),
        account_local(p),
        p.elevated,
        p.leftovers,
        v.as_ref().map_or_else(|e| format!("отказ: {e}"), |()| "допущен".into())
    );
}

#[test]
fn runner_verdict_needs_every_condition() {
    let runner = || RunnerProbe {
        ci: "true".into(),
        runner_environment: "github-hosted".into(),
        model: "Virtual Machine".into(),
        manufacturer: "Microsoft Corporation".into(),
        account: r"RUNNERVM\runneradmin".into(),
        machine: "RUNNERVM".into(),
        elevated: true,
        leftovers: vec![],
        probe_error: None,
    };
    assert_eq!(runner_verdict(&runner()), Ok(()));
    assert_eq!(
        runner_verdict(&RunnerProbe {
            account: r"runnervm\RunnerAdmin".into(),
            ..runner()
        }),
        Ok(()),
        "имя учётной записи в Windows без учёта регистра"
    );
    type Spoil = fn(&mut RunnerProbe);
    // Переменные окружения: отказ в допуске, но сама машина остаётся раннером — по ней и выходит
    // service_test_refuses_outside_runner, не подделывая окружение на раннере.
    // Чистота машины — тоже не про машину: на раннере служба стоит, пока идёт настоящий тест.
    let env_cases: [(&str, Spoil); 6] = [
        ("машина разработчика", |p| p.ci.clear()),
        ("CI не true", |p| p.ci = "1".into()),
        ("self-hosted", |p| {
            p.runner_environment = "self-hosted".into()
        }),
        ("уже стоит служба", |p| {
            p.leftovers = vec!["service GuardianAI".into()]
        }),
        ("есть данные", |p| {
            p.leftovers = vec![r"C:\ProgramData\GuardianAI".into()]
        }),
        ("есть каталог установки", |p| {
            p.leftovers = vec![r"C:\Program Files\GuardianAI".into()]
        }),
    ];
    for (what, spoil) in env_cases {
        let mut p = runner();
        spoil(&mut p);
        assert!(runner_verdict(&p).is_err(), "{what}: должен быть отказ");
        assert_eq!(runner_machine_verdict(&p), Ok(()), "{what}: машина та же");
    }
    let cases: [(&str, Spoil); 11] = [
        ("проба не удалась", |p| {
            p.probe_error = Some("exit code: 1".into())
        }),
        ("железо", |p| p.model = "OptiPlex 7090".into()),
        ("Model с лишним", |p| {
            p.model = "Virtual Machine 2".into()
        }),
        ("ВМ не Microsoft", |p| {
            p.manufacturer = "VMware, Inc.".into()
        }),
        ("другая учётная запись", |p| {
            p.account = r"RUNNERVM\dev".into()
        }),
        ("runneradmin внутри имени", |p| {
            p.account = r"RUNNERVM\runneradmin2".into()
        }),
        (
            "runneradmin другой машины или домена",
            |p| p.account = r"CORP\runneradmin".into(),
        ),
        ("без имени машины", |p| {
            p.account = "runneradmin".into()
        }),
        ("пустое имя машины", |p| {
            p.machine.clear();
            p.account = r"\runneradmin".into()
        }),
        ("пустая учётная запись", |p| {
            p.account.clear()
        }),
        ("не повышен", |p| p.elevated = false),
    ];
    for (what, spoil) in cases {
        let mut p = runner();
        spoil(&mut p);
        assert!(runner_verdict(&p).is_err(), "{what}: должен быть отказ");
        assert!(runner_machine_verdict(&p).is_err(), "{what}: машина не та");
    }
}

/// Вне раннера GitHub тест службы с `GUARDIAN_SERVICE_IT=1` падает на допуске, до установки, даже если переменные
/// окружения изображают раннер. Запускает сам тест жизненного цикла отдельным процессом.
#[test]
fn service_test_refuses_outside_runner() {
    // Выход по машине, а не по полному допуску: дочерний процесс получает поддельные CI и RUNNER_ENVIRONMENT, и на
    // раннере он прошёл бы допуск и поставил службу.
    let probe = probe_runner();
    // Сбой пробы — не «это не раннер»: так на раннере дочерний процесс пошёл бы рядом с настоящим тестом.
    if let Some(e) = &probe.probe_error {
        panic!("проба машины не удалась: {e}");
    }
    if runner_machine_verdict(&probe).is_ok() {
        return; // на раннере идёт настоящий тест
    }
    let had_service = !sc(&["query", NAME]).contains("1060");
    let o = Command::new(std::env::current_exe().unwrap())
        .args([
            "install_start_stop_uninstall",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("GUARDIAN_SERVICE_IT", "1")
        .env("CI", "true")
        .env("RUNNER_ENVIRONMENT", "github-hosted")
        .output()
        .unwrap();
    let text =
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
    assert!(
        !o.status.success(),
        "вне раннера тест службы должен упасть:\n{text}"
    );
    assert!(text.contains(GATE_REFUSED), "упал не на допуске:\n{text}");
    if !had_service {
        assert!(
            sc(&["query", NAME]).contains("1060"),
            "служба не должна появиться"
        );
    }
}

#[test]
fn install_start_stop_uninstall() {
    let probe = probe_runner();
    let verdict = runner_verdict(&probe);
    log_gate(&probe, &verdict);
    if std::env::var("GUARDIAN_SERVICE_IT").as_deref() != Ok("1") {
        assert!(
            verdict.is_err(),
            "на раннере GitHub тест службы обязателен: задайте GUARDIAN_SERVICE_IT=1 (см. .github/workflows/ci.yml)"
        );
        eprintln!("пропуск: GUARDIAN_SERVICE_IT != 1");
        return;
    }
    if let Err(why) = verdict {
        panic!("{GATE_REFUSED}: {why}");
    }
    let _cleanup = Cleanup;

    // Откат: сбой после создания каталогов (exe не служба, Start-Service падает) → ни службы, ни источника событий, ни
    // каталога установки, ни данных; повторная установка (ниже) проходит.
    assert!(
        !ps_ok(
            "install-service.ps1",
            &["-Exe", r"C:\Windows\System32\whoami.exe", "-Start"]
        ),
        "установка с exe, не являющимся службой, должна упасть"
    );
    assert!(
        sc(&["query", NAME]).contains("1060"),
        "откат: служба удалена"
    );
    assert!(!event_source_registered(), "откат: источник событий удалён");
    assert!(
        !Path::new(r"C:\Program Files\GuardianAI").exists(),
        "откат: каталог установки удалён"
    );
    assert!(
        !Path::new(r"C:\ProgramData\GuardianAI").exists(),
        "откат: данные, созданные установкой, удалены"
    );

    // Сорванное обновление (-KeepData), каталога данных не было: откат не трогает запись HKLM о принятых манифестах.
    assert!(reg_ok(&["add", UPDATE_KEY, "/v", "it", "/d", "1", "/f"]));
    assert!(!ps_ok(
        "install-service.ps1",
        &[
            "-Exe",
            r"C:\Windows\System32\whoami.exe",
            "-Start",
            "-KeepData"
        ]
    ));
    assert!(
        reg_ok(&["query", UPDATE_KEY]),
        "откат обновления стёр запись HKLM"
    );
    assert!(reg_ok(&["delete", UPDATE_KEY, "/f"]));
    // Каталог данных, созданный сорванным обновлением, остаётся (как при RollbackUpgrade): убираем его полной очисткой.
    ps("uninstall-service.ps1", &["-PurgeLogs"]);
    assert!(!Path::new(r"C:\ProgramData\GuardianAI").exists());

    // С -KeepFiles (так зовёт MSI) откат не трогает файлы каталога установки: exe уже лежит там, служба снята, файл цел.
    let prog = Path::new(r"C:\Program Files\GuardianAI");
    std::fs::create_dir_all(prog).unwrap();
    let kept = prog.join("guardian-agent.exe");
    std::fs::copy(r"C:\Windows\System32\whoami.exe", &kept).unwrap();
    assert!(!ps_ok(
        "install-service.ps1",
        &["-Exe", kept.to_str().unwrap(), "-Start", "-KeepFiles"]
    ));
    assert!(
        sc(&["query", NAME]).contains("1060"),
        "откат: служба удалена"
    );
    assert!(
        kept.exists(),
        "-KeepFiles: файлы каталога установки на месте"
    );
    std::fs::remove_dir_all(prog).unwrap();

    ps(
        "install-service.ps1",
        &["-Exe", env!("CARGO_BIN_EXE_guardian-agent")],
    );

    // Конфигурация: ImagePath в кавычках, LocalService, recovery без внешних команд, DACL без прав записи для не-админов.
    let qc = sc(&["qc", NAME]);
    assert!(
        qc.contains("\"C:\\Program Files\\GuardianAI\\guardian-agent.exe\" service"),
        "{qc}"
    );
    assert!(qc.contains("NT AUTHORITY\\LocalService"), "{qc}");
    let fail = sc(&["qfailure", NAME]);
    assert!(
        fail.contains("RESTART") && !fail.contains("RUN PROCESS"),
        "{fail}"
    );
    // Токен службы write-restricted: откат на UNRESTRICTED/NONE должен ронять тест, а не проходить молча.
    let sid = sc(&["qsidtype", NAME]);
    assert_eq!(sid_type(&sid), "RESTRICTED", "{sid}");
    // Явный список прав (ADR 0003): без SeSystemtimePrivilege. Дальше служба с ним же запускается, проверяет и отвечает
    // по IPC (start_stop, ipc_checks, scan_checks).
    let privs = sc(&["qprivs", NAME]);
    assert_eq!(privileges(&privs), ["SeChangeNotifyPrivilege"], "{privs}");
    // updates и threats: те же права, что у reports (после имени каталога), обычным пользователям доступа нет.
    let data_acl = |d: &str| {
        let p = format!(r"C:\ProgramData\GuardianAI\{d}");
        // Строки продолжения icacls выровнены по длине пути: сравниваем слова.
        icacls_of(Path::new(&p))
            .replacen(&p, "", 1)
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ")
    };
    assert_eq!(data_acl("updates"), data_acl("reports"));
    assert_eq!(data_acl("threats"), data_acl("reports"));
    for who in [
        "BUILTIN\\Users",
        "Everyone",
        "Authenticated Users",
        "INTERACTIVE",
    ] {
        assert!(
            !data_acl("updates").contains(who),
            "{who}: {}",
            data_acl("updates")
        );
    }
    assert!(
        event_source_registered(),
        "установщик не зарегистрировал источник GuardianAI"
    );
    let sd = sc(&["sdshow", NAME]);
    let sd = sd.split("S:").next().unwrap().to_string(); // только DACL, без SACL аудита
    assert_eq!(
        sd.trim(),
        install_sddl(),
        "DACL службы должен совпадать с константой установщика"
    );
    check_service_dacl(sd.trim()).unwrap();
    check_service_key(&service_key_acl()).unwrap();
    wait_state("STOPPED");
    start_stop();

    // Журнал: события жизненного цикла есть, и это только фиксированные сообщения.
    let log = std::fs::read_to_string(r"C:\ProgramData\GuardianAI\logs\agent.log").expect("журнал");
    assert!(
        log.contains("service: started") && log.contains("service: stopped"),
        "{log}"
    );

    ipc_checks();
    scan_checks();
    esu_license_check();
    failed_update_returns_previous_version();
    documented_command_restores_service();

    // Запасной путь: каталога журналов нет → служба (write-restricted, LocalService) пишет в Event Log, Application.
    // Каталог — собственный, созданный установщиком; удаляем только известные файлы и пустой каталог.
    let dir = Path::new(r"C:\ProgramData\GuardianAI\logs");
    for f in ["agent.log", "agent.log.old", "actions.log"] {
        let _ = std::fs::remove_file(dir.join(f));
    }
    std::fs::remove_dir(dir).expect("удалить каталог журналов");
    let msgs = ["service: started", "service: stopped"];
    let before = msgs.map(app_events);
    start_stop();
    assert!(!dir.exists(), "служба не должна создавать каталог журналов");
    let after = msgs.map(app_events);
    assert!(
        after[0] > before[0] && after[1] > before[1],
        "нет событий GuardianAI в журнале Application: до {before:?}, после {after:?}"
    );

    // Как при обновлении MSI (без -PurgeLogs, с -KeepFiles): staging и запись HKLM остаются.
    let staging_out = std::env::temp_dir().join("guardian-it-staging-outside");
    let staging = staging_with_junction(&staging_out);
    assert!(reg_ok(&["add", UPDATE_KEY, "/v", "it", "/d", "1", "/f"]));
    // Данные и каталог, переименованный прошлым обновлением, без -PurgeLogs тоже остаются.
    let data = Path::new(r"C:\ProgramData\GuardianAI");
    let device = data.join("cloud-device.bin");
    let old_dir = data.join("cloud-device.bin.moved-0123456789abcdef0123456789abcdef");
    std::fs::create_dir(&old_dir).unwrap();
    for f in [&device, &old_dir.join("a.txt")] {
        std::fs::write(f, "x").unwrap();
    }
    ps("uninstall-service.ps1", &["-KeepFiles"]);
    assert!(staging.join("abc").exists(), "обновление: staging остаётся");
    assert!(
        reg_ok(&["query", UPDATE_KEY]),
        "обновление: запись HKLM остаётся"
    );
    ps("uninstall-service.ps1", &[]);
    assert!(
        device.is_file() && old_dir.join("a.txt").is_file(),
        "без -PurgeLogs данные и переименованный каталог остаются"
    );
    assert!(
        sc(&["query", NAME]).contains("1060"),
        "служба должна быть удалена"
    );
    assert!(
        staging_out.join("keep.txt").exists(),
        "уборка staging прошла по junction наружу"
    );
    assert!(
        reg_ok(&["query", UPDATE_KEY]),
        "без -PurgeLogs запись HKLM остаётся"
    );
    assert!(
        !event_source_registered(),
        "источник GuardianAI должен быть удалён"
    );
    assert!(
        !Path::new(r"C:\Program Files\GuardianAI").exists(),
        "каталог установки должен быть удалён"
    );

    // Обновление: повторная установка с -KeepData принимает каталог данных прошлой версии и не стирает историю.
    let marker = Path::new(r"C:\ProgramData\GuardianAI\reports")
        .join("report-00000000-0000-4000-8000-000000000000.json");
    std::fs::write(&marker, "{}").expect("файл истории");
    // «Пользователям» (S-1-5-32-545) выдано изменение на три каталога и явное право на файл истории с отключённым
    // наследованием: после -KeepData этих прав быть не должно нигде.
    std::fs::create_dir_all(data.join("logs")).expect("logs");
    // Владелец — Администраторы, как у каталога установщика (иначе Assert-Trusted справедливо откажет).
    assert!(Command::new("icacls.exe")
        .arg(data.join("logs"))
        .args(["/setowner", "*S-1-5-32-544"])
        .status()
        .unwrap()
        .success());
    let grant = |p: &Path, extra: &[&str]| {
        let st = Command::new("icacls.exe")
            .arg(p)
            .args(extra)
            .args([
                "/grant",
                if p.is_dir() {
                    "*S-1-5-32-545:(OI)(CI)M"
                } else {
                    "*S-1-5-32-545:M"
                },
            ])
            .status()
            .unwrap();
        assert!(st.success(), "icacls grant {p:?}");
    };
    // Непустой каталог с именем файла данных не останавливает ни обновление, ни восстановление прежней версии.
    // Команды — как в Package.wxs: UpgradeService и RestoreService, между ними RemoveServiceKeepData.
    let reports = data.join("reports");
    let base = reports.join("baseline.json");
    let install = || {
        ps(
            "install-service.ps1",
            &[
                "-Exe",
                env!("CARGO_BIN_EXE_guardian-agent"),
                "-Start",
                "-KeepFiles",
                "-KeepData",
            ],
        );
        wait_state("RUNNING");
    };
    let occupy = || {
        let _ = std::fs::remove_file(&base);
        std::fs::create_dir(&base).unwrap();
        std::fs::write(base.join("a.txt"), "x").unwrap();
    };
    let moved = || -> Vec<std::path::PathBuf> {
        std::fs::read_dir(&reports)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_dir() && *p != base)
            .collect()
    };
    occupy();
    install();
    assert!(!base.is_dir(), "каталог должен быть переименован");
    assert_eq!(moved().len(), 1);
    ps("uninstall-service.ps1", &["-KeepFiles", "-KeepService"]);
    // Переименовать нельзя (внутри открыт файл): каталог остаётся, служба всё равно запускается.
    occupy();
    let held = std::fs::File::open(base.join("a.txt")).unwrap();
    install();
    assert!(base.join("a.txt").exists());
    assert_eq!(moved().len(), 1);
    ps("uninstall-service.ps1", &["-KeepFiles", "-KeepService"]);
    drop(held);
    // Ещё раз: прежний переименованный каталог не мешает.
    install();
    assert!(!base.is_dir());
    let dirs = moved();
    assert_eq!(dirs.len(), 2);
    for d in dirs {
        assert_eq!(std::fs::read_to_string(d.join("a.txt")).unwrap(), "x");
        std::fs::remove_dir_all(d).unwrap();
    }
    assert!(marker.exists(), "история цела");
    ps("uninstall-service.ps1", &[]);
    std::fs::remove_file(data.join("logs").join("agent.log")).expect("журнал службы");
    for d in [data.to_path_buf(), data.join("logs"), data.join("reports")] {
        grant(&d, &[]);
    }
    grant(&marker, &["/inheritance:d"]);

    // Ссылки наружу (скрипт идёт от SYSTEM): junction в reports на каталог с файлом и жёсткая ссылка agent.log в logs на
    // файл вне каталога. Явное право «Пользователям» на эти файлы после -KeepData должно сохраниться.
    let tmp = std::env::temp_dir().join("guardian-it-outside");
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("target")).unwrap();
    let outside = [tmp.join("target").join("a.txt"), tmp.join("hl.txt")];
    for f in &outside {
        std::fs::write(f, "x").unwrap();
        grant(f, &[]);
    }
    let before: Vec<String> = outside
        .iter()
        .map(|f| {
            String::from_utf8_lossy(&Command::new("icacls.exe").arg(f).output().unwrap().stdout)
                .into_owned()
        })
        .collect();
    let junction = data.join("reports").join("jct");
    let cmd = |args: &[&str]| {
        assert!(
            Command::new("cmd.exe")
                .arg("/c")
                .args(args)
                .status()
                .unwrap()
                .success(),
            "{args:?}"
        )
    };
    cmd(&[
        "mklink",
        "/J",
        junction.to_str().unwrap(),
        tmp.join("target").to_str().unwrap(),
    ]);
    let hl = data.join("logs").join("agent.log");
    cmd(&[
        "mklink",
        "/H",
        hl.to_str().unwrap(),
        outside[1].to_str().unwrap(),
    ]);
    // Файл в reports, владелец которого — обычный пользователь: после сброса он не должен вернуть себе управление правами.
    let owned = data
        .join("reports")
        .join("report-11111111-1111-4111-8111-111111111111.json");
    std::fs::write(&owned, "{}").unwrap();
    // Пароль случайный: PowerShell отдаёт его только этому тесту через перехваченный stdout (нужен для входа, T-0155) —
    // ни в командной строке, ни в логе его нет. Удаляет учётку Cleanup.
    // ADSI, а не New-LocalUser/ConvertTo-SecureString: модули 5.1 не грузятся под PSModulePath от pwsh 7 (шаг CI).
    let add_user = "$ErrorActionPreference = 'Stop'; $b = [byte[]]::new(18)
[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$u = ([ADSI]('WinNT://' + [Environment]::MachineName + ',computer')).Create('User', 'guardianit')
$p = 'Aa1!' + [Convert]::ToBase64String($b)
$u.SetPassword($p); $u.SetInfo(); [Console]::Out.Write($p)";
    let added = Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", add_user])
        .stderr(std::process::Stdio::inherit())
        .output()
        .unwrap();
    assert!(
        added.status.success(),
        "учётная запись guardianit не создана"
    );
    let password = String::from_utf8(added.stdout).expect("пароль — ASCII");
    cmd(&["icacls", owned.to_str().unwrap(), "/setowner", "guardianit"]);
    // updates — ссылка (каталог есть, но это junction): обновление отказывает и не оставляет службу.
    let updates = data.join("updates");
    std::fs::remove_dir(&updates).expect("пустой updates");
    cmd(&[
        "mklink",
        "/J",
        updates.to_str().unwrap(),
        tmp.join("target").to_str().unwrap(),
    ]);
    assert!(
        !ps_ok(
            "install-service.ps1",
            &["-Exe", env!("CARGO_BIN_EXE_guardian-agent"), "-KeepData"]
        ),
        "updates-ссылка должна отвергаться"
    );
    assert!(
        sc(&["query", NAME]).contains("1060"),
        "отказ не оставляет службу"
    );
    std::fs::remove_dir(&updates).expect("убрать junction updates");
    assert!(
        !ps_ok(
            "install-service.ps1",
            &["-Exe", env!("CARGO_BIN_EXE_guardian-agent")]
        ),
        "без -KeepData существующий каталог данных — отказ"
    );
    assert!(
        sc(&["query", NAME]).contains("1060"),
        "отказ не оставляет службу"
    );
    ps(
        "install-service.ps1",
        &["-Exe", env!("CARGO_BIN_EXE_guardian-agent"), "-KeepData"],
    );
    assert!(marker.exists(), "история должна пережить обновление");
    assert!(
        updates.is_dir() && !updates.is_symlink(),
        "обновление создаёт updates заново"
    );
    let icacls = |p: &Path| {
        let o = Command::new("icacls.exe").arg(p).output().unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned()
    };
    for f in &outside {
        assert!(
            icacls(f).contains("BUILTIN\\Users"),
            "сброс прав дошёл по ссылке до файла вне каталога: {f:?}\nдо:\n{}\nпосле:\n{}",
            before[outside.iter().position(|x| x == f).unwrap()],
            icacls(f)
        );
    }
    let acl = icacls(&owned);
    assert!(
        acl.contains("OWNER RIGHTS:(I)(OI)(CI)(Rc,S)") && !acl.contains("BUILTIN\\Users"),
        "у файла нет унаследованного OWNER RIGHTS только на чтение прав:\n{acl}"
    );
    threats_are_closed_to_ordinary_user("guardianit", &password, &data.join("threats"));
    updates_are_closed_to_ordinary_user("guardianit", &password, &updates);
    // Убираем ссылки: дальше обычная очистка (учётную запись guardianit удаляет Cleanup).
    std::fs::remove_dir(&junction).expect("убрать junction");
    assert!(
        std::fs::symlink_metadata(&hl).is_err(),
        "жёсткая ссылка с именем журнала должна быть удалена"
    );
    assert_eq!(std::fs::read_to_string(&outside[1]).unwrap(), "x");
    let _ = std::fs::remove_dir_all(&tmp);
    for p in [
        data.to_path_buf(),
        data.join("logs"),
        data.join("reports"),
        marker.clone(),
    ] {
        let acl = Command::new("icacls.exe").arg(&p).output().unwrap();
        let acl = String::from_utf8_lossy(&acl.stdout).into_owned();
        assert!(
            !acl.contains("BUILTIN\\Users"),
            "после -KeepData у {p:?} остались права пользователей:\n{acl}"
        );
    }
    // Посторонний файл в каталоге данных: удаление завершается успешно, файл цел, каталог остаётся.
    let foreign = data.join("foreign.txt");
    std::fs::write(&foreign, "x").expect("посторонний файл");
    // Полное удаление так, как его зовёт MSI (-PurgeLogs -KeepFiles): staging без перехода по junction, updates с файлами
    // и запись HKLM убираются.
    let staging = staging_with_junction(&staging_out);
    std::fs::write(updates.join("release-v1.json"), "{}").unwrap();
    std::fs::write(updates.join("GuardianAI-0.2.0.msi"), "x").unwrap();
    std::fs::write(updates.join("state.json"), "{}").unwrap();
    assert!(updates.join("consent").exists(), "согласие дано выше");
    assert!(reg_ok(&["add", UPDATE_KEY, "/v", "it", "/d", "1", "/f"]));
    // Каталог, переименованный обновлением, и junction с именем файла данных убираются, цель junction цела.
    assert!(old_dir.join("a.txt").is_file(), "обновления его не трогали");
    let _ = std::fs::remove_file(&device);
    assert!(Command::new("cmd.exe")
        .args(["/c", "mklink", "/J"])
        .args([&device, &staging_out])
        .status()
        .unwrap()
        .success());
    ps("uninstall-service.ps1", &["-PurgeLogs", "-KeepFiles"]);
    assert!(!old_dir.exists(), "-PurgeLogs убирает <имя>.moved-<guid>");
    assert!(
        device.symlink_metadata().is_err(),
        "-PurgeLogs убирает ссылку с именем файла данных"
    );
    assert!(foreign.exists(), "чужой файл не удаляется");
    assert!(!marker.exists(), "-PurgeLogs удаляет и отчёты");
    assert!(!updates.exists(), "-PurgeLogs удаляет updates");
    assert!(
        !data.join("threats").exists(),
        "-PurgeLogs удаляет данные об уязвимостях"
    );
    assert!(!staging.exists(), "полное удаление убирает staging");
    assert!(
        staging_out.join("keep.txt").exists(),
        "уборка staging или данных прошла по junction наружу"
    );
    assert!(
        !reg_ok(&["query", UPDATE_KEY]),
        "полное удаление убирает запись HKLM"
    );
    let _ = std::fs::remove_dir_all(&staging_out);
    std::fs::remove_file(&foreign).unwrap();
    ps("uninstall-service.ps1", &["-PurgeLogs"]);
    assert!(
        !Path::new(r"C:\ProgramData\GuardianAI").exists(),
        "каталог данных должен быть удалён"
    );

    held_handle_checks();
}
