//! Интеграционный тест жизненного цикла службы на Windows: install → start → stop → uninstall.
//! Ставит настоящую службу, поэтому идёт только при `GUARDIAN_SERVICE_IT=1`
//! (включено в CI на windows-latest; локально без этого тест пропускается).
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

/// Убирает службу даже при падении теста — чтобы не оставлять её на машине.
struct Cleanup;
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("scripts/uninstall-service.ps1"))
            .arg("-PurgeLogs")
            .status();
    }
}

#[test]
fn install_start_stop_uninstall() {
    if std::env::var("GUARDIAN_SERVICE_IT").as_deref() != Ok("1") {
        eprintln!("пропуск: GUARDIAN_SERVICE_IT != 1");
        return;
    }
    let env = |k: &str| std::env::var(k).unwrap_or_default();
    assert!(
        env("CI") == "true" && env("RUNNER_ENVIRONMENT") == "github-hosted",
        "GUARDIAN_SERVICE_IT=1 допустим только на одноразовом GitHub-hosted раннере; службу не ставлю"
    );
    let _cleanup = Cleanup;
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
    let sd = sc(&["sdshow", NAME]);
    let sd = sd.split("S:").next().unwrap().to_string(); // только DACL, без SACL аудита
    assert_eq!(
        sd.trim(),
        install_sddl(),
        "DACL службы должен совпадать с константой установщика"
    );
    wait_state("STOPPED");
    start_stop();

    // Журнал: события жизненного цикла есть, и это только фиксированные сообщения.
    let log = std::fs::read_to_string(r"C:\ProgramData\GuardianAI\logs\agent.log").expect("журнал");
    assert!(
        log.contains("service: started") && log.contains("service: stopped"),
        "{log}"
    );

    // Запасной путь: каталога журналов нет → служба (write-restricted, LocalService) пишет в Event Log, Application.
    // Каталог — собственный, созданный установщиком; удаляем только известные файлы и пустой каталог.
    let dir = Path::new(r"C:\ProgramData\GuardianAI\logs");
    for f in ["agent.log", "agent.log.old"] {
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

    ps("uninstall-service.ps1", &[]);
    assert!(
        sc(&["query", NAME]).contains("1060"),
        "служба должна быть удалена"
    );
}
