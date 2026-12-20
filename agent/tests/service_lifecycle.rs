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

fn ps(script: &str, args: &[&str]) {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("scripts")
        .join(script);
    let st = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(path)
        .args(args)
        .status()
        .expect("powershell");
    assert!(st.success(), "{script} failed");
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
    let sd = sc(&["sdshow", NAME]);
    let sd = sd.split("S:").next().unwrap().to_string(); // только DACL, без SACL аудита
    assert!(sd.contains("(A;;CCLCSWLOCRRC;;;IU)"), "{sd}");
    assert!(
        !sd.contains(";;;WD)") && !sd.contains(";;;AU)") && !sd.contains(";;;BU)"),
        "{sd}"
    );

    wait_state("STOPPED");
    assert!(Command::new("sc.exe")
        .args(["start", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("RUNNING");
    assert!(Command::new("sc.exe")
        .args(["stop", NAME])
        .status()
        .unwrap()
        .success());
    wait_state("STOPPED");

    // Журнал: события жизненного цикла есть, и это только фиксированные сообщения.
    let log = std::fs::read_to_string(r"C:\ProgramData\GuardianAI\logs\agent.log").expect("журнал");
    assert!(
        log.contains("service: started") && log.contains("service: stopped"),
        "{log}"
    );

    ps("uninstall-service.ps1", &[]);
    assert!(
        sc(&["query", NAME]).contains("1060"),
        "служба должна быть удалена"
    );
}
