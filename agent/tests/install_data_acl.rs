//! Каталог данных службы: права при обновлении (`install-service.ps1 -KeepData`) и уборка при удалении
//! (`uninstall-service.ps1 -PurgeLogs`). Функции скриптов работают на временном каталоге, без прав администратора и без
//! установки службы. Проверки — в `install_data_acl.ps1` и `uninstall_data_purge.ps1`.
#![cfg(windows)]

use std::path::Path;
use std::process::Command;

fn run(test: &str, script: &str) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = Path::new(env!("CARGO_TARGET_TMPDIR")).join(test.trim_end_matches(".ps1"));
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(dir.join("tests").join(test))
        .arg("-Script")
        .arg(dir.join("scripts").join(script))
        .arg("-Work")
        .arg(&work)
        .output()
        .expect("powershell");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{text}");
}

#[test]
fn data_dir_acl_follows_no_links() {
    run("install_data_acl.ps1", "install-service.ps1");
}

#[test]
fn purge_removes_leftovers_not_link_targets() {
    run("uninstall_data_purge.ps1", "uninstall-service.ps1");
}
