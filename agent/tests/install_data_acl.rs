//! Права каталогов данных при обновлении (`install-service.ps1 -KeepData`): функции установщика на временном каталоге,
//! без прав администратора и без установки службы. Проверки — в `install_data_acl.ps1`.
#![cfg(windows)]

use std::path::Path;
use std::process::Command;

#[test]
fn data_dir_acl_follows_no_links() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let work = Path::new(env!("CARGO_TARGET_TMPDIR")).join("install-data-acl");
    let out = Command::new("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"])
        .arg(dir.join("tests/install_data_acl.ps1"))
        .arg("-Script")
        .arg(dir.join("scripts/install-service.ps1"))
        .arg("-Work")
        .arg(&work)
        .output()
        .expect("powershell");
    let text =
        String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{text}");
}
