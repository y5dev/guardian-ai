//! Release-сборка с `debug_assertions` (а значит, с `DevAnyPath`) падает в build.rs; обычная — собирается.
//! `cargo check` выполняет build.rs, но не генерирует код — быстро. Каталог сборки — `CARGO_TARGET_TMPDIR`
//! (`target/tmp` своей рабочей копии): отдельный от основного, чтобы не ждать его блокировки, и не общий для
//! всех worktree на машине, как `%TEMP%`, — иначе тест подхватывает артефакты чужой копии.

use std::process::Command;

fn check_release(debug_assertions: bool) -> (bool, String) {
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join("release-guard");
    let o = Command::new(std::env::var("CARGO").unwrap_or_else(|_| "cargo".into()))
        .args([
            "check",
            "--release",
            "--locked",
            "-p",
            "guardian-ipc",
            "--lib",
        ])
        .arg("--target-dir")
        .arg(&dir)
        .arg("--config")
        .arg(format!(
            "profile.release.debug-assertions={debug_assertions}"
        ))
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("cargo");
    (
        o.status.success(),
        String::from_utf8_lossy(&o.stderr).into_owned(),
    )
}

#[test]
fn release_with_debug_code_fails_to_build() {
    let (ok, err) = check_release(true);
    assert!(!ok, "release с debug_assertions должна падать:\n{err}");
    assert!(err.contains("DevAnyPath"), "{err}");
    let (ok, err) = check_release(false);
    assert!(ok, "обычная release-сборка:\n{err}");
}
