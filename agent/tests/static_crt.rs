//! Служба не должна требовать VC++ Redistributable: CRT линкуется статически (`.cargo/config.toml`).
//! Имена импортируемых DLL лежат в exe обычными ASCII-строками, поэтому достаточно просмотреть байты файла.
#![cfg(all(windows, target_env = "msvc"))]

#[test]
fn agent_exe_does_not_import_vc_runtime() {
    let exe = std::fs::read(env!("CARGO_BIN_EXE_guardian-agent")).expect("guardian-agent.exe");
    let lower: Vec<u8> = exe.iter().map(u8::to_ascii_lowercase).collect();
    for dll in ["vcruntime", "msvcp", "api-ms-win-crt", "ucrtbase"] {
        assert!(
            !lower.windows(dll.len()).any(|w| w == dll.as_bytes()),
            "guardian-agent.exe импортирует {dll}*.dll: нужен VC++ Redistributable. Проверьте .cargo/config.toml (+crt-static)"
        );
    }
}
