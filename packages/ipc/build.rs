//! Релизная сборка не должна содержать отладочный код IPC: `ClientPolicy::DevAnyPath` и флаг службы
//! `--dev-any-client` существуют только при `debug_assertions`. Кто-то включил их в release-профиле
//! (`debug-assertions = true`) — сборка падает здесь, а не выходит в релиз.
fn main() {
    println!("cargo::rerun-if-changed=build.rs");
    let release = std::env::var("PROFILE").as_deref() == Ok("release");
    if release && std::env::var_os("CARGO_CFG_DEBUG_ASSERTIONS").is_some() {
        panic!("release-сборка с debug_assertions: в неё попал бы отладочный код IPC (DevAnyPath)");
    }
}
