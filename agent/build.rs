//! `guardian-agent.exe` (служба и подкоманда `update`, ADR 0003): манифест приложения внутри exe — с ним Windows не
//! смотрит на файл `.local` и внешний `.manifest` (уровень asInvoker: права даёт окно UAC при запуске `update`); зависимые
//! DLL — только из System32 (`/DEPENDENTLOADFLAG:0x800` = LOAD_LIBRARY_SEARCH_SYSTEM32: они грузятся раньше `main`).
//! Только линковщик MSVC (продуктовая сборка); проверка — agent/tests/update_exe.rs.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for a in [
            "/MANIFEST:EMBED",
            "/MANIFESTUAC:level='asInvoker'",
            "/DEPENDENTLOADFLAG:0x800",
        ] {
            println!("cargo:rustc-link-arg-bin=guardian-agent={a}");
        }
    }
}
