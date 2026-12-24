//! Помощник исправлений `guardian-fix.exe` (T-0033): манифест `requireAdministrator` встраивается в exe (окно UAC —
//! подтверждение пользователя; без автоповышения: uiAccess=false), зависимые DLL — только из System32
//! (`/DEPENDENTLOADFLAG:0x800` = LOAD_LIBRARY_SEARCH_SYSTEM32). Только линковщик MSVC (продуктовая сборка); проверка —
//! agent/tests/fix_helper.rs.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for a in [
            "/MANIFEST:EMBED",
            "/MANIFESTUAC:level='requireAdministrator'",
            "/DEPENDENTLOADFLAG:0x800",
        ] {
            println!("cargo:rustc-link-arg-bin=guardian-fix={a}");
        }
    }
}
