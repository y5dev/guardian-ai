//! Встроенные манифесты и поиск DLL (только линковщик MSVC, продуктовая сборка). Для обоих exe манифест приложения внутри
//! файла (с ним Windows не смотрит на `.local` и внешний `.manifest`) и зависимые DLL только из System32
//! (`/DEPENDENTLOADFLAG:0x800` = LOAD_LIBRARY_SEARCH_SYSTEM32: они грузятся раньше `main`).
//! - `guardian-fix.exe` (T-0033): `requireAdministrator` (окно UAC — подтверждение пользователя; без автоповышения:
//!   uiAccess=false); проверка — agent/tests/fix_helper.rs.
//! - `guardian-agent.exe` (служба и подкоманда `update`, ADR 0003): `asInvoker` — права для `update` даёт окно UAC при
//!   запуске; проверка — agent/tests/update_exe.rs.
fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        for (bin, level) in [
            ("guardian-fix", "requireAdministrator"),
            ("guardian-agent", "asInvoker"),
        ] {
            for a in [
                "/MANIFEST:EMBED",
                format!("/MANIFESTUAC:level='{level}'").as_str(),
                "/DEPENDENTLOADFLAG:0x800",
            ] {
                println!("cargo:rustc-link-arg-bin={bin}={a}");
            }
        }
    }
}
