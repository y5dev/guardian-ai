//! Встроенные манифесты и поиск DLL (только линковщик MSVC, продуктовая сборка). Для обоих exe манифест приложения внутри
//! файла (с ним Windows не смотрит на `.local` и внешний `.manifest`) и зависимые DLL только из System32
//! (`/DEPENDENTLOADFLAG:0x800` = LOAD_LIBRARY_SEARCH_SYSTEM32: они грузятся раньше `main`).
//! - `guardian-fix.exe` (T-0033): `requireAdministrator` (окно UAC — подтверждение пользователя; без автоповышения:
//!   uiAccess=false); проверка — agent/tests/fix_helper.rs.
//! - `guardian-agent.exe` (служба и подкоманда `update`, ADR 0003): `asInvoker` — права для `update` даёт окно UAC при
//!   запуске; проверка — agent/tests/update_exe.rs.
//!
//! Время сборки `GUARDIAN_BUILD_TIME` — нижняя граница доверенного времени (`update_manifest::MIN_TRUSTED_TIME`, ADR 0003,
//! «Часы»): `SOURCE_DATE_EPOCH` (сборка выпуска задаёт его), иначе часы машины при первой сборке в этом каталоге `target`;
//! не раньше 2026-12-24. Негодное значение переменной — сборка падает (правила — src/build_time.rs).
use std::env::VarError;
use std::time::{SystemTime, UNIX_EPOCH};

#[path = "src/build_time.rs"]
mod build_time;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=SOURCE_DATE_EPOCH");
    // `--cfg guardian_lab` — лабораторная сборка S5 (release_pins.rs); задаётся только через RUSTFLAGS.
    println!("cargo:rustc-check-cfg=cfg(guardian_lab)");
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("часы машины сборки раньше 1970 года")
        .as_secs();
    let built = match std::env::var("SOURCE_DATE_EPOCH") {
        Ok(s) => build_time::from_epoch(&s, now).unwrap_or_else(|e| panic!("{e}")),
        Err(VarError::NotPresent) => now.max(build_time::FLOOR),
        Err(e) => panic!("SOURCE_DATE_EPOCH: {e}"),
    };
    println!("cargo:rustc-env=GUARDIAN_BUILD_TIME={built}");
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
        // Процесс разбора (T-0155) — этот же exe в контейнере: user32.dll при загрузке открывает оконную станцию службы,
        // куда контейнеру нельзя, и процесс не стартует (0xC0000142). Тянут её эти DLL; разбору они не нужны и
        // загружаются при первом вызове — только из System32: `restrict_dll_search` первой строкой `main`.
        for dll in ["shell32", "ole32", "msi"] {
            println!("cargo:rustc-link-arg-bin=guardian-agent=/DELAYLOAD:{dll}.dll");
        }
        println!("cargo:rustc-link-arg-bin=guardian-agent=delayimp.lib");
    }
}
