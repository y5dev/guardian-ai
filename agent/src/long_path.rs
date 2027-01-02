//! Раскрытие коротких имён 8.3 (`C:\Tools\LONGNA~1\e.exe` → `C:\Tools\LongName\e.exe`) до нормализации и обезличивания:
//! один файл — один ключ инцидента (T-0200). Путь — недоверенная строка (реестр, файл задачи), поэтому к диску
//! обращаемся, только если это `X:\…` на локальном фиксированном диске: сеть, `\\?\`, `\\.\` и съёмные диски не трогаем.
//! Любая неудача (файла нет, нет доступа, ссылка в пути, длинный ответ) оставляет путь прежним.

use guardian_shared_types::path::{parse, Root};

/// Предел `Subject.path` в схеме: путь длиннее нормализатор всё равно отбросит, короткая запись полезнее.
const MAX_PATH_CHARS: usize = 512;

/// Раскрывает путь на этой машине. `system_drive` — для `%SystemRoot%` и других стандартных переменных.
#[cfg(windows)]
pub(crate) fn expand(raw: &str, system_drive: char) -> String {
    expand_with(
        raw,
        system_drive,
        |p| crate::trust_ffi::fixed_drive(p.as_ref()),
        win::long_name,
    )
}

/// `fixed` и `long` получают только канонический `X:\…`; `long` вызывается, только если `fixed` ответил «да».
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn expand_with(
    raw: &str,
    system_drive: char,
    fixed: impl Fn(&str) -> bool,
    long: impl Fn(&str) -> Option<String>,
) -> String {
    short_local(raw, system_drive)
        .filter(|p| fixed(p))
        .and_then(|p| long(&p).filter(|l| l.to_lowercase() != p.to_lowercase()))
        .filter(|l| l.chars().count() <= MAX_PATH_CHARS)
        .unwrap_or_else(|| raw.to_owned())
}

/// Канонический `X:\…`, если в пути есть `~` и он записан через букву диска; иначе `None`.
fn short_local(raw: &str, system_drive: char) -> Option<String> {
    // `\\?\C:\…` и `\\.\C:\…` разбор тоже сводит к букве диска, но их не раскрываем.
    if !raw.contains('~') || raw.starts_with(['\\', '/']) {
        return None;
    }
    let p = parse(raw, system_drive)?;
    let Root::Drive(d) = p.root else {
        return None;
    };
    // Win32 отбрасывает точки и пробелы в конце сегмента, а путь с `\\?\` (см. `long_name`) — нет.
    let segs: Vec<&str> = p
        .segs
        .iter()
        .map(|s| s.trim_end_matches(['.', ' ']))
        .collect();
    segs.iter()
        .any(|s| s.contains('~'))
        .then(|| format!("{d}:\\{}", segs.join("\\")))
}

#[cfg(windows)]
mod win {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{GetLongPathNameW, FILE_ATTRIBUTE_REPARSE_POINT};

    /// Длинное имя существующего файла. `path` — канонический `X:\…` на фиксированном диске.
    pub(super) fn long_name(path: &str) -> Option<String> {
        // `\\?\` добавляем сами: без него сегмент `COM1` или `CON` открыл бы устройство.
        let verbatim = format!(r"\\?\{path}");
        // Символическая ссылка может вести на `\\server\share`, и `GetLongPathNameW` пошла бы по ней в сеть. Поэтому
        // идём от корня, не открывая цель ссылок; любая точка повторной обработки (и облачная папка) — отказ.
        // ponytail: между проверкой и вызовом папку можно подменить ссылкой; если это станет угрозой — обход по
        // дескрипторам. Пути через ссылки остаются короткими.
        let ends = verbatim
            .match_indices('\\')
            .map(|(i, _)| i)
            .skip(4) // `\\?\` и `X:\`
            .chain([verbatim.len()]);
        for end in ends {
            let attrs = std::fs::symlink_metadata(&verbatim[..end])
                .ok()?
                .file_attributes();
            if attrs & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return None;
            }
        }
        let w: Vec<u16> = verbatim.encode_utf16().chain([0]).collect();
        let mut buf = [0u16; 1024];
        // SAFETY: `w` завершена нулём, буфер и его длина валидны.
        let n =
            unsafe { GetLongPathNameW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
        // 0 — ошибка, больше буфера — ответ не поместился.
        if n == 0 || n >= buf.len() {
            return None;
        }
        let long = String::from_utf16(&buf[..n]).ok()?;
        long.strip_prefix(r"\\?\").map(str::to_owned)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    /// Раскрытие с подставной системой: результат и пути, с которыми её вызвали.
    fn fake(raw: &str, fixed: bool, long: Option<&str>) -> (String, Vec<String>) {
        let calls = RefCell::new(vec![]);
        let out = expand_with(
            raw,
            'C',
            |_| fixed,
            |p| {
                calls.borrow_mut().push(p.to_owned());
                long.map(Into::into)
            },
        );
        (out, calls.into_inner())
    }

    const LONG: &str = r"C:\Tools\LongName\e.exe";

    #[test]
    fn short_name_on_a_fixed_drive_is_expanded() {
        for (raw, asked) in [
            (r"C:\Tools\LONGNA~1\e.exe", r"C:\Tools\LONGNA~1\e.exe"),
            (r"c:/Tools/x/../LONGNA~1./e.exe", r"C:\Tools\LONGNA~1\e.exe"),
            (r"%SystemDrive%\LONGNA~1\e.exe", r"C:\LONGNA~1\e.exe"),
        ] {
            assert_eq!(
                fake(raw, true, Some(LONG)),
                (LONG.into(), vec![asked.into()]),
                "{raw}"
            );
        }
    }

    /// Строка из реестра не должна заставить службу обратиться в сеть или к устройству.
    #[test]
    fn system_is_not_called_for_anything_but_a_local_drive_path() {
        for raw in [
            r"\\server\share\LONGNA~1\e.exe",
            "//server/share/LONGNA~1/e.exe",
            r"\\?\C:\LONGNA~1\e.exe",
            "//?/C:/LONGNA~1/e.exe",
            r"\\?\UNC\server\share\LONGNA~1\e.exe",
            r"\\.\C:\LONGNA~1\e.exe",
            r"\??\C:\LONGNA~1\e.exe",
            r"\Device\Mup\server\share\LONGNA~1\e.exe",
            r"\Device\HarddiskVolume3\LONGNA~1\e.exe",
            r"\LONGNA~1\e.exe",
            r"C:LONGNA~1\e.exe",
            r"LONGNA~1\e.exe",
            r"%HOMEPATH%\LONGNA~1\e.exe",
            r"%FOO%\LONGNA~1\e.exe",
            r"C:\LongName\e.exe",
            r"C:\LONGNA~1\..\e.exe",
            "",
        ] {
            assert_eq!(fake(raw, true, Some(LONG)), (raw.into(), vec![]), "{raw}");
        }
        // Съёмный или подключённый сетевой диск.
        let raw = r"Z:\LONGNA~1\e.exe";
        assert_eq!(fake(raw, false, Some(LONG)), (raw.into(), vec![]));
    }

    #[test]
    fn failure_literal_tilde_and_long_answer_keep_the_path() {
        let raw = r"c:\Tools\a~b\e.exe";
        let huge = format!(r"C:\{}", "x".repeat(MAX_PATH_CHARS));
        for long in [None, Some(r"C:\Tools\a~b\e.exe"), Some(huge.as_str())] {
            assert_eq!(fake(raw, true, long).0, raw, "{long:?}");
        }
    }

    #[cfg(windows)]
    mod live {
        use super::super::expand;
        use std::io::Write;
        use std::os::windows::ffi::OsStrExt;
        use std::path::{Path, PathBuf};
        use windows_sys::Win32::Storage::FileSystem::{GetLongPathNameW, GetShortPathNameW};

        type PathFn = unsafe extern "system" fn(*const u16, *mut u16, u32) -> u32;

        fn convert(f: PathFn, p: &Path) -> String {
            let w: Vec<u16> = p.as_os_str().encode_wide().chain([0]).collect();
            let mut buf = [0u16; 1024];
            // SAFETY: строка завершена нулём, буфер и его длина валидны.
            let n = unsafe { f(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
            assert!(n > 0 && n < buf.len());
            String::from_utf16(&buf[..n]).unwrap()
        }

        /// Временная папка с длинным путём: сам `%TEMP%` на раннере записан коротко (`RUNNER~1`).
        fn tmp(name: &str) -> PathBuf {
            let t = PathBuf::from(convert(GetLongPathNameW, &std::env::temp_dir()));
            let d = t.join(format!("guardian-longpath-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&d);
            std::fs::create_dir_all(&d).unwrap();
            d
        }

        #[test]
        fn real_file_is_expanded_and_literal_tilde_is_not() {
            let d = tmp("real");
            let f = d.join("Long Directory Name").join("program file.exe");
            std::fs::create_dir_all(f.parent().unwrap()).unwrap();
            std::fs::write(&f, b"x").unwrap();
            // На томе `%TEMP%` короткие имена бывают выключены, а у `Program Files` есть с установки Windows.
            let programs = PathBuf::from(std::env::var("ProgramFiles").unwrap());
            let mut checked = 0;
            for long in [&f, &programs] {
                let short = convert(GetShortPathNameW, long);
                if short.contains('~') {
                    let long = long.to_str().unwrap().to_lowercase();
                    assert_eq!(expand(&short, 'C').to_lowercase(), long);
                    checked += 1;
                }
            }
            if checked == 0 {
                // Напрямую в stderr: `eprintln!` у пройденного теста в лог не попадает.
                let _ = writeln!(
                    std::io::stderr(),
                    "WARN: короткие имена 8.3 на диске выключены, GetLongPathNameW на коротком имени не проверена"
                );
            }

            let tilde = d.join("a~b").join("x~1.exe");
            std::fs::create_dir_all(tilde.parent().unwrap()).unwrap();
            std::fs::write(&tilde, b"x").unwrap();
            for p in [&tilde, &d.join("MISSIN~1").join("e.exe")] {
                let p = p.to_str().unwrap();
                assert_eq!(expand(p, 'C'), p);
            }
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Папка-ссылка в пути — отказ до `GetLongPathNameW`: цель ссылки может быть в сети. Junction — та же
        /// точка повторной обработки, что и символическая ссылка, но не требует прав.
        #[test]
        fn path_through_a_link_is_not_followed() {
            let d = tmp("link");
            let target = d.join("target");
            std::fs::create_dir_all(target.join("a~b")).unwrap();
            let link = d.join("link~x");
            let made = std::process::Command::new("cmd")
                .args(["/d", "/c", "mklink", "/J"])
                .args([&link, &target])
                .output()
                .unwrap();
            assert!(made.status.success());
            let long = |p: &Path| super::super::win::long_name(p.to_str().unwrap());
            assert!(long(&target.join("a~b")).is_some());
            assert!(link.join("a~b").is_dir(), "ссылка рабочая");
            assert_eq!(long(&link.join("a~b")), None);
            std::fs::remove_dir(&link).unwrap();
            let _ = std::fs::remove_dir_all(&d);
        }
    }
}
