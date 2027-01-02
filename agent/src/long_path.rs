//! Раскрытие коротких имён 8.3 (`C:\Tools\LONGNA~1\e.exe` → `C:\Tools\LongName\e.exe`) до нормализации и обезличивания:
//! один файл — один ключ инцидента (T-0200). Путь — недоверенная строка (реестр, файл задачи), поэтому к диску
//! обращаемся, только если это `X:\…` на локальном фиксированном диске: сеть, `\\?\`, `\\.\` и съёмные диски не трогаем.
//! Любая неудача (файла нет, нет доступа, ссылка в пути, длинный ответ) оставляет путь прежним.
// data-inventory: DI-005, DI-016 (docs/DATA_INVENTORY.md)

use guardian_shared_types::path::{parse, Root};

/// Предел `Subject.path` в схеме: путь длиннее нормализатор всё равно отбросит, короткая запись полезнее. Тем же пределом
/// автозапуск обрезает путь: меньший дал бы другой ключ, чем у процесса с тем же файлом.
pub(crate) const MAX_PATH_CHARS: usize = 512;

/// Переменные профиля: чей это профиль, неизвестно, а разбор подставляет условный `C:\Users\user` — чужой файл.
const PROFILE_VARS: [&str; 7] = [
    "%userprofile%",
    "%homepath%",
    "%appdata%",
    "%localappdata%",
    "%temp%",
    "%tmp%",
    "%username%",
];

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
    let lower = raw.to_ascii_lowercase();
    if PROFILE_VARS.iter().any(|v| lower.contains(v)) {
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
    use crate::trust_ffi::fixed_volume;
    use std::fs::{File, OpenOptions};
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::{AsRawHandle, FromRawHandle};
    use std::ptr::{null, null_mut};
    use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
    use windows_sys::Wdk::Storage::FileSystem::{
        NtCreateFile, FILE_COMPLETE_IF_OPLOCKED, FILE_OPEN, FILE_OPEN_NO_RECALL,
        FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT,
    };
    use windows_sys::Win32::Foundation::{
        OBJ_CASE_INSENSITIVE, OBJ_DONT_REPARSE, STATUS_SUCCESS, UNICODE_STRING,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        GetLongPathNameW, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_BACKUP_SEMANTICS,
        FILE_READ_ATTRIBUTES, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, SYNCHRONIZE,
    };
    use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;

    /// Доступ только к атрибутам в проверке общего доступа не участвует, и запрет удаления не действовал бы.
    /// `FILE_TRAVERSE` (у файла — `FILE_EXECUTE`) участвует; содержимое не читается.
    const ACCESS: u32 = FILE_READ_ATTRIBUTES | FILE_TRAVERSE | SYNCHRONIZE;
    /// Без `FILE_SHARE_DELETE`: пока дескриптор открыт, объект нельзя удалить или переименовать.
    const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE;

    /// Открывает `name` внутри уже проверенной папки. Путь заново не разбирается, поэтому родителя, который успели
    /// превратить в ссылку, не проходим (`OBJ_DONT_REPARSE`). Чужой oplock не ждём: иначе обычная программа подвесила бы
    /// этап проверки. Ссылка и любая другая точка повторной обработки (и облачная папка) — отказ.
    pub(super) fn open_child(parent: &File, name: &str) -> Option<File> {
        let mut w: Vec<u16> = name.encode_utf16().collect();
        let len = u16::try_from(w.len() * 2).ok()?;
        let name = UNICODE_STRING {
            Length: len,
            MaximumLength: len,
            Buffer: w.as_mut_ptr(),
        };
        let attrs = OBJECT_ATTRIBUTES {
            Length: std::mem::size_of::<OBJECT_ATTRIBUTES>() as u32,
            RootDirectory: parent.as_raw_handle(),
            ObjectName: &name,
            Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
            SecurityDescriptor: null(),
            SecurityQualityOfService: null(),
        };
        let mut handle = null_mut();
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: `name`, `attrs` и буфер `w` живы до конца вызова, выходные параметры валидны, `parent` открыт.
        let status = unsafe {
            NtCreateFile(
                &mut handle,
                ACCESS,
                &attrs,
                &mut io,
                null(),
                0,
                SHARE,
                FILE_OPEN,
                FILE_OPEN_REPARSE_POINT
                    | FILE_OPEN_NO_RECALL
                    | FILE_COMPLETE_IF_OPLOCKED
                    | FILE_SYNCHRONOUS_IO_NONALERT,
                null(),
                0,
            )
        };
        if status < 0 {
            return None;
        }
        // SAFETY: при успехе дескриптор новый и принадлежит только нам.
        let f = unsafe { File::from_raw_handle(handle) };
        // `STATUS_OPLOCK_BREAK_IN_PROGRESS` — тоже успех, но владелец oplock ещё не ответил: отказ.
        (status == STATUS_SUCCESS
            && f.metadata().ok()?.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
            .then_some(f)
    }

    /// Дескрипторы всех сегментов `X:\…` от корня. Символическая ссылка может вести на `\\server\share`, и
    /// `GetLongPathNameW` пошла бы по ней в сеть. Пока дескрипторы открыты, этого не случится: сегменты нельзя удалить или
    /// переименовать, а ссылкой на месте можно сделать только пустую папку.
    pub(super) fn hold(path: &str) -> Option<Vec<File>> {
        let (root, rest) = path.split_at_checked(3)?;
        let mut held = vec![OpenOptions::new()
            .access_mode(ACCESS)
            .share_mode(SHARE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
            .open(format!(r"\\?\{root}"))
            .ok()?];
        for name in rest.split('\\') {
            held.push(open_child(held.last()?, name)?);
        }
        Some(held)
    }

    /// Длинное имя существующего файла. `path` — канонический `X:\…` на фиксированном диске.
    pub(super) fn long_name(path: &str) -> Option<String> {
        // Дескрипторы живут до конца функции — дольше вызова `GetLongPathNameW`.
        let held = hold(path)?;
        if !fixed_volume(held.last()?) {
            return None;
        }
        // `\\?\` добавляем сами: без него сегмент `COM1` или `CON` стал бы устройством.
        let w: Vec<u16> = format!(r"\\?\{path}").encode_utf16().chain([0]).collect();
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
            r"C:%HomePath%\LONGNA~1\e.exe",
            r"%UserProfile%\LONGNA~1\e.exe",
            r"%APPDATA%\LONGNA~1\e.exe",
            r"%LocalAppData%\LONGNA~1\e.exe",
            r"%TEMP%\LONGNA~1\e.exe",
            r"%tmp%\LONGNA~1\e.exe",
            r"C:\Users\%USERNAME%\LONGNA~1\e.exe",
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
        use std::os::windows::fs::OpenOptionsExt;
        use std::os::windows::io::AsRawHandle;
        use std::path::{Path, PathBuf};
        use windows_sys::Win32::Storage::FileSystem::{GetLongPathNameW, GetShortPathNameW};
        use windows_sys::Win32::System::IO::{DeviceIoControl, OVERLAPPED};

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

        /// Пока путь удерживается, ни папку, ни файл нельзя убрать и поставить на их место ссылку.
        #[test]
        fn held_path_cannot_be_replaced() {
            let d = tmp("held");
            let (dir, file) = (d.join("dir"), d.join("dir").join("e.exe"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::write(&file, b"x").unwrap();
            let held = super::super::win::hold(file.to_str().unwrap()).unwrap();
            assert!(std::fs::remove_file(&file).is_err());
            assert!(std::fs::rename(&file, d.join("f2")).is_err());
            assert!(std::fs::rename(&dir, d.join("d2")).is_err());
            drop(held);
            std::fs::remove_file(&file).unwrap();

            let held = super::super::win::hold(dir.to_str().unwrap()).unwrap();
            assert!(std::fs::remove_dir(&dir).is_err());
            assert!(std::fs::rename(&dir, d.join("d2")).is_err());
            drop(held);
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Управляющий код без выходных данных; `true` — выполнен сразу.
        fn fsctl(f: &std::fs::File, code: u32, input: &[u8], o: &mut OVERLAPPED) -> bool {
            // SAFETY: буфер и его длина валидны, `o` живёт дольше запроса (см. вызовы).
            unsafe {
                DeviceIoControl(
                    f.as_raw_handle(),
                    code,
                    input.as_ptr().cast(),
                    input.len() as u32,
                    std::ptr::null_mut(),
                    0,
                    std::ptr::null_mut(),
                    o,
                ) != 0
            }
        }

        /// Пустую папку можно превратить в ссылку, не удаляя: уже открытый родитель не уводит по ней.
        #[test]
        fn parent_turned_into_a_link_is_not_followed() {
            let d = tmp("inplace");
            let (dir, target) = (d.join("dir"), d.join("target"));
            std::fs::create_dir(&dir).unwrap();
            std::fs::create_dir_all(target.join("child")).unwrap();
            let held = super::super::win::hold(dir.to_str().unwrap()).unwrap();

            // REPARSE_DATA_BUFFER для junction: метка, длина, смещения и длины двух имён, имена.
            let name: Vec<u16> = format!(r"\??\{}", target.to_str().unwrap())
                .encode_utf16()
                .collect();
            let n = name.len() as u16 * 2;
            let mut b = 0xA000_0003_u32.to_le_bytes().to_vec();
            for v in [8 + n + 4, 0, 0, n, n + 2, 0]
                .iter()
                .chain(&name)
                .chain(&[0, 0])
            {
                b.extend(v.to_le_bytes());
            }
            let f = std::fs::OpenOptions::new()
                .write(true)
                .custom_flags(0x0220_0000) // BACKUP_SEMANTICS | OPEN_REPARSE_POINT
                .open(&dir)
                .unwrap();
            const FSCTL_SET_REPARSE_POINT: u32 = 0x0009_00A4;
            assert!(fsctl(
                &f,
                FSCTL_SET_REPARSE_POINT,
                &b,
                &mut OVERLAPPED::default()
            ));
            drop(f);
            assert!(dir.join("child").is_dir(), "ссылка рабочая");

            assert!(super::super::win::open_child(held.last().unwrap(), "child").is_none());
            drop(held);
            std::fs::remove_dir(&dir).unwrap();
            let _ = std::fs::remove_dir_all(&d);
        }

        /// Программа, которая держит oplock на файле и не отвечает, не подвешивает проверку.
        #[test]
        fn oplock_does_not_block() {
            let d = tmp("oplock");
            let file = d.join("e.exe");
            std::fs::write(&file, b"x").unwrap();
            let f = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(0x4000_0000) // FILE_FLAG_OVERLAPPED
                .open(&file)
                .unwrap();
            const FSCTL_REQUEST_BATCH_OPLOCK: u32 = 0x0009_0008;
            // Запрос висит до снятия oplock и пишет сюда, поэтому память не освобождаем.
            let o = Box::leak(Box::new(OVERLAPPED::default()));
            assert!(!fsctl(&f, FSCTL_REQUEST_BATCH_OPLOCK, &[], o));
            let pending = std::io::Error::last_os_error().raw_os_error();
            assert_eq!(pending, Some(997), "oplock получен (ERROR_IO_PENDING)");

            let (tx, rx) = std::sync::mpsc::channel();
            let path = file.to_str().unwrap().to_owned();
            std::thread::spawn(move || tx.send(super::super::win::long_name(&path)));
            let done = rx.recv_timeout(std::time::Duration::from_secs(10));
            drop(f);
            assert!(done.is_ok(), "открытие ждёт чужой oplock");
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
