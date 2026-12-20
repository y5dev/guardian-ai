//! Сборщик: элементы автозагрузки — разделы реестра Run/RunOnce (HKLM 64/32-бит, HKCU), папки «Автозагрузка»
//! (общая и пользователя) и запланированные задачи (каталог `System32\Tasks`, XML-файлы только читаются).
//! Всё — только чтение, без повышения прав, без `CoInitializeSecurity`/COM и без запуска чего-либо. Командные
//! строки **не исполняются** и не сохраняются: из команды берётся только путь исполняемого файла, аргументы
//! отбрасываются сразу (в них бывают токены и пути к личным файлам).
//! Имена записей, команды и пути — недоверенный ввод: ограничение длины, проверка схемы (`Subject::new`), и они
//! никогда не становятся `subject` правил — для правил есть только константы shared-types (`SUBJECT_*`).
//! Неизвестная запись не вредоносная: новая запись даёт событие `info`; сбой чтения источника — событие
//! `check_failed`, а не «чисто». Сравнение двух снимков — чистая функция [`diff_events`].
//! Библиотека не подключена к хранилищу, IPC и модели (по условию ревью — только после T-0062, #78).
// data-inventory: DI-005 (docs/DATA_INVENTORY.md)

use guardian_shared_types::{
    Component, Error, EventKind, SchemaVersion, SecurityEvent, Severity, Subject,
    SUBJECT_CHECK_FAILED,
};

const BAD_NAME: &str = "<invalid>";
const MAX_NAME_CHARS: usize = 256;
/// Расширения, по которым в неэкранированной команде отделяется путь от аргументов.
const EXTS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".com", ".scr", ".lnk", ".vbs", ".js", ".ps1", ".msi",
];

/// Откуда прочитана запись. Только внутренняя метка (в события не попадает).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    RunHklm,
    RunOnceHklm,
    RunHklm32,
    RunOnceHklm32,
    RunHkcu,
    RunOnceHkcu,
    StartupCommon,
    StartupUser,
    Tasks,
}

/// Сырая запись источника (недоверенная).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEntry {
    pub source: Source,
    pub name: String,
    /// Командная строка как есть; `None` — у записи нет команды (например, файл в папке «Автозагрузка»).
    pub command: Option<String>,
}

/// Запись автозагрузки: проверенный `subject` и ключ сравнения. Ключ — только для сравнения снимков.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    source: Source,
    key: String,
    subject: Subject,
}

impl Entry {
    pub fn subject(&self) -> &Subject {
        &self.subject
    }
}

/// Снимок автозагрузки. `failed` — источники, которые прочитать не удалось: их отсутствие в `entries` — не
/// «пусто».
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Snapshot {
    entries: Vec<Entry>,
    failed: Vec<Source>,
}

impl Snapshot {
    pub fn entries(&self) -> &[Entry] {
        &self.entries
    }
    pub fn failed(&self) -> &[Source] {
        &self.failed
    }
}

/// Путь исполняемого файла из командной строки; аргументы отбрасываются. Команду не раскрываем и не запускаем.
fn exe_of(cmd: &str) -> Option<&str> {
    let c = cmd.trim();
    let end = if let Some(rest) = c.strip_prefix('"') {
        return rest.split('"').next().filter(|s| !s.is_empty());
    } else {
        let lower = c.to_ascii_lowercase();
        EXTS.iter()
            .filter_map(|e| {
                lower
                    .match_indices(e)
                    .map(|(i, _)| i + e.len())
                    .find(|&j| j == c.len() || lower.as_bytes()[j] == b' ')
            })
            .min()
            .unwrap_or_else(|| c.find(' ').unwrap_or(c.len()))
    };
    Some(&c[..end]).filter(|s| !s.is_empty())
}

/// Точка вызова нормализатора и обезличивания путей.
// TODO(#78, T-0062): заменить на общий нормализатор (регистр диска, `\\?\`, UNC, имя пользователя → заглушка) и
// выпускать события через `anonymize::event`. До него — отказ по умолчанию, как в process.rs: только `X:\…`;
// остальное (в т. ч. `%SystemRoot%\…`) путём не считается, свой нормализатор здесь не делаем.
fn sanitize_path(raw: &str) -> Option<String> {
    let b = raw.as_bytes();
    let ok = b.len() >= 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && b[2] == b'\\';
    ok.then(|| raw.to_owned())
}

fn clip(s: &str) -> String {
    s.trim().chars().take(MAX_NAME_CHARS).collect()
}

/// Приводит сырые записи к снимку. Запись с недопустимым именем не пропадает (иначе её можно спрятать), а
/// получает метку `<invalid>`; путь, не прошедший схему, отбрасывается — остаётся имя. Дубликаты сводятся.
pub fn normalize(raw: Vec<RawEntry>, failed: Vec<Source>) -> Snapshot {
    let mut entries: Vec<Entry> = Vec::new();
    for r in raw {
        let name = clip(&r.name);
        if name.is_empty() {
            continue;
        }
        let path = r
            .command
            .as_deref()
            .and_then(exe_of)
            .map(clip)
            .and_then(|p| sanitize_path(&p));
        let key = format!(
            "{}|{}",
            name.to_lowercase(),
            path.as_deref().unwrap_or("").to_lowercase()
        );
        let subject = Subject::new(name.clone(), None, path)
            .or_else(|_| Subject::new(name, None, None))
            .or_else(|_| Subject::new(BAD_NAME.to_owned(), None, None))
            .expect("константа проходит схему");
        if !entries.iter().any(|e| e.source == r.source && e.key == key) {
            entries.push(Entry {
                source: r.source,
                key,
                subject,
            });
        }
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    Snapshot { entries, failed }
}

fn event(
    kind: EventKind,
    sev: Severity,
    subject: Subject,
    now: &str,
    id: String,
) -> Result<SecurityEvent, Error> {
    // anonymized=false до нормализатора T-0062: такие события не уходят с устройства.
    SecurityEvent::new(
        SchemaVersion::V10,
        id,
        now.to_owned(),
        kind,
        Component::Autostart,
        sev,
        Some(subject),
        false,
    )
}

/// События по двум снимкам («было» → «стало»). Чистая функция.
/// - Новая запись (нет в `prev`) → `autostart_added`, `info`: новое не значит вредоносное. Изменённая команда с
///   тем же именем — тоже новая запись (ключ включает путь). Удаление событием не считается.
/// - `prev = None` — первый снимок, это базовая линия: «новых» нет.
/// - Источник, не прочитанный в одном из снимков, в сравнении не участвует (иначе его записи «появились» бы
///   после сбоя); сбой в текущем снимке → одно событие `check_failed`.
pub fn diff_events(
    prev: Option<&Snapshot>,
    cur: &Snapshot,
    now: &str,
    mut new_id: impl FnMut() -> String,
) -> Result<Vec<SecurityEvent>, Error> {
    let mut out = Vec::new();
    if let Some(prev) = prev {
        for e in &cur.entries {
            let skipped = |s: &Snapshot| s.failed.contains(&e.source);
            let known = prev
                .entries
                .iter()
                .any(|p| p.source == e.source && p.key == e.key);
            if !known && !skipped(prev) && !skipped(cur) {
                out.push(event(
                    EventKind::AutostartAdded,
                    Severity::Info,
                    e.subject.clone(),
                    now,
                    new_id(),
                )?);
            }
        }
    }
    if !cur.failed.is_empty() {
        let s = Subject::new(SUBJECT_CHECK_FAILED.to_owned(), None, None)?;
        out.push(event(
            EventKind::ProtectionStateChanged,
            Severity::Info,
            s,
            now,
            new_id(),
        )?);
    }
    Ok(out)
}

/// Команда задачи планировщика из её XML (`<Exec><Command>`): текст между первым `<Command>` и `</Command>`.
pub fn task_command(xml: &str) -> Option<String> {
    let start = xml.find("<Command>")? + "<Command>".len();
    let len = xml[start..].find("</Command>")?;
    let v = &xml[start..start + len];
    Some(
        v.replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

/// Текст файла задачи: UTF-16LE с BOM (как пишет планировщик) или UTF-8.
pub fn decode_task_file(b: &[u8]) -> String {
    if let Some(w) = b.strip_prefix(&[0xFF, 0xFE]) {
        let u: Vec<u16> = w
            .as_chunks::<2>()
            .0
            .iter()
            .map(|c| u16::from_le_bytes(*c))
            .collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(b).into_owned()
    }
}

#[cfg(windows)]
pub use win::collect;

#[cfg(windows)]
mod win {
    use super::*;
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE,
        KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
    };

    const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const RUN_ONCE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    const STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";
    /// Границы против мусора и бесконечных обходов.
    const MAX_ITEMS: u32 = 5_000;
    const MAX_DEPTH: u32 = 6;
    const MAX_TASK_BYTES: u64 = 256 * 1024;
    const VALUE_U16: usize = 4096;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn from_wide(w: &[u16]) -> String {
        let n = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..n])
    }

    /// `Ok(false)` — раздела нет (штатно); `Err` — не удалось прочитать.
    fn read_run(
        root: HKEY,
        view: u32,
        sub: &str,
        src: Source,
        out: &mut Vec<RawEntry>,
    ) -> Result<(), ()> {
        let path = wide(sub);
        let mut k: HKEY = null_mut();
        // SAFETY: path завершён нулём, k — выходной параметр; ключ закрывается ниже.
        let rc = unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, KEY_READ | view, &mut k) };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if rc != ERROR_SUCCESS {
            return Err(());
        }
        let mut res = Ok(());
        for i in 0..MAX_ITEMS {
            let mut name = [0u16; 16384];
            let mut nlen = name.len() as u32;
            let mut data = [0u16; VALUE_U16];
            let mut dsize = (data.len() * 2) as u32;
            let mut ty = 0u32;
            // SAFETY: буферы и их размеры валидны.
            let rc = unsafe {
                RegEnumValueW(
                    k,
                    i,
                    name.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    &mut ty,
                    data.as_mut_ptr().cast(),
                    &mut dsize,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                // Значение не поместилось или нечитаемо: запись не теряем молча — источник считается сбойным.
                res = Err(());
                continue;
            }
            let command = (ty == REG_SZ || ty == REG_EXPAND_SZ)
                .then(|| from_wide(&data[..(dsize as usize / 2).min(data.len())]));
            out.push(RawEntry {
                source: src,
                name: from_wide(&name[..nlen as usize]),
                command,
            });
        }
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        res
    }

    fn read_startup(dir: Option<PathBuf>, src: Source, out: &mut Vec<RawEntry>) -> Result<(), ()> {
        let Some(dir) = dir else { return Err(()) };
        match std::fs::read_dir(&dir) {
            Ok(rd) => {
                for e in rd.flatten().take(MAX_ITEMS as usize) {
                    // desktop.ini — служебный файл папки, не запись автозагрузки.
                    let n = e.file_name().to_string_lossy().into_owned();
                    if !n.eq_ignore_ascii_case("desktop.ini") {
                        // Цель ярлыка не разыскиваем (это запуск разбора чужого файла): путь неизвестен.
                        out.push(RawEntry {
                            source: src,
                            name: n,
                            command: None,
                        });
                    }
                }
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(_) => Err(()),
        }
    }

    fn walk_tasks(
        root: &Path,
        dir: &Path,
        depth: u32,
        out: &mut Vec<RawEntry>,
        budget: &mut u32,
    ) -> Result<(), ()> {
        if depth > MAX_DEPTH {
            return Err(());
        }
        let mut res = Ok(());
        for e in std::fs::read_dir(dir).map_err(|_| ())?.flatten() {
            if *budget == 0 {
                return Err(());
            }
            *budget -= 1;
            let p = e.path();
            // Файл-симлинк/точку повторной обработки не открываем: только обычные файлы и каталоги.
            let Ok(t) = e.file_type() else {
                res = Err(());
                continue;
            };
            if t.is_dir() {
                res = res
                    .and(walk_tasks(root, &p, depth + 1, out, budget))
                    .or(Err(()));
            } else if t.is_file() {
                let rel = p
                    .strip_prefix(root)
                    .unwrap_or(&p)
                    .to_string_lossy()
                    .into_owned();
                let command = std::fs::metadata(&p)
                    .ok()
                    .filter(|m| m.len() <= MAX_TASK_BYTES)
                    .and_then(|_| std::fs::read(&p).ok())
                    .and_then(|b| task_command(&decode_task_file(&b)));
                out.push(RawEntry {
                    source: Source::Tasks,
                    name: format!("\\{rel}"),
                    command,
                });
            }
        }
        res
    }

    /// Снимок автозагрузки. Недоступный источник попадает в `failed`, остальные читаются дальше.
    pub fn collect() -> Snapshot {
        let (mut raw, mut failed) = (Vec::new(), Vec::new());
        let mut note = |ok: Result<(), ()>, s: Source| {
            if ok.is_err() {
                failed.push(s);
            }
        };
        let r = &mut raw;
        note(
            read_run(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, RUN, Source::RunHklm, r),
            Source::RunHklm,
        );
        note(
            read_run(
                HKEY_LOCAL_MACHINE,
                KEY_WOW64_64KEY,
                RUN_ONCE,
                Source::RunOnceHklm,
                r,
            ),
            Source::RunOnceHklm,
        );
        note(
            read_run(
                HKEY_LOCAL_MACHINE,
                KEY_WOW64_32KEY,
                RUN,
                Source::RunHklm32,
                r,
            ),
            Source::RunHklm32,
        );
        note(
            read_run(
                HKEY_LOCAL_MACHINE,
                KEY_WOW64_32KEY,
                RUN_ONCE,
                Source::RunOnceHklm32,
                r,
            ),
            Source::RunOnceHklm32,
        );
        note(
            read_run(HKEY_CURRENT_USER, 0, RUN, Source::RunHkcu, r),
            Source::RunHkcu,
        );
        note(
            read_run(HKEY_CURRENT_USER, 0, RUN_ONCE, Source::RunOnceHkcu, r),
            Source::RunOnceHkcu,
        );
        // Профиль той учётной записи, под которой работает процесс (для службы — открытый вопрос DI-005).
        let env = |v: &str| std::env::var_os(v).map(|p| PathBuf::from(p).join(STARTUP));
        note(
            read_startup(
                std::env::var_os("ProgramData").map(|p| PathBuf::from(p).join(STARTUP)),
                Source::StartupCommon,
                r,
            ),
            Source::StartupCommon,
        );
        note(
            read_startup(env("APPDATA"), Source::StartupUser, r),
            Source::StartupUser,
        );
        let tasks =
            std::env::var_os("SystemRoot").map(|p| PathBuf::from(p).join(r"System32\Tasks"));
        let res = match tasks {
            Some(t) => walk_tasks(&t, &t, 0, r, &mut MAX_ITEMS.clone()),
            None => Err(()),
        };
        note(res, Source::Tasks);
        normalize(raw, failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(source: Source, name: &str, cmd: Option<&str>) -> RawEntry {
        RawEntry {
            source,
            name: name.into(),
            command: cmd.map(Into::into),
        }
    }

    fn snap(v: Vec<RawEntry>) -> Snapshot {
        normalize(v, vec![])
    }

    fn run(prev: Option<&Snapshot>, cur: &Snapshot) -> Vec<SecurityEvent> {
        let mut n = 0u32;
        diff_events(prev, cur, "2026-12-20T10:00:00Z", || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .unwrap()
    }

    #[test]
    fn exe_path_drops_arguments() {
        assert_eq!(
            exe_of(r#""C:\Program Files\A\a.exe" --token=SECRET"#),
            Some(r"C:\Program Files\A\a.exe")
        );
        assert_eq!(
            exe_of(r"C:\Program Files\A\a.exe /s /k"),
            Some(r"C:\Program Files\A\a.exe")
        );
        assert_eq!(exe_of(r"C:\x\a.exe"), Some(r"C:\x\a.exe"));
        assert_eq!(exe_of(r"C:\x\run.bat"), Some(r"C:\x\run.bat"));
        assert_eq!(exe_of(r"C:\tool arg"), Some(r"C:\tool"));
        assert_eq!(exe_of("   "), None);
        let s = snap(vec![raw(
            Source::RunHkcu,
            "A",
            Some(r#""C:\a\a.exe" token=SECRET"#),
        )]);
        assert!(!format!("{s:?}").contains("SECRET"));
    }

    #[test]
    fn new_entry_is_reported_as_info_not_malicious() {
        let prev = snap(vec![raw(Source::RunHklm, "Old", Some(r"C:\o\o.exe"))]);
        let cur = snap(vec![
            raw(Source::RunHklm, "Old", Some(r"C:\o\o.exe")),
            raw(Source::StartupUser, "new.lnk", None),
        ]);
        let ev = run(Some(&prev), &cur);
        assert_eq!(ev.len(), 1);
        assert_eq!(
            (ev[0].kind(), ev[0].component(), ev[0].severity()),
            (
                EventKind::AutostartAdded,
                Component::Autostart,
                Severity::Info
            )
        );
        assert_eq!(ev[0].subject().unwrap().name(), "new.lnk");
        assert!(!ev[0].anonymized());
    }

    #[test]
    fn baseline_and_removal_give_no_events() {
        let a = snap(vec![raw(Source::RunHklm, "A", None)]);
        assert!(run(None, &a).is_empty());
        assert!(run(Some(&a), &snap(vec![])).is_empty());
        assert!(run(Some(&a), &a).is_empty());
    }

    #[test]
    fn changed_command_counts_as_new_entry() {
        let a = snap(vec![raw(Source::RunHklm, "Upd", Some(r"C:\a\a.exe"))]);
        let b = snap(vec![raw(Source::RunHklm, "Upd", Some(r"C:\b\evil.exe"))]);
        assert_eq!(run(Some(&a), &b).len(), 1);
    }

    #[test]
    fn read_failure_is_check_failed_not_clean() {
        let prev = snap(vec![raw(Source::Tasks, r"\T", None)]);
        let cur = normalize(vec![], vec![Source::Tasks]);
        let ev = run(Some(&prev), &cur);
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].subject().unwrap().name(), SUBJECT_CHECK_FAILED);
        assert_eq!(ev[0].component(), Component::Autostart);
        // Без базовой линии сбой тоже виден.
        assert_eq!(run(None, &cur).len(), 1);
    }

    #[test]
    fn source_failed_earlier_does_not_fake_new_entries() {
        let prev = normalize(vec![], vec![Source::RunHkcu]);
        let cur = snap(vec![
            raw(Source::RunHkcu, "A", None),
            raw(Source::RunHklm, "B", None),
        ]);
        let ev = run(Some(&prev), &cur);
        assert_eq!(
            ev.len(),
            1,
            "B новая, A — источник не читался в прошлый раз"
        );
        assert_eq!(ev[0].subject().unwrap().name(), "B");
    }

    #[test]
    fn untrusted_names_are_checked_and_clipped() {
        let s = snap(vec![
            raw(Source::RunHkcu, "Evil\u{202e}exe", None),
            raw(
                Source::RunHkcu,
                "check_failed",
                Some(r"C:\Users\Ivan\x.exe"),
            ),
            raw(Source::RunHkcu, &"я".repeat(1000), None),
            raw(Source::RunHkcu, "   ", None),
        ]);
        let names: Vec<_> = s
            .entries()
            .iter()
            .map(|e| e.subject().name().to_owned())
            .collect();
        assert_eq!(names.len(), 3);
        assert!(names.contains(&BAD_NAME.to_owned()));
        assert!(names.iter().any(|n| n.chars().count() == MAX_NAME_CHARS));
        // Путь из профиля схема не пропускает — остаётся имя.
        let e = s
            .entries()
            .iter()
            .find(|e| e.subject().name() == "check_failed")
            .unwrap();
        assert!(e.subject().path().is_none());
    }

    #[test]
    fn duplicates_collapse_and_two_bad_names_stay_distinct() {
        let s = snap(vec![
            raw(Source::RunHklm, "A", Some(r"C:\a.exe")),
            raw(Source::RunHklm, "a", Some(r"C:\A.EXE")),
            raw(Source::RunHklm, "x\u{202e}1", None),
            raw(Source::RunHklm, "x\u{202e}2", None),
        ]);
        assert_eq!(s.entries().len(), 3);
    }

    #[test]
    fn task_xml_command_is_extracted_not_run() {
        let xml = "<Task><Actions><Exec><Command>\"C:\\a b\\t.exe\"</Command><Arguments>-x</Arguments></Exec></Actions></Task>";
        assert_eq!(task_command(xml).as_deref(), Some("\"C:\\a b\\t.exe\""));
        assert_eq!(task_command("<Task/>"), None);
        let amp = "<Command>C:\\a\\a.exe&amp;b</Command>";
        assert_eq!(task_command(amp).as_deref(), Some("C:\\a\\a.exe&b"));
        let mut b = vec![0xFF, 0xFE];
        b.extend(
            "<Command>x</Command>"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        assert_eq!(task_command(&decode_task_file(&b)).as_deref(), Some("x"));
    }

    #[cfg(windows)]
    #[test]
    fn live_smoke_read_only() {
        let s = super::collect();
        assert!(s.failed().len() < 9, "хотя бы один источник читается");
        for e in s.entries() {
            e.subject().validate().unwrap();
        }
    }
}
