//! Сборщик: элементы автозагрузки — разделы реестра Run/RunOnce (HKLM 64/32-бит, HKCU), папки «Автозагрузка»
//! (общая и пользователя) и запланированные задачи (каталог `System32\Tasks`, XML-файлы только читаются).
//! Всё — только чтение, без повышения прав, без `CoInitializeSecurity`/COM и без запуска чего-либо. Командные
//! строки **не исполняются**: из команды берётся только путь исполняемого файла, а в снимке остаётся лишь
//! SHA-256 всей команды (чтобы заметить смену аргументов); текст аргументов не хранится и в событие не попадает
//! (в них бывают токены и пути к личным файлам).
//! Имена записей, команды и пути — недоверенный ввод: ограничение длины, проверка схемы (`Subject::new`), и они
//! никогда не становятся `subject` правил — для правил есть только константы shared-types (`SUBJECT_*`).
//! Неизвестная запись не вредоносная: новая запись даёт событие `info`; сбой чтения источника — событие
//! `check_failed`, а не «чисто». Сравнение двух снимков — чистая функция [`diff_events`].
//! Библиотека не подключена к хранилищу, IPC и модели (по условию ревью). События — только через `anonymize::event`.
// data-inventory: DI-005 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, Identity, RawSubject};
use guardian_shared_types::{
    Component, Error, EventKind, SecurityEvent, Severity, Subject, SUBJECT_CHECK_FAILED,
};
use sha2::{Digest, Sha256};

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
    /// Что считать «содержимым» записи для сравнения: для задачи — весь блок `<Actions>`, иначе — `command`.
    /// В снимок попадает только его SHA-256, не текст.
    pub content: Option<String>,
}

/// Запись автозагрузки. Снимок живёт только в памяти службы и не логируется; путь — сырой (обезличивается при
/// выпуске события, в [`diff_events`]). `key` — только для сравнения снимков.
#[derive(Debug, Clone, PartialEq)]
pub struct Entry {
    source: Source,
    key: String,
    name: String,
    path: Option<String>,
}

impl Entry {
    /// Имя записи (проверено схемой, иначе `<invalid>`); до обезличивания.
    pub fn name(&self) -> &str {
        &self.name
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

fn clip(s: &str) -> String {
    s.trim().chars().take(MAX_NAME_CHARS).collect()
}

/// Приводит сырые записи к снимку. Запись с недопустимым именем не пропадает (иначе её можно спрятать), а
/// получает метку `<invalid>`. Ключ сравнения — имя + SHA-256 всей команды (с аргументами) или блока действий
/// задачи: смена аргументов или второго действия видна, а путь, который нельзя обезличить, не схлопывает записи.
pub fn normalize(raw: Vec<RawEntry>, failed: Vec<Source>) -> Snapshot {
    let mut entries: Vec<Entry> = Vec::new();
    for r in raw {
        let name = clip(&r.name);
        if name.is_empty() {
            continue;
        }
        let content = r.content.as_deref().or(r.command.as_deref()).unwrap_or("");
        let digest: String = Sha256::digest(content.trim())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let key = format!("{}|{digest}", name.to_lowercase());
        let name = if Subject::new(name.clone(), None, None).is_ok() {
            name
        } else {
            BAD_NAME.to_owned()
        };
        let path = r.command.as_deref().and_then(exe_of).map(clip);
        if !entries.iter().any(|e| e.source == r.source && e.key == key) {
            entries.push(Entry {
                source: r.source,
                key,
                name,
                path,
            });
        }
    }
    entries.sort_by(|a, b| a.key.cmp(&b.key));
    Snapshot { entries, failed }
}

/// Событие через общий нормализатор путей (`anonymize::event`, T-0062): только он выставляет `anonymized`.
/// Недопустимое имя заменяется меткой (не роняет сборку).
fn event(
    kind: EventKind,
    sev: Severity,
    subject: RawSubject,
    now: &str,
    id: String,
    ident: &Identity,
) -> Result<SecurityEvent, Error> {
    anonymize::event(
        id,
        now.to_owned(),
        kind,
        Component::Autostart,
        sev,
        Some(subject),
        ident,
    )
}

/// События по двум снимкам («было» → «стало»). Чистая функция.
/// - Новая запись (нет в `prev`) → `autostart_added`, `info`: новое не значит вредоносное. Изменённая команда или
///   аргументы при том же имени — тоже новая запись (ключ включает хеш команды). Удаление событием не считается.
/// - `prev = None` — первый снимок, это базовая линия: «новых» нет.
/// - Источник, не прочитанный в одном из снимков, в сравнении не участвует (иначе его записи «появились» бы
///   после сбоя); сбой в текущем снимке → одно событие `check_failed`.
pub fn diff_events(
    prev: Option<&Snapshot>,
    cur: &Snapshot,
    now: &str,
    ident: &Identity,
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
            if known || skipped(prev) || skipped(cur) {
                continue;
            }
            let subject = |path: Option<String>| RawSubject {
                name: e.name.clone(),
                publisher: None,
                path,
            };
            let (k, s) = (EventKind::AutostartAdded, Severity::Info);
            // Путь не прошёл схему (управляющие символы и т. п.) — событие без пути, запись не теряется.
            let ev = event(k, s, subject(e.path.clone()), now, new_id(), ident)
                .or_else(|_| event(k, s, subject(None), now, new_id(), ident))?;
            out.push(ev);
        }
    }
    if !cur.failed.is_empty() {
        let s = RawSubject {
            name: SUBJECT_CHECK_FAILED.to_owned(),
            publisher: None,
            path: None,
        };
        out.push(event(
            EventKind::ProtectionStateChanged,
            Severity::Info,
            s,
            now,
            new_id(),
            ident,
        )?);
    }
    Ok(out)
}

/// Блок действий задачи (`<Actions>…</Actions>`) без XML-комментариев и первая команда в нём. Берём именно блок
/// действий: `<Command>` в описании или комментарии задачей не является. Несколько `<Exec>` — весь блок попадает в
/// хеш записи, так что смена любого действия видна; ComHandler и прочие действия без `<Command>` тоже учтены.
// ponytail: не полноценный XML-разбор (без зависимости); пространства имён с префиксом не поддержаны — такая
// задача получает пустую команду, но её блок всё равно хешируется целиком, если он найден.
pub fn task_actions(xml: &str) -> Option<(Option<String>, String)> {
    let mut clean = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(i) = rest.find("<!--") {
        clean.push_str(&rest[..i]);
        rest = rest[i..].find("-->").map_or("", |j| &rest[i + j + 3..]);
    }
    clean.push_str(rest);
    let start = clean.find("<Actions")?;
    let block = &clean[start..start + clean[start..].find("</Actions>")? + "</Actions>".len()];
    let command = block.find("<Command>").and_then(|i| {
        let from = i + "<Command>".len();
        let v = &block[from..from + block[from..].find("</Command>")?];
        let v = v.trim();
        let v = v
            .strip_prefix("<![CDATA[")
            .and_then(|x| x.strip_suffix("]]>"))
            .unwrap_or(v);
        Some(
            v.replace("&quot;", "\"")
                .replace("&apos;", "'")
                .replace("&lt;", "<")
                .replace("&gt;", ">")
                .replace("&amp;", "&"),
        )
    });
    Some((command, block.to_owned()))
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
                content: None,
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
                            content: None,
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
                let (command, content) = std::fs::metadata(&p)
                    .ok()
                    .filter(|m| m.len() <= MAX_TASK_BYTES)
                    .and_then(|_| std::fs::read(&p).ok())
                    .and_then(|b| task_actions(&decode_task_file(&b)))
                    .map_or((None, None), |(c, a)| (c, Some(a)));
                out.push(RawEntry {
                    source: Source::Tasks,
                    name: format!("\\{rel}"),
                    command,
                    content,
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
            content: None,
        }
    }

    fn snap(v: Vec<RawEntry>) -> Snapshot {
        normalize(v, vec![])
    }

    fn ident() -> Identity {
        Identity {
            users: vec!["ivan".into()],
            ..Identity::default()
        }
    }

    fn run(prev: Option<&Snapshot>, cur: &Snapshot) -> Vec<SecurityEvent> {
        let mut n = 0u32;
        diff_events(prev, cur, "2026-12-20T10:00:00Z", &ident(), || {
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
        // Аргументы не хранятся ни в снимке, ни в событии: только их хеш в ключе.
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
        // anonymized выставляет только anonymize::event.
        assert!(ev[0].anonymized());
    }

    #[test]
    fn paths_go_through_the_normalizer() {
        let cur = snap(vec![
            raw(
                Source::RunHkcu,
                "App",
                Some(r#""C:\Users\Ivan\AppData\app.exe" /x"#),
            ),
            raw(Source::RunHkcu, "Rel", Some(r"..\up\x.exe")),
        ]);
        let ev = run(Some(&snap(vec![])), &cur);
        let json = format!("{ev:?}");
        assert!(!json.to_lowercase().contains("ivan"), "{json}");
        assert!(json.contains("%USERPROFILE%"));
    }

    #[test]
    fn baseline_and_removal_give_no_events() {
        let a = snap(vec![raw(Source::RunHklm, "A", None)]);
        assert!(run(None, &a).is_empty());
        assert!(run(Some(&a), &snap(vec![])).is_empty());
        assert!(run(Some(&a), &a).is_empty());
    }

    #[test]
    fn changed_command_or_arguments_count_as_new_entry() {
        let a = snap(vec![raw(Source::RunHklm, "Upd", Some(r"C:\a\a.exe"))]);
        let b = snap(vec![raw(Source::RunHklm, "Upd", Some(r"C:\b\evil.exe"))]);
        assert_eq!(run(Some(&a), &b).len(), 1);
        // Тот же файл, другие аргументы — тоже изменение (путь одинаков, хеш команды нет).
        let c = snap(vec![raw(
            Source::RunHklm,
            "Upd",
            Some(r"C:\a\a.exe -payload"),
        )]);
        assert_eq!(run(Some(&a), &c).len(), 1);
        // Пути, которые нельзя разобрать, не схлопываются в одну запись.
        let u1 = snap(vec![raw(Source::RunHklm, "U", Some("%APPDATA%\\a.exe"))]);
        let u2 = snap(vec![raw(Source::RunHklm, "U", Some("%APPDATA%\\b.exe"))]);
        assert_eq!(run(Some(&u1), &u2).len(), 1);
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
            raw(Source::RunHkcu, &"я".repeat(1000), None),
            raw(Source::RunHkcu, "   ", None),
        ]);
        let names: Vec<_> = s.entries().iter().map(|e| e.name().to_owned()).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&BAD_NAME.to_owned()));
        assert!(names.iter().any(|n| n.chars().count() == MAX_NAME_CHARS));
        // Путь с управляющим символом не роняет событие: оно выпускается без пути (или с меткой нормализатора).
        let cur = snap(vec![raw(Source::RunHkcu, "N", Some("C:\\a\u{7}.exe"))]);
        assert_eq!(run(Some(&snap(vec![])), &cur).len(), 1);
    }

    #[test]
    fn name_spoofing_a_label_is_still_just_data() {
        // Запись с именем «check_failed» — обычная новая запись (autostart_added), а не метка сборщика.
        let cur = snap(vec![raw(Source::RunHkcu, SUBJECT_CHECK_FAILED, None)]);
        let ev = run(Some(&snap(vec![])), &cur);
        assert_eq!(ev[0].kind(), EventKind::AutostartAdded);
    }

    #[test]
    fn identical_entries_collapse_and_bad_names_stay_distinct() {
        let s = snap(vec![
            raw(Source::RunHklm, "A", Some(r"C:\a.exe")),
            raw(Source::RunHklm, "a", Some(r"C:\a.exe")),
            raw(Source::RunHklm, "x\u{202e}1", None),
            raw(Source::RunHklm, "x\u{202e}2", None),
        ]);
        assert_eq!(s.entries().len(), 3);
    }

    #[test]
    fn task_actions_are_parsed_defensively() {
        let xml = "<Task><RegistrationInfo><Description><Command>fake.exe</Command></Description></RegistrationInfo><Actions><Exec><Command>\"C:\\a b\\t.exe\"</Command><Arguments>-x</Arguments></Exec></Actions></Task>";
        let (c, block) = task_actions(xml).unwrap();
        assert_eq!(c.as_deref(), Some("\"C:\\a b\\t.exe\""));
        assert!(!block.contains("fake.exe") && block.contains("-x"));
        // Комментарий перед настоящим действием не подменяет команду.
        let xml = "<Actions><!-- <Command>fake.exe</Command> --><Exec><Command>C:\\r.exe</Command></Exec></Actions>";
        assert_eq!(task_actions(xml).unwrap().0.as_deref(), Some("C:\\r.exe"));
        // CDATA и сущности.
        let xml = "<Actions><Exec><Command><![CDATA[C:\\a&b.exe]]></Command></Exec></Actions>";
        assert_eq!(task_actions(xml).unwrap().0.as_deref(), Some("C:\\a&b.exe"));
        let xml = "<Actions><Exec><Command>C:\\a&amp;b.exe</Command></Exec></Actions>";
        assert_eq!(task_actions(xml).unwrap().0.as_deref(), Some("C:\\a&b.exe"));
        // Действие без команды (ComHandler) — блок есть, команды нет; задача без действий — None.
        let xml = "<Actions><ComHandler><ClassId>{X}</ClassId></ComHandler></Actions>";
        assert_eq!(task_actions(xml).unwrap().0, None);
        assert!(task_actions("<Task/>").is_none());
        let mut b = vec![0xFF, 0xFE];
        b.extend(
            "<Actions><Exec><Command>x</Command></Exec></Actions>"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        assert_eq!(
            task_actions(&decode_task_file(&b)).unwrap().0.as_deref(),
            Some("x")
        );
    }

    #[test]
    fn second_task_action_changes_the_entry() {
        let one = "<Actions><Exec><Command>C:\\a.exe</Command></Exec></Actions>";
        let two = "<Actions><Exec><Command>C:\\a.exe</Command></Exec><Exec><Command>C:\\evil.exe</Command></Exec></Actions>";
        let task = |x: &str| {
            let (command, content) = task_actions(x).map(|(c, a)| (c, Some(a))).unwrap();
            RawEntry {
                source: Source::Tasks,
                name: r"\T".into(),
                command,
                content,
            }
        };
        let (a, b) = (snap(vec![task(one)]), snap(vec![task(two)]));
        assert_eq!(run(Some(&a), &b).len(), 1);
    }

    #[cfg(windows)]
    #[test]
    fn live_smoke_read_only() {
        let s = super::collect();
        assert!(s.failed().len() < 9, "хотя бы один источник читается");
        let ev = run(Some(&snap(vec![])), &s);
        for e in &ev {
            e.validate().unwrap();
        }
    }
}
