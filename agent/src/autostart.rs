//! Сборщик: элементы автозагрузки — разделы реестра Run/RunOnce (HKLM 64/32-бит; HKCU не читается, см. `USER_SOURCES_COLLECTED`), папки «Автозагрузка»
//! (только общая) и запланированные задачи (каталог `System32\Tasks`, XML-файлы только читаются).
//! Всё — только чтение, без повышения прав, без `CoInitializeSecurity`/COM и без запуска чего-либо. Командные
//! строки **не исполняются**: из команды берётся только путь исполняемого файла, а в снимке остаётся лишь
//! SHA-256 всей команды (чтобы заметить смену аргументов); текст аргументов не хранится и в событие не попадает
//! (в них бывают токены и пути к личным файлам).
//! Имена записей, команды и пути — недоверенный ввод: ограничение длины, проверка схемы (`Subject::new`), и они
//! никогда не становятся `subject` правил — для правил есть только константы shared-types (`SUBJECT_*`).
//! Неизвестная запись не вредоносная: новая запись даёт событие `info`; сбой чтения источника — событие
//! `check_failed`, а не «чисто». Сравнение двух снимков — чистая функция [`diff_events`].
//! Служба сравнивает снимок с сохранённой базой ([`report_part`], T-0037). События — только через `anonymize::event`.
// data-inventory: DI-005 (docs/DATA_INVENTORY.md)

use crate::anonymize::scoped;
use crate::anonymize::{self, Identity, RawSubject};
use crate::baseline::Baseline;
use crate::clock;
use crate::owner::is_user_sid;
use crate::part::ReportPart;
use guardian_shared_types::{
    Component, DataScope, Error, EventKind, IncompleteReason, SecurityEvent, Severity, Subject,
};
use sha2::{Digest, Sha256};
use std::path::Path;

const BAD_NAME: &str = "<invalid>";
/// Вместо имени задачи, владелец которой не определён (УГ-13).
const UNKNOWN_OWNER: &str = "<unknown owner>";
const MAX_NAME_CHARS: usize = 256;
/// Расширения, по которым в неэкранированной команде отделяется путь от аргументов.
const EXTS: &[&str] = &[
    ".exe", ".bat", ".cmd", ".com", ".scr", ".lnk", ".vbs", ".js", ".ps1", ".msi",
];

/// Пользовательские источники (HKCU Run/RunOnce, папка «Автозагрузка» пользователя) службой **не собираются**:
/// под учётной записью службы это куст и профиль самой службы, а не пользователя, и отсутствие там записей
/// выглядело бы как «проверено и чисто». Их соберёт десктоп (T-0080); пока автозагрузка пользователя — «не
/// собрано», а не «чисто». Правило как у `programs::USER_SOURCE_COLLECTED`.
pub const USER_SOURCES_COLLECTED: bool = false;

/// Автозагрузка неполна, пока пользовательские источники не читаются: отметка «проверен» не ставится (её снимает
/// сборка отчёта), находки по прочитанным источникам остаются. Снимается вместе с [`USER_SOURCES_COLLECTED`].
pub const fn incomplete() -> Option<IncompleteReason> {
    if USER_SOURCES_COLLECTED {
        None
    } else {
        Some(IncompleteReason::UserProfileUnread)
    }
}

/// Откуда прочитана запись. Только внутренняя метка (в события не попадает).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    RunHklm,
    RunOnceHklm,
    RunHklm32,
    RunOnceHklm32,
    StartupCommon,
    Tasks,
}

impl Source {
    const ALL: [Source; 6] = [
        Source::RunHklm,
        Source::RunOnceHklm,
        Source::RunHklm32,
        Source::RunOnceHklm32,
        Source::StartupCommon,
        Source::Tasks,
    ];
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
    /// SID владельца задачи пользователя (УГ-13, [`task_owner`]); `None` — запись компьютера.
    account: Option<String>,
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
    normalize_with(raw, failed, str::to_owned)
}

/// [`normalize`] с раскрытием коротких имён 8.3 (`long_path::expand`): до обрезки и обезличивания. Ключ сравнения от него не
/// зависит — он по исходной команде, поэтому база мониторинга не меняется.
fn normalize_with(
    raw: Vec<RawEntry>,
    failed: Vec<Source>,
    expand: impl Fn(&str) -> String,
) -> Snapshot {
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
        if !entries.iter().any(|e| e.source == r.source && e.key == key) {
            let path = r.command.as_deref().and_then(exe_of).map(|p| {
                let p = expand(p.trim());
                p.chars().take(crate::long_path::MAX_PATH_CHARS).collect()
            });
            let (name, path, account) = match r.source {
                Source::Tasks => match task_owner(content) {
                    TaskOwner::Machine => (name, path, None),
                    TaskOwner::User(sid) => (name, path, Some(sid)),
                    // О записи узнают все, имя и путь не получает никто: чьи они, неизвестно.
                    TaskOwner::Unknown => (UNKNOWN_OWNER.to_owned(), None, None),
                },
                _ => (name, path, None),
            };
            entries.push(Entry {
                source: r.source,
                key,
                name,
                path,
                account,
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

/// Предел событий «появилась запись» за одно сравнение. Больше — вклад помечен «неполно» (лишние не выпускаются):
/// мусорными записями нельзя ни раздуть отчёт, ни незаметно вытеснить из него нужную.
pub const MAX_ADDED_EVENTS: usize = 200;

/// Вклад автозагрузки по двум снимкам («было» → «стало»). Чистая функция.
/// - Новая запись (нет в `prev`) → `autostart_added`, `info`: новое не значит вредоносное. Изменённая команда или
///   аргументы при том же имени — тоже новая запись (ключ включает хеш команды). Удаление событием не считается.
/// - `prev = None` — первый снимок, это базовая линия: «новых» нет.
/// - Источник, не прочитанный в одном из снимков, в сравнении не участвует (иначе его записи «появились» бы
///   после сбоя); сбой в текущем снимке → одно событие `check_failed`.
/// - Новых записей больше [`MAX_ADDED_EVENTS`] — событий не больше предела, компонент «неполный».
/// - Пользовательские источники не читаются — компонент «неполный» ([`incomplete`]).
pub fn diff_events(
    prev: Option<&Snapshot>,
    cur: &Snapshot,
    now: &str,
    ident: &Identity,
    new_id: impl FnMut() -> String,
) -> Result<ReportPart, Error> {
    Ok(part_of(diff(prev, cur, now, ident, new_id)?))
}

/// Вклад автозагрузки относительно сохранённой базы (фоновый мониторинг, T-0037): события о записях, ещё новых
/// по базе ([`crate::baseline`]), в том числе появившихся, пока служба не работала. Остальные правила — как у
/// [`diff_events`]; событие о той же записи повторяется с тем же id и временем. `session` — SID пользователя консоли:
/// задачи других учётных записей попадают в [`ReportPart::foreign`].
pub fn report_part(
    baseline: &Baseline,
    cur: &Snapshot,
    now: u64,
    session: Option<&str>,
    ident: &Identity,
    mut new_id: impl FnMut() -> String,
) -> Result<ReportPart, Error> {
    let mut fresh = Vec::new();
    for source in Source::ALL {
        let entries: Vec<&Entry> = cur.entries.iter().filter(|e| e.source == source).collect();
        let keys: Vec<String> = entries.iter().map(|e| e.key.clone()).collect();
        let added = baseline.observe(
            &format!("autostart:{source:?}"),
            &keys,
            !cur.failed.contains(&source),
            now,
            &mut new_id,
        );
        fresh.extend(entries.into_iter().zip(added).filter_map(|(e, a)| {
            a.map(|a| (e.source, e.key.clone(), (clock::utc(a.at), a.event_id)))
        }));
    }
    let added = |e: &Entry| {
        fresh
            .iter()
            .find(|(s, k, _)| *s == e.source && *k == e.key)
            .map(|(_, _, seen)| Some(seen.clone()))
    };
    let mut part = part_of(emit(cur, added, &clock::utc(now), ident, new_id)?);
    part.foreign = cur
        .entries
        .iter()
        .filter(|e| e.account.is_some() && e.account.as_deref() != session)
        .filter_map(|e| added(e).flatten().map(|(_, id)| id))
        .collect();
    Ok(part)
}

fn part_of((events, over): (Vec<SecurityEvent>, bool)) -> ReportPart {
    ReportPart {
        events,
        checked: Some(Component::Autostart),
        incomplete: over
            .then_some(IncompleteReason::LimitReached)
            .into_iter()
            .chain(incomplete())
            .map(|r| (Component::Autostart, r))
            .collect(),
        ..ReportPart::default()
    }
}

/// События сравнения и признак «упёрлись в [`MAX_ADDED_EVENTS`]».
fn diff(
    prev: Option<&Snapshot>,
    cur: &Snapshot,
    now: &str,
    ident: &Identity,
    new_id: impl FnMut() -> String,
) -> Result<(Vec<SecurityEvent>, bool), Error> {
    let added = |e: &Entry| {
        let prev = prev?;
        let skipped = |s: &Snapshot| s.failed.contains(&e.source);
        let known = prev
            .entries
            .iter()
            .any(|p| p.source == e.source && p.key == e.key);
        (!known && !skipped(prev) && !skipped(cur)).then_some(None)
    };
    emit(cur, added, now, ident, new_id)
}

/// `added`: `None` — запись не новая; `Some(None)` — новая сейчас; `Some(Some((когда, id)))` — замеченная раньше.
fn emit(
    cur: &Snapshot,
    added: impl Fn(&Entry) -> Option<Option<(String, String)>>,
    now: &str,
    ident: &Identity,
    mut new_id: impl FnMut() -> String,
) -> Result<(Vec<SecurityEvent>, bool), Error> {
    let mut out = Vec::new();
    let mut over = false;
    for e in &cur.entries {
        let Some(seen) = added(e) else {
            continue;
        };
        if out.len() == MAX_ADDED_EVENTS {
            over = true;
            break;
        }
        let (at, id) = seen.unwrap_or_else(|| (now.to_owned(), new_id()));
        let subject = |path: Option<String>| RawSubject {
            name: e.name.clone(),
            publisher: None,
            path,
        };
        let (k, s) = (EventKind::AutostartAdded, Severity::Info);
        // Путь не прошёл схему (управляющие символы и т. п.) — событие без пути, запись не теряется.
        let ev = event(k, s, subject(e.path.clone()), &at, id.clone(), ident)
            .or_else(|_| event(k, s, subject(None), &at, id, ident))
            .and_then(|ev| {
                let scope = if e.account.is_some() {
                    DataScope::User
                } else {
                    DataScope::Machine
                };
                scoped(&ev, scope)
            })?;
        out.push(ev);
    }
    if !cur.failed.is_empty() {
        out.push(anonymize::event(
            new_id(),
            now.to_owned(),
            EventKind::CheckFailed,
            Component::Autostart,
            Severity::Info,
            None,
            ident,
        )?);
    }
    Ok((out, over))
}

/// Пределы обхода источников. Достигнутый предел — сбой источника (не «пусто» и не молчаливая обрезка): иначе
/// злоумышленник спрячет запись, добавив мусорных (по алфавиту — раньше неё).
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Записей в одном источнике (значений реестра, файлов папки, файлов задач за весь обход).
    pub max_items: u32,
    pub max_depth: u32,
    /// Размер файла задачи; больше — сбой источника.
    pub max_task_bytes: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_items: 5_000,
            max_depth: 6,
            max_task_bytes: 256 * 1024,
        }
    }
}

/// Раскрывает XML-текст в «структурный»: комментарии выбрасываются, CDATA заменяется экранированным текстом
/// (его содержимое не может быть разметкой). Незакрытый комментарий или CDATA — `None` (файл не разобран).
fn structural(xml: &str) -> Option<String> {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(i) = rest.find('<') {
        out.push_str(&rest[..i]);
        rest = &rest[i..];
        if let Some(r) = rest.strip_prefix("<!--") {
            rest = &r[r.find("-->")? + 3..];
        } else if let Some(r) = rest.strip_prefix("<![CDATA[") {
            let end = r.find("]]>")?;
            out.push_str(
                &r[..end]
                    .replace('&', "&amp;")
                    .replace('<', "&lt;")
                    .replace('>', "&gt;"),
            );
            rest = &r[end + 3..];
        } else {
            out.push('<');
            rest = &rest[1..];
        }
    }
    out.push_str(rest);
    Some(out)
}

/// Команда первого действия задачи — только для показа (путь исполняемого файла из неё). Это текст из файла,
/// а не то, что исполнит планировщик (он берёт действия из реестра, `TaskCache`). Ищется в структурном тексте:
/// `<Actions>`/`<Command>` внутри CDATA и комментариев (например, в описании задачи) не считаются. Для сравнения
/// записей берётся хеш всего файла, а не этот блок. `None` — файл не разобран или команды нет.
// ponytail: не полноценный XML-разбор (без зависимости); префиксы пространств имён не поддержаны.
pub fn task_actions(xml: &str) -> Option<String> {
    let s = structural(xml)?;
    let start = s.find("<Actions")?;
    let block = &s[start..start + s[start..].find("</Actions>")?];
    let from = block.find("<Command>")? + "<Command>".len();
    let v = &block[from..from + block[from..].find("</Command>")?];
    Some(
        v.trim()
            .replace("&quot;", "\"")
            .replace("&apos;", "'")
            .replace("&lt;", "<")
            .replace("&gt;", ">")
            .replace("&amp;", "&"),
    )
}

/// Чья задача (УГ-13) — по учётной записи, от которой она выполняется (`<Principals>`), а не по сеансу проверки.
#[derive(Debug, PartialEq)]
enum TaskOwner {
    /// Системная учётная запись или группа (если пользователь не назван и в триггерах).
    Machine,
    /// SID пользователя.
    User(String),
    /// Не разобрано, задано именем или задача группы для названного пользователя.
    Unknown,
}

fn task_owner(xml: &str) -> TaskOwner {
    const SYSTEM: [&str; 4] = ["S-1-5-18", "S-1-5-19", "S-1-5-20", "SYSTEM"];
    let Some(s) = structural(xml) else {
        return TaskOwner::Unknown;
    };
    let principals = s
        .split_once("<Principals>")
        .and_then(|(_, r)| r.split_once("</Principals>"))
        .map_or("", |(block, _)| block);
    // `None` — `<UserId>` с атрибутом или без конца.
    let users: Vec<Option<&str>> = principals
        .split("<UserId")
        .skip(1)
        .map(|r| Some(r.strip_prefix('>')?.split_once("</UserId>")?.0.trim()))
        .collect();
    match users.as_slice() {
        [Some(id)] if SYSTEM.contains(id) => TaskOwner::Machine,
        [Some(id)] if is_user_sid(id) => TaskOwner::User((*id).to_owned()),
        [] if principals.contains("<GroupId>") && !s.contains("<UserId") => TaskOwner::Machine,
        _ => TaskOwner::Unknown,
    }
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

/// Папка «Автозагрузка» (общая): имена файлов. `Err` — не прочитана целиком (ошибка папки или записи, предел).
/// Папки нет — штатно пусто (общая папка есть в любой Windows; пользовательская здесь не читается, см.
/// [`USER_SOURCES_COLLECTED`]).
/// Ошибка — код Win32 для журнала; 0 — не код Windows (предел, ссылка).
pub fn read_startup_dir(
    dir: &Path,
    src: Source,
    lim: &Limits,
    out: &mut Vec<RawEntry>,
) -> Result<(), i32> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(os(&e)),
    };
    let mut n = 0u32;
    for e in rd {
        let e = e.map_err(|e| os(&e))?;
        n += 1;
        if n > lim.max_items {
            return Err(0);
        }
        // desktop.ini — служебный файл папки, не запись автозагрузки.
        let name = e.file_name().to_string_lossy().into_owned();
        if !name.eq_ignore_ascii_case("desktop.ini") {
            // Цель ярлыка не разыскиваем (разбор чужого файла): путь неизвестен.
            out.push(RawEntry {
                source: src,
                name,
                command: None,
                content: None,
            });
        }
    }
    Ok(())
}

/// Каталог задач планировщика (`System32\Tasks`): обычные файлы читаются целиком как текст (не исполняются),
/// их декодированный текст — содержимое записи. Сбоем источника считается всё, что нельзя прочитать честно:
/// ошибка каталога или записи, предел числа/глубины, симлинк/junction/прочий не файл, файл больше предела или
/// нечитаемый. Ошибка — как у [`read_startup_dir`].
pub fn read_tasks_dir(root: &Path, lim: &Limits, out: &mut Vec<RawEntry>) -> Result<(), i32> {
    fn walk(
        root: &Path,
        dir: &Path,
        depth: u32,
        lim: &Limits,
        budget: &mut u32,
        out: &mut Vec<RawEntry>,
    ) -> Result<(), i32> {
        if depth > lim.max_depth {
            return Err(0);
        }
        for e in std::fs::read_dir(dir).map_err(|e| os(&e))? {
            let e = e.map_err(|e| os(&e))?;
            *budget = budget.checked_sub(1).ok_or(0)?;
            let p = e.path();
            let t = e.file_type().map_err(|e| os(&e))?;
            if t.is_dir() {
                walk(root, &p, depth + 1, lim, budget, out)?;
            } else if t.is_file() {
                let len = std::fs::metadata(&p).map_err(|e| os(&e))?.len();
                if len > lim.max_task_bytes {
                    return Err(0);
                }
                let text = decode_task_file(&std::fs::read(&p).map_err(|e| os(&e))?);
                let rel = p.strip_prefix(root).unwrap_or(&p).to_string_lossy();
                out.push(RawEntry {
                    source: Source::Tasks,
                    name: format!("\\{rel}"),
                    command: task_actions(&text),
                    content: Some(text),
                });
            } else {
                // Симлинк, junction, иная точка повторной обработки: не открываем и не пропускаем молча.
                return Err(0);
            }
        }
        Ok(())
    }
    let mut budget = lim.max_items;
    walk(root, root, 0, lim, &mut budget, out)
}

/// Код Win32 ошибки чтения; 0 — кода нет.
fn os(e: &std::io::Error) -> i32 {
    e.raw_os_error().unwrap_or(0)
}

#[cfg(windows)]
pub use win::{collect, collect_noting};

#[cfg(windows)]
mod win {
    use super::*;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{
        ERROR_FILE_NOT_FOUND, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ,
        KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_EXPAND_SZ, REG_SZ,
    };
    use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;

    const RUN: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const RUN_ONCE: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    const STARTUP: &str = r"Microsoft\Windows\Start Menu\Programs\Startup";
    const VALUE_U16: usize = 4096;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn from_wide(w: &[u16]) -> String {
        let n = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..n])
    }

    /// Раздела нет — штатно пусто; не открылся, значение не прочиталось или достигнут предел — `Err`.
    fn read_run(
        view: u32,
        sub: &str,
        src: Source,
        lim: &Limits,
        out: &mut Vec<RawEntry>,
    ) -> Result<(), i32> {
        let path = wide(sub);
        let mut k: HKEY = null_mut();
        // SAFETY: path завершён нулём, k — выходной параметр; ключ закрывается ниже.
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                path.as_ptr(),
                0,
                KEY_READ | view,
                &mut k,
            )
        };
        if rc == ERROR_FILE_NOT_FOUND {
            return Ok(());
        }
        if rc != ERROR_SUCCESS {
            return Err(rc as i32);
        }
        let mut res = Ok(());
        let mut finished = false;
        for i in 0..lim.max_items {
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
                finished = true;
                break;
            }
            if rc != ERROR_SUCCESS {
                // Значение не поместилось или нечитаемо: запись не теряем молча — источник считается сбойным.
                res = Err(rc as i32);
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
        // Предел достигнут, а перечисление не закончилось — список неполный.
        if finished {
            res
        } else {
            Err(0)
        }
    }

    /// Снимок автозагрузки машины. Недоступный источник попадает в `failed`, остальные читаются дальше.
    /// Пользовательские источники не читаются ([`USER_SOURCES_COLLECTED`]). `system_drive` — из [`Identity`].
    pub fn collect(system_drive: char) -> Snapshot {
        collect_noting(system_drive, |_, _| {})
    }

    /// То же, что [`collect`]; `report` получает непрочитанный источник и код Win32 (0 — не код Windows).
    pub fn collect_noting(system_drive: char, mut report: impl FnMut(Source, i32)) -> Snapshot {
        let lim = Limits::default();
        let (mut raw, mut failed) = (Vec::new(), Vec::new());
        let mut note = |ok: Result<(), i32>, s: Source| {
            if let Err(code) = ok {
                report(s, code);
                failed.push(s);
            }
        };
        let r = &mut raw;
        let reg = [
            (KEY_WOW64_64KEY, RUN, Source::RunHklm),
            (KEY_WOW64_64KEY, RUN_ONCE, Source::RunOnceHklm),
            (KEY_WOW64_32KEY, RUN, Source::RunHklm32),
            (KEY_WOW64_32KEY, RUN_ONCE, Source::RunOnceHklm32),
        ];
        for (view, sub, src) in reg {
            note(read_run(view, sub, src, &lim, r), src);
        }
        // По известной папке, а не по переменной окружения: её можно подменить в настройках службы.
        let common = crate::update::known_folder(&FOLDERID_ProgramData).map(|p| p.join(STARTUP));
        note(
            common.map_or(Err(0), |d| {
                read_startup_dir(&d, Source::StartupCommon, &lim, r)
            }),
            Source::StartupCommon,
        );
        let tasks = crate::update::windows_dir().map(|p| p.join(r"System32\Tasks"));
        note(
            tasks.map_or(Err(0), |t| read_tasks_dir(&t, &lim, r)),
            Source::Tasks,
        );
        normalize_with(raw, failed, |p| crate::long_path::expand(p, system_drive))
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

    /// УГ-13: HKLM и общая папка — данные компьютера; задача пользователя и непонятная задача — данные пользователя.
    #[test]
    fn task_of_a_user_account_is_user_data() {
        let task = |who: &str, trigger: &str| {
            format!("<Task><Triggers>{trigger}</Triggers><Principals><Principal id=\"A\">{who}</Principal></Principals><Actions><Exec><Command>C:\\a.exe</Command></Exec></Actions></Task>")
        };
        let uid = |v: &str| format!("<UserId>{v}</UserId>");
        const ME: &str = "S-1-5-21-1-2-3-1001";
        let group = "<GroupId>S-1-5-32-545</GroupId>";
        for (xml, shared) in [
            (task(&uid("S-1-5-18"), ""), true),
            (task(&uid("SYSTEM"), ""), true),
            (task(&uid("S-1-5-18"), &uid("PC\\user")), true),
            (task(group, ""), true),
            (task(group, &uid("PC\\user")), false),
            (task(&uid(ME), ""), false),
            (task(&uid(ME), &uid("PC\\user")), false),
            (task(&uid("PC\\user"), ""), false),
            (task(&(uid("S-1-5-18") + &uid(ME)), ""), false),
            (task("<UserId x=\"1\">S-1-5-18</UserId>", ""), false),
            (task("", ""), false),
            (task("<!--<GroupId>S-1-5-32-545</GroupId>-->", ""), false),
            ("".into(), false),
            (format!("<!--{}", task(&uid("S-1-5-18"), "")), false),
        ] {
            let own = xml.contains(&format!("<Principal id=\"A\">{}</Principal>", uid(ME)));
            let entry = RawEntry {
                content: Some(xml.clone()),
                ..raw(Source::Tasks, "t", Some("C:\\a.exe"))
            };
            let ev = run(Some(&snap(vec![])), &snap(vec![entry]));
            // Владелец неизвестен — запись видна всем, но без имени и пути.
            let (scope, name) = match (own, shared) {
                (true, _) => (DataScope::User, "t"),
                (_, true) => (DataScope::Machine, "t"),
                _ => (DataScope::Machine, UNKNOWN_OWNER),
            };
            assert_eq!(ev[0].scope(), Some(scope), "{xml}");
            let subject = ev[0].subject().unwrap();
            assert_eq!(subject.name(), name, "{xml}");
            assert_eq!(subject.path().is_some(), name == "t", "{xml}");
        }
        let machine = snap(vec![raw(Source::RunHklm, "r", Some("a.exe"))]);
        let ev = run(Some(&snap(vec![])), &machine);
        assert_eq!(ev[0].scope(), Some(DataScope::Machine));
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

    fn part(prev: Option<&Snapshot>, cur: &Snapshot) -> ReportPart {
        let mut n = 0u32;
        diff_events(prev, cur, "2026-12-20T10:00:00Z", &ident(), || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .unwrap()
    }

    fn run(prev: Option<&Snapshot>, cur: &Snapshot) -> Vec<SecurityEvent> {
        part(prev, cur).events
    }

    #[test]
    fn too_many_new_entries_is_incomplete_not_silent_truncation() {
        let many = |n: usize| {
            snap(
                (0..n)
                    .map(|i| RawEntry {
                        source: Source::RunHklm,
                        name: format!("e{i}"),
                        command: None,
                        content: None,
                    })
                    .collect(),
            )
        };
        let empty = snap(vec![]);
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        let (ev, over) = diff(
            Some(&empty),
            &many(MAX_ADDED_EVENTS),
            "2026-12-20T10:00:00Z",
            &ident(),
            id,
        )
        .unwrap();
        assert_eq!((ev.len(), over), (MAX_ADDED_EVENTS, false));
        let (ev, over) = diff(
            Some(&empty),
            &many(MAX_ADDED_EVENTS + 1),
            "2026-12-20T10:00:00Z",
            &ident(),
            id,
        )
        .unwrap();
        assert_eq!((ev.len(), over), (MAX_ADDED_EVENTS, true));
        // Превышение — «неполно» во вкладе (независимо от пользовательских источников).
        let p = part(Some(&empty), &many(MAX_ADDED_EVENTS + 1));
        assert_eq!(p.events.len(), MAX_ADDED_EVENTS);
        assert_eq!(
            p.incomplete[0],
            (Component::Autostart, IncompleteReason::LimitReached)
        );
        assert_eq!(p.checked, Some(Component::Autostart));
        // Без превышения остаётся только причина про пользовательские источники (пока они не читаются).
        let expected: Vec<_> = incomplete()
            .map(|r| (Component::Autostart, r))
            .into_iter()
            .collect();
        assert_eq!(part(Some(&empty), &many(1)).incomplete, expected);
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
            Source::RunHklm32,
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
            raw(Source::StartupCommon, "new.lnk", None),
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
                Source::RunHklm32,
                "App",
                Some(r#""C:\Users\Ivan\AppData\app.exe" /x"#),
            ),
            raw(Source::RunHklm32, "Rel", Some(r"..\up\x.exe")),
        ]);
        let ev = run(Some(&snap(vec![])), &cur);
        let json = format!("{ev:?}");
        assert!(!json.to_lowercase().contains("ivan"), "{json}");
        assert!(json.contains("%USERPROFILE%"));
    }

    /// Короткая и длинная запись одного файла — один инцидент с той же оценкой, что у одной записи (T-0200).
    #[test]
    fn short_and_long_spelling_form_one_incident() {
        use guardian_rules_engine::report::{build_report, ReportInput, Weights};
        use guardian_rules_engine::risk::{assess, RiskConfig};

        const SHORT: &str = r"C:\Tools\LONGNA~1\e.exe";
        const LONG: &str = r"C:\Tools\LongName\e.exe";
        let incidents = |expand: &dyn Fn(&str) -> String, commands: &[&str]| {
            let raws = commands
                .iter()
                .enumerate()
                .map(|(i, c)| raw(Source::RunHklm, &format!("e{i}"), Some(c)))
                .collect();
            let mut events = run(Some(&snap(vec![])), &normalize_with(raws, vec![], expand));
            // Соединение той же программы (путь процесса — длинный) даёт инциденту баллы.
            events.push(
                anonymize::event(
                    "00000000-0000-4000-8000-0000000000ff".into(),
                    "2026-12-20T10:00:00Z".into(),
                    EventKind::UnusualConnection,
                    Component::Network,
                    Severity::Medium,
                    Some(RawSubject {
                        name: "unsigned_unusual_outbound".into(),
                        publisher: None,
                        path: Some(LONG.into()),
                    }),
                    &ident(),
                )
                .unwrap(),
            );
            let w = Weights::builtin();
            let report = build_report(
                &guardian_rules_engine::Engine::builtin(),
                &w,
                ReportInput {
                    report_id: "22222222-2222-4222-8222-222222222222".into(),
                    generated_at: "2026-12-20T10:05:00Z".into(),
                    events,
                    checked: vec![],
                    incomplete: vec![],
                    defender_summary: None,
                },
            )
            .unwrap();
            let mut found = assess(&report, &[], &w, &RiskConfig::builtin()).incidents;
            found.retain(|i| i.object.is_some());
            found
        };
        let expand = |p: &str| {
            let long = |_: &str| Some(LONG.to_owned());
            crate::long_path::expand_with(p, 'C', |_| true, long)
        };
        let one = incidents(&expand, &[LONG]);
        assert_eq!(one.len(), 1);
        assert!(one[0].risk > 0);
        assert_eq!(one[0].rule_ids.len(), 2, "автозапуск и соединение");
        for commands in [&[SHORT][..], &[SHORT, LONG], &[LONG, SHORT]] {
            assert_eq!(incidents(&expand, commands), one, "{commands:?}");
        }
        // Без раскрытия это два объекта — то, что исправляет T-0200.
        assert_eq!(incidents(&str::to_owned, &[SHORT, LONG]).len(), 2);
    }

    /// Длинный путь не обрезается короче, чем у процесса: иначе у одного файла два ключа инцидента.
    #[test]
    fn long_path_is_the_same_as_in_process_collector() {
        let dir = "d".repeat(200);
        let long = format!(r"C:\{dir}\{dir}\e.exe");
        let process = crate::process::normalize(
            crate::process::RawProcess {
                pid: 8,
                parent_pid: 1,
                name: "e.exe".into(),
                image_path: Some(long.clone()),
            },
            &ident(),
        );
        for cmd in [r"C:\LONGNA~1\LONGNA~1\e.exe", long.as_str()] {
            let raws = vec![raw(Source::RunHklm, "A", Some(cmd))];
            let cur = normalize_with(raws, vec![], |p| {
                crate::long_path::expand_with(p, 'C', |_| true, |_| Some(long.clone()))
            });
            let ev = run(Some(&snap(vec![])), &cur);
            let path = ev[0].subject().unwrap().path();
            assert_eq!(path, Some(long.as_str()), "{cmd}");
            assert_eq!(path, process.subject.path());
        }
    }

    /// Раскрытие идёт до обезличивания: имя пользователя и организация из длинного пути не уходят.
    #[test]
    fn expanded_path_is_anonymized_like_a_plain_one() {
        let long = r"C:\Users\Ivan\OneDrive - Contoso\app.exe";
        let path = |cmd: &str| {
            let raws = vec![raw(Source::RunHklm, "A", Some(cmd))];
            let cur = normalize_with(raws, vec![], |p| {
                crate::long_path::expand_with(p, 'C', |_| true, |_| Some(long.into()))
            });
            let ev = run(Some(&snap(vec![])), &cur);
            ev[0].subject().unwrap().path().unwrap().to_owned()
        };
        assert_eq!(
            path(r#""C:\Users\IVAN~1\ONEDRI~1\app.exe" /x"#),
            r"%USERPROFILE%\OneDrive - <ORG>\app.exe"
        );
        assert_eq!(path(r"C:\Users\IVAN~1\ONEDRI~1\app.exe"), path(long));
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
        assert_eq!(ev[0].kind(), EventKind::CheckFailed);
        assert!(ev[0].subject().is_none());
        assert_eq!(ev[0].component(), Component::Autostart);
        // Без базовой линии сбой тоже виден.
        assert_eq!(run(None, &cur).len(), 1);
    }

    #[test]
    fn source_failed_earlier_does_not_fake_new_entries() {
        let prev = normalize(vec![], vec![Source::RunHklm32]);
        let cur = snap(vec![
            raw(Source::RunHklm32, "A", None),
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
            raw(Source::RunHklm32, "Evil\u{202e}exe", None),
            raw(Source::RunHklm32, &"я".repeat(1000), None),
            raw(Source::RunHklm32, "   ", None),
        ]);
        let names: Vec<_> = s.entries().iter().map(|e| e.name().to_owned()).collect();
        assert_eq!(names.len(), 2);
        assert!(names.contains(&BAD_NAME.to_owned()));
        assert!(names.iter().any(|n| n.chars().count() == MAX_NAME_CHARS));
        // Путь с управляющим символом не роняет событие: оно выпускается без пути (или с меткой нормализатора).
        let cur = snap(vec![raw(Source::RunHklm32, "N", Some("C:\\a\u{7}.exe"))]);
        assert_eq!(run(Some(&snap(vec![])), &cur).len(), 1);
    }

    #[test]
    fn name_spoofing_a_label_is_still_just_data() {
        // Запись с именем «check_failed» — обычная новая запись (autostart_added), а не метка сборщика.
        let cur = snap(vec![raw(Source::RunHklm32, "check_failed", None)]);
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
    fn task_command_is_only_for_display_and_not_forgeable() {
        let xml = "<Task><Actions><Exec><Command>\"C:\\a b\\t.exe\"</Command><Arguments>-x</Arguments></Exec></Actions></Task>";
        assert_eq!(task_actions(xml).as_deref(), Some("\"C:\\a b\\t.exe\""));
        // Комментарий, CDATA с поддельным <Actions> в описании — не подменяют показанный путь.
        let xml = "<Task><RegistrationInfo><Description><![CDATA[<Actions><Exec><Command>C:\\fake.exe</Command></Exec></Actions>]]></Description></RegistrationInfo><Actions><Exec><Command>C:\\real.exe</Command></Exec></Actions></Task>";
        assert_eq!(task_actions(xml).as_deref(), Some("C:\\real.exe"));
        let xml = "<Actions><!-- <Command>fake.exe</Command> --><Exec><Command>C:\\r.exe</Command></Exec></Actions>";
        assert_eq!(task_actions(xml).as_deref(), Some("C:\\r.exe"));
        // CDATA и сущности в самой команде.
        let xml = "<Actions><Exec><Command><![CDATA[C:\\a&b.exe]]></Command></Exec></Actions>";
        assert_eq!(task_actions(xml).as_deref(), Some("C:\\a&b.exe"));
        let xml = "<Actions><Exec><Command>C:\\a&amp;b.exe</Command></Exec></Actions>";
        assert_eq!(task_actions(xml).as_deref(), Some("C:\\a&b.exe"));
        // Незакрытые комментарий/CDATA — файл не разобран, путь не показывается (а хеш файла остаётся).
        assert!(task_actions(
            "<D><![CDATA[ <!-- ]]><Actions><Exec><Command>x</Command></Exec></Actions>"
        )
        .is_some());
        assert!(
            task_actions("<D><!-- <Actions><Exec><Command>x</Command></Exec></Actions>").is_none()
        );
        assert!(task_actions("<Actions><ComHandler/></Actions>").is_none());
        assert!(task_actions("<Task/>").is_none());
        let mut b = vec![0xFF, 0xFE];
        b.extend(
            "<Actions><Exec><Command>x</Command></Exec></Actions>"
                .encode_utf16()
                .flat_map(u16::to_le_bytes),
        );
        assert_eq!(task_actions(&decode_task_file(&b)).as_deref(), Some("x"));
    }

    fn task(text: &str) -> RawEntry {
        RawEntry {
            source: Source::Tasks,
            name: r"\T".into(),
            command: task_actions(text),
            content: Some(text.into()),
        }
    }

    #[test]
    fn any_edit_of_the_task_file_changes_the_entry() {
        let one = "<Task><Actions><Exec><Command>C:\\a.exe</Command></Exec></Actions></Task>";
        let a = snap(vec![task(one)]);
        for edited in [
            one.replace("</Task>", "<Triggers><LogonTrigger/></Triggers></Task>"),
            one.replace(
                "</Actions>",
                "<Exec><Command>C:\\evil.exe</Command></Exec></Actions>",
            ),
            one.replace(
                "<Task>",
                "<Task><RegistrationInfo><Description>x</Description></RegistrationInfo>",
            ),
            // Правка внутри CDATA, где поддельный блок, тоже меняет хеш.
            one.replace("<Task>", "<Task><D><![CDATA[<Actions>]]></D>"),
        ] {
            assert_eq!(
                run(Some(&a), &snap(vec![task(&edited)])).len(),
                1,
                "{edited}"
            );
        }
        assert!(run(Some(&a), &snap(vec![task(one)])).is_empty());
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d =
            std::env::temp_dir().join(format!("guardian-autostart-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn startup_dir_limit_is_a_failure_not_a_truncation() {
        let d = tmp("startup");
        for n in ["a.lnk", "b.lnk", "c.lnk", "desktop.ini"] {
            std::fs::write(d.join(n), b"x").unwrap();
        }
        let mut out = Vec::new();
        let ok = Limits {
            max_items: 10,
            ..Limits::default()
        };
        assert!(read_startup_dir(&d, Source::StartupCommon, &ok, &mut out).is_ok());
        assert_eq!(out.len(), 3, "desktop.ini не запись");
        let small = Limits {
            max_items: 2,
            ..Limits::default()
        };
        let r = read_startup_dir(&d, Source::StartupCommon, &small, &mut Vec::new());
        assert!(r.is_err());
        // Предел → check_failed в диффе, а не «чисто».
        let cur = normalize(vec![], vec![Source::StartupCommon]);
        assert_eq!(
            run(Some(&snap(vec![])), &cur)[0].kind(),
            EventKind::CheckFailed
        );
        // Нет папки — штатно пусто.
        assert!(
            read_startup_dir(&d.join("nope"), Source::StartupCommon, &ok, &mut Vec::new()).is_ok()
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn tasks_dir_failures_are_not_silent() {
        let d = tmp("tasks");
        std::fs::create_dir_all(d.join("Sub")).unwrap();
        let xml = "<Task><Actions><Exec><Command>C:\\a.exe</Command></Exec></Actions></Task>";
        std::fs::write(d.join("Sub").join("T1"), xml).unwrap();
        std::fs::write(d.join("T2"), xml).unwrap();
        let lim = Limits::default();
        let mut out = Vec::new();
        assert!(read_tasks_dir(&d, &lim, &mut out).is_ok());
        assert_eq!(out.len(), 2);
        assert!(out
            .iter()
            .all(|e| e.command.as_deref() == Some("C:\\a.exe") && e.content.is_some()));
        // Предел числа записей.
        let few = Limits {
            max_items: 2,
            ..lim
        };
        assert!(read_tasks_dir(&d, &few, &mut Vec::new()).is_err());
        // Предел глубины.
        let flat = Limits {
            max_depth: 0,
            ..lim
        };
        assert!(read_tasks_dir(&d, &flat, &mut Vec::new()).is_err());
        // Слишком большой файл — сбой, не запись без команды.
        let tiny = Limits {
            max_task_bytes: 10,
            ..lim
        };
        assert!(read_tasks_dir(&d, &tiny, &mut Vec::new()).is_err());
        // Каталога нет — сбой.
        assert!(read_tasks_dir(&d.join("nope"), &lim, &mut Vec::new()).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn tasks_dir_symlink_is_a_failure() {
        let d = tmp("tasks-link");
        std::fs::write(d.join("T"), "x").unwrap();
        std::os::unix::fs::symlink(d.join("T"), d.join("L")).unwrap();
        assert!(read_tasks_dir(&d, &Limits::default(), &mut Vec::new()).is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    #[test]
    fn live_smoke_read_only() {
        let s = super::collect('C');
        assert!(s.failed().len() < 6, "хотя бы один источник читается");
        let ev = run(Some(&snap(vec![])), &s);
        for e in &ev {
            e.validate().unwrap();
        }
    }
}
