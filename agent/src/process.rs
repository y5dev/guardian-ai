//! Сборщик: список процессов (PID, имя, путь образа, родитель). Только чтение штатными API Windows
//! (ToolHelp-снимок + `QueryFullProcessImageNameW` с правом `PROCESS_QUERY_LIMITED_INFORMATION`): без повышения
//! привилегий, без внедрения в процессы, без чтения их памяти, без завершения. Командные строки и окружение
//! процессов не собираются. Имена и пути — недоверенные строки: путь проходит нормализатор и обезличивание
//! (`anonymize`, T-0062), имя — `redact`, затем оба — `Subject::new` (проверка схемы T-0004).
// data-inventory: DI-016 (docs/DATA_INVENTORY.md)

use crate::anonymize::{normalize_path, redact, Identity};
use crate::part::{self, ReportPart};
use guardian_shared_types::{Component, IncompleteReason, Subject};
use std::collections::HashMap;

/// Метка вместо имени, не прошедшего проверку схемы (управляющие/невидимые символы и т. п.).
const BAD_NAME: &str = "<invalid>";
const MAX_NAME_CHARS: usize = 256;

/// Сырые данные процесса до нормализации (недоверенные).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawProcess {
    pub pid: u32,
    pub parent_pid: u32,
    pub name: String,
    /// `None` — путь недоступен (нет прав на открытие процесса, системный процесс).
    pub image_path: Option<String>,
}

/// Сеанс и время создания процесса. PID переиспользуются, поэтому «тот же процесс» — это тот же PID и та же пара.
/// Только в памяти: в событие, отчёт и журнал не попадает (УГ-13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mark {
    pub session: u32,
    pub created: i64,
}

/// PID → сеанс и время создания.
pub type Marks = HashMap<u32, Mark>;

/// Процесс в формате схемы: `subject` — проверенный `Subject` (имя, обезличенный путь).
/// `parent_pid` может указывать на уже завершённый процесс (PID переиспользуются) — это не ошибка.
#[derive(Debug, Clone, PartialEq)]
pub struct ProcessInfo {
    pub pid: u32,
    pub parent_pid: u32,
    pub subject: Subject,
    /// Путь был, но отброшен (нормализатор его не разобрал или имя файла не совпало с именем процесса). Это
    /// признак «путь нестандартный или скрыт», а не нейтральное состояние; имя без пути и родительский PID
    /// сигналом доверия не являются. Сырой путь не уходит никогда.
    pub path_dropped: bool,
    /// `None` — сеанс не определён.
    pub mark: Option<Mark>,
}

pub(crate) fn file_name_matches(path: &str, name: &str) -> bool {
    let file = path.rsplit('\\').next().unwrap_or(path);
    file.to_lowercase() == name.to_lowercase()
}

/// Приводит сырые данные к `ProcessInfo`; недопустимые строки не роняют сборку, а заменяются/отбрасываются.
pub fn normalize(raw: RawProcess, id: &Identity) -> ProcessInfo {
    normalize_with(raw, id, str::to_owned)
}

/// [`normalize`] с раскрытием коротких имён 8.3 (`long_path::expand`): программа, запущенная по короткому пути, — тот же
/// объект, что её запись автозапуска.
fn normalize_with(raw: RawProcess, id: &Identity, expand: impl Fn(&str) -> String) -> ProcessInfo {
    let name: String = redact(&raw.name, id).chars().take(MAX_NAME_CHARS).collect();
    // Гонка: PID мог смениться между снимком и запросом пути — тогда путь чужого процесса. Имя файла в пути
    // обязано совпасть с `szExeFile` (без учёта регистра), иначе путь отбрасываем. Проверка — по сырому пути
    // и сырому имени, до раскрытия 8.3 (в `szExeFile` имя тоже короткое) и нормализатора.
    let path = raw
        .image_path
        .as_deref()
        .filter(|p| file_name_matches(p, &raw.name))
        .and_then(|p| normalize_path(&expand(p), id));
    let had_path = raw.image_path.is_some();

    let build = |n: &str, p: Option<String>| Subject::new(n.to_owned(), None, p);
    let (subject, path_dropped) = match build(&name, path.clone()) {
        Ok(s) => (s, had_path && path.is_none()),
        // Имя не прошло схему — пробуем без пути, затем с меткой вместо имени.
        Err(_) => match build(&name, None) {
            Ok(s) => (s, had_path),
            Err(_) => (
                build(BAD_NAME, None).expect("константа проходит схему"),
                had_path,
            ),
        },
    };
    ProcessInfo {
        pid: raw.pid,
        parent_pid: raw.parent_pid,
        subject,
        path_dropped,
        mark: None,
    }
}

/// Путь образа не получен (нет прав на открытие процесса) — не то же самое, что путь отброшен (`path_dropped`).
/// PID 0 и 4 (Idle, System) и их прямые потомки (smss, Registry и т. п.) пути не отдают никогда; исключаем по
/// PID/родителю, а не по именам (имена недоверенные).
fn path_unreadable(p: &ProcessInfo) -> bool {
    p.subject.path().is_none() && !p.path_dropped && p.pid > 4 && p.parent_pid != 4
}

/// Список неполный, если он пуст (кроме PID 0 и 4 — настоящий снимок так не выглядит) или путь не прочитан хотя бы
/// у одного процесса. Под ограниченной службой (LocalService) чужие сеансы недоступны — это «неполно», а не «чисто».
// ponytail: число процессов без пути в отчёт не кладём — для этого нужно поле в схеме; флаг неполноты достаточен.
pub fn is_incomplete(list: &[ProcessInfo]) -> bool {
    !list.iter().any(|p| p.pid > 4) || list.iter().any(path_unreadable)
}

/// Результат сбора → вклад в отчёт. `Err` (нет снимка) — `check_failed` и компонент не «проверен». Событий по
/// самим процессам нет: в схеме нет такого вида события.
pub fn report_part<E>(
    result: Result<Vec<ProcessInfo>, E>,
    now: &str,
    new_id: impl FnOnce() -> String,
) -> Result<ReportPart, guardian_shared_types::Error> {
    match result {
        Err(_) => part::failed(Component::Process, now, new_id()),
        Ok(list) => Ok(ReportPart {
            checked: Some(Component::Process),
            incomplete: is_incomplete(&list)
                .then_some((Component::Process, IncompleteReason::SourceUnread))
                .into_iter()
                .collect(),
            ..ReportPart::default()
        }),
    }
}

#[cfg(windows)]
pub(crate) use win::image_path;
#[cfg(windows)]
pub use win::{collect, marks};

#[cfg(windows)]
mod win {
    use super::*;
    use std::io;
    use std::mem::{offset_of, size_of};
    use windows_sys::Wdk::System::SystemInformation::{
        NtQuerySystemInformation, SystemProcessInformation,
    };
    use windows_sys::Win32::Foundation::{
        CloseHandle, INVALID_HANDLE_VALUE, STATUS_INFO_LENGTH_MISMATCH,
    };
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows_sys::Win32::System::WindowsProgramming::SYSTEM_PROCESS_INFORMATION;

    fn from_wide(w: &[u16]) -> String {
        let n = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..n])
    }

    /// Путь образа; любая ошибка (нет доступа, защищённый процесс) — `None`, права не повышаются.
    pub(crate) fn image_path(pid: u32) -> Option<String> {
        if pid == 0 {
            return None;
        }
        // SAFETY: OpenProcess с минимальным правом; handle закрывается ниже.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 32768];
        let mut len = buf.len() as u32;
        // SAFETY: buf и len валидны; флаг 0 — Win32-формат пути.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) };
        // SAFETY: h получен от OpenProcess и не закрыт.
        unsafe { CloseHandle(h) };
        (ok != 0).then(|| from_wide(&buf[..len as usize]))
    }

    /// Сеансы всех процессов одним снимком. Процессы не открываются: службе (LocalService, restricted SID) чужие
    /// процессы недоступны, поэтому `ProcessIdToSessionId` не подходит. Прав вызов не требует.
    pub fn marks() -> io::Result<Marks> {
        type Row = SYSTEM_PROCESS_INFORMATION;
        /// `CreateTime` внутри `Reserved1` (после WorkingSetPrivateSize, двух `u32` и CycleTime).
        const CREATED: usize = offset_of!(Row, Reserved1) + 24;
        let mut buf = vec![0u64; 64 * 1024];
        for _ in 0..8 {
            let (size, mut need) = ((buf.len() * 8) as u32, 0);
            // SAFETY: buf — size байт, выровнен по 8; need валиден.
            let st = unsafe {
                NtQuerySystemInformation(
                    SystemProcessInformation,
                    buf.as_mut_ptr().cast(),
                    size,
                    &mut need,
                )
            };
            if st == STATUS_INFO_LENGTH_MISMATCH {
                // С запасом: между вызовами появляются новые процессы.
                buf = vec![0; (need.max(size) as usize).div_ceil(8) + 8 * 1024];
                continue;
            }
            if st != 0 {
                break;
            }
            let (base, len) = (buf.as_ptr().cast::<u8>(), buf.len() * 8);
            let mut out = Marks::new();
            let mut at = 0usize;
            while at + size_of::<Row>() <= len {
                // SAFETY: запись целиком внутри буфера (условие цикла), чтение без требований к выравниванию.
                let (row, created) = unsafe {
                    (
                        base.add(at).cast::<Row>().read_unaligned(),
                        base.add(at + CREATED).cast::<i64>().read_unaligned(),
                    )
                };
                out.insert(
                    row.UniqueProcessId as usize as u32,
                    Mark {
                        session: row.SessionId,
                        created,
                    },
                );
                if row.NextEntryOffset == 0 {
                    return Ok(out);
                }
                at += row.NextEntryOffset as usize;
            }
            break;
        }
        Err(io::Error::other("сеансы процессов не прочитаны"))
    }

    /// Список процессов текущей системы. Сеансы не прочитаны — процессы без них (владелец неизвестен). Ошибка — только
    /// если не удалось получить снимок.
    pub fn collect(id: &Identity) -> io::Result<Vec<ProcessInfo>> {
        let marks = marks().unwrap_or_default();
        // SAFETY: снимок процессов, 0 — без привязки к конкретному PID.
        let snap = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
        if snap == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let mut out = Vec::new();
        // SAFETY: структура нулевая, dwSize задан до первого вызова, как требует API.
        let mut e: PROCESSENTRY32W = unsafe { std::mem::zeroed() };
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        // SAFETY: snap валиден, e инициализирована.
        let mut more = unsafe { Process32FirstW(snap, &mut e) } != 0;
        while more {
            let mut p = normalize_with(
                RawProcess {
                    pid: e.th32ProcessID,
                    parent_pid: e.th32ParentProcessID,
                    name: from_wide(&e.szExeFile),
                    image_path: image_path(e.th32ProcessID),
                },
                id,
                |p| crate::long_path::expand(p, id.system_drive),
            );
            p.mark = marks.get(&p.pid).copied();
            out.push(p);
            // SAFETY: как выше.
            more = unsafe { Process32NextW(snap, &mut e) } != 0;
        }
        // SAFETY: snap получен от CreateToolhelp32Snapshot.
        unsafe { CloseHandle(snap) };
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> Identity {
        Identity {
            users: vec!["Ivan".into()],
            ..Identity::default()
        }
    }

    fn normalize(raw: RawProcess) -> ProcessInfo {
        super::normalize(raw, &id())
    }

    fn raw(name: &str, path: Option<&str>) -> RawProcess {
        RawProcess {
            pid: 42,
            parent_pid: 4,
            name: name.into(),
            image_path: path.map(Into::into),
        }
    }

    #[test]
    fn normal_process_keeps_name_and_path() {
        let p = normalize(raw("svchost.exe", Some(r"C:\Windows\System32\svchost.exe")));
        assert_eq!((p.pid, p.parent_pid), (42, 4));
        assert_eq!(p.subject.name(), "svchost.exe");
        assert_eq!(p.subject.path(), Some(r"C:\Windows\System32\svchost.exe"));
        assert!(!p.path_dropped);
    }

    #[test]
    fn inaccessible_path_is_not_an_error() {
        let p = normalize(raw("System", None));
        assert_eq!(p.subject.path(), None);
        assert!(!p.path_dropped);
    }

    /// Имя процесса короткое, как и путь: сверка идёт до раскрытия, путь не отбрасывается.
    #[test]
    fn short_image_path_is_expanded_after_the_name_check() {
        let p = normalize_with(
            raw("PROGRA~1.EXE", Some(r"C:\Tools\PROGRA~1.EXE")),
            &id(),
            |_| r"C:\Tools\program file.exe".into(),
        );
        assert_eq!(p.subject.path(), Some(r"C:\Tools\program file.exe"));
        assert!(!p.path_dropped);
    }

    #[test]
    fn user_profile_paths_are_anonymized() {
        for (path, want) in [
            (
                r"C:\Users\Ivan\AppData\x.exe",
                r"%USERPROFILE%\AppData\x.exe",
            ),
            (
                r"\\host\c$\Users\Ivan\x.exe",
                r"<COMPUTER>\c$\Users\<USER>\x.exe",
            ),
            (r"\\?\C:\Users\Ivan\x.exe", r"%USERPROFILE%\x.exe"),
            (r"Users\Ivan\x.exe", r"%USERPROFILE%\x.exe"),
            (r"C:Users\Ivan\x.exe", r"%USERPROFILE%\x.exe"),
            (r"D:\Ivan\x.exe", r"D:\<USER>\x.exe"),
        ] {
            let p = normalize(raw("x.exe", Some(path)));
            assert_eq!(p.subject.path(), Some(want), "{path}");
            assert!(!p.path_dropped, "{path}");
        }
        assert_eq!(
            normalize(raw("Ivan.exe", None)).subject.name(),
            "<USER>.exe"
        );
    }

    #[test]
    fn unparsed_paths_are_dropped() {
        for path in ["C:\\a\u{202E}b.exe", r"%FOO%\x.exe", "file:///C:/x.exe"] {
            let p = normalize(raw("x.exe", Some(path)));
            assert_eq!(p.subject.path(), None, "{path}");
            assert!(p.path_dropped, "{path}");
            assert_eq!(p.subject.name(), "x.exe");
        }
    }

    #[test]
    fn path_must_match_process_name_ignoring_case() {
        let ok = normalize(raw("SVCHOST.EXE", Some(r"C:\Windows\System32\svchost.exe")));
        assert_eq!(ok.subject.path(), Some(r"C:\Windows\System32\svchost.exe"));
        assert!(!ok.path_dropped);
        for path in [
            r"C:\Windows\System32\other.exe",
            r"C:\Windows\svchost.exe.bak",
            r"C:\x\a\",
        ] {
            let p = normalize(raw("svchost.exe", Some(path)));
            assert_eq!(p.subject.path(), None, "{path}");
            assert!(p.path_dropped, "{path}");
        }
    }

    #[test]
    fn hostile_name_is_replaced_and_long_name_truncated() {
        for n in ["", "a\u{0}b", "evil\u{202E}exe", "line\nbreak"] {
            assert_eq!(normalize(raw(n, None)).subject.name(), BAD_NAME, "{n:?}");
        }
        let p = normalize(raw(&"я".repeat(1000), None));
        assert_eq!(p.subject.name().chars().count(), 256);
    }

    #[cfg(windows)]
    #[test]
    fn live_smoke() {
        let id = Identity::from_system();
        let list = super::collect(&id).expect("снимок процессов");
        assert!(list.len() > 5);
        let me = std::process::id();
        let mine = list
            .iter()
            .find(|p| p.pid == me)
            .expect("свой процесс в списке");
        assert!(mine.subject.name().to_ascii_lowercase().ends_with(".exe"));
        // Сеанс — тот же, что говорит Windows о своём процессе; пара не меняется, пока процесс жив.
        let session = guardian_ipc::pipe::current_user().unwrap().session;
        assert_eq!(mine.mark.unwrap().session, session);
        assert_eq!(marks().unwrap().get(&me).copied(), mine.mark);
        assert!(mine.mark.unwrap().created > 0);
        // Сеанс виден и у процессов, открыть которые нельзя.
        assert!(list.iter().filter(|p| p.mark.is_some()).count() * 10 > list.len() * 9);
        // Все записи уже прошли Subject::new; повторная проверка + нет сырых профильных путей и имени
        // пользователя (сообщения без значений: журнал CI публичный).
        let user = std::env::var("USERNAME").unwrap().to_lowercase();
        for p in &list {
            p.subject.validate().unwrap();
            let l = p.subject.path().unwrap_or("").to_lowercase();
            assert!(!l.starts_with(r"c:\users\"), "сырой путь профиля");
            assert!(!l.split('\\').any(|s| s == user), "имя пользователя в пути");
        }
    }
}
