//! Сборщик: активные TCP- и UDP-соединения, привязанные к процессам по PID (T-0026). Источник — только таблицы
//! соединений ОС (`GetExtendedTcpTable` / `GetExtendedUdpTable`, класс «владелец — PID»): без перехвата и чтения
//! трафика, без драйверов, без ETW-захвата пакетов, без сети наружу, без повышения привилегий. Содержимое
//! соединений недоступно сборщику по построению.
//!
//! Удалённые адреса — данные о поведении пользователя. Поэтому в `Connection` сырых адресов нет вовсе: удалённый
//! адрес сводится к классу (`Scope`: локальный / частная сеть / публичный) и порту, локальный — к признаку «на всех
//! интерфейсах». Адрес с устройства не уходит и в событие не попадает; в журнал соединения не пишутся.
//!
//! Признак для риск-движка — «необычное соединение» (`analyze`), две простые и объяснимые проверки; это повод
//! «обратить внимание», а не заражение:
//! 1. процесс вне `Program Files`/`Windows` слушает TCP-порт не на loopback (на всех интерфейсах или на конкретном адресе): виден из сети;
//! 2. неподписанный процесс держит исходящее соединение на публичный адрес по нестандартному порту.
//!    Подпись — `signature::inspect`; «не удалось проверить» (`Failed`, в том числе занятый файл и не локальный
//!    диск) считается не слабее «не подписан»; вердикта нет только при таймауте — компонент помечается неполным.
//!
//! Пути процессов — только готовые `ProcessInfo` (нормализатор и обезличивание `process::normalize`, T-0062); сырой
//! путь используется лишь внутри процесса для проверки подписи и никуда не сохраняется.
// data-inventory: DI-020 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, Identity, RawSubject};
use crate::owner::Sessions;
use crate::part::{self, ReportPart};
use crate::process::{Marks, ProcessInfo};
use guardian_shared_types::{
    Component, Error, EventKind, IncompleteReason, SecurityEvent, Severity,
    SUBJECT_LISTENS_ALL_INTERFACES, SUBJECT_UNSIGNED_UNUSUAL_OUTBOUND,
};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv6Addr};

use crate::signature::{FileTrust, HashStatus, SignatureStatus};

/// Порты, на которые исходящее соединение считается обычным (DNS, HTTP(S), NTP, почта, DoT). Остальное — «нестандартный».
// ponytail: короткий список; игры и P2P на высоких портах дают ложные срабатывания только у неподписанных программ.
const STANDARD_PORTS: [u16; 9] = [53, 80, 123, 443, 465, 587, 853, 993, 995];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Proto {
    Tcp,
    Udp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    /// TCP слушает порт.
    Listen,
    /// TCP: соединение установлено или устанавливается (SYN_SENT / ESTABLISHED).
    Active,
    /// Остальные состояния TCP и любые сокеты UDP.
    Other,
}

/// Класс адреса. Сам адрес дальше этого модуля не идёт.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope {
    Loopback,
    /// Частная сеть: RFC 1918, link-local, ULA, CGNAT, multicast, нулевой адрес.
    Private,
    Public,
}

/// Сырая строка таблицы соединений (недоверенная; содержит адреса, живёт только внутри сбора).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawConn {
    pub proto: Proto,
    pub state: State,
    pub local: IpAddr,
    pub local_port: u16,
    pub remote: Option<(IpAddr, u16)>,
    pub pid: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Remote {
    pub scope: Scope,
    pub port: u16,
}

/// Соединение без сырых адресов, привязанное к процессу.
#[derive(Debug, Clone, PartialEq)]
pub struct Connection {
    pub proto: Proto,
    pub state: State,
    pub local_port: u16,
    /// Локальный адрес не loopback (`0.0.0.0`, `::` или конкретный адрес): сокет доступен из сети.
    pub reachable: bool,
    pub remote: Option<Remote>,
    pub pid: u32,
    /// `None` — процесса с таким PID нет в списке (завершился между снимками).
    pub process: Option<ProcessInfo>,
    /// Процесс другого сеанса или неизвестно чей (УГ-13); до [`attribute`] — да.
    pub foreign: bool,
}

pub fn scope(ip: IpAddr) -> Scope {
    match ip {
        IpAddr::V4(a) => {
            let o = a.octets();
            if a.is_loopback() {
                Scope::Loopback
            } else if a.is_private()
                || a.is_link_local()
                || a.is_unspecified()
                || a.is_multicast()
                || a.is_broadcast()
                || (o[0] == 100 && o[1] & 0xC0 == 64)
            {
                Scope::Private
            } else {
                Scope::Public
            }
        }
        IpAddr::V6(a) => match a.to_ipv4_mapped() {
            Some(v4) => scope(IpAddr::V4(v4)),
            None => {
                let s0 = a.segments()[0];
                if a == Ipv6Addr::LOCALHOST {
                    Scope::Loopback
                } else if a.is_unspecified()
                    || s0 & 0xFE00 == 0xFC00
                    || s0 & 0xFFC0 == 0xFE80
                    || s0 & 0xFF00 == 0xFF00
                {
                    Scope::Private
                } else {
                    Scope::Public
                }
            }
        },
    }
}

/// Привязка к процессам по PID и отбрасывание адресов.
pub fn join(raw: Vec<RawConn>, procs: &[ProcessInfo]) -> Vec<Connection> {
    let by_pid: HashMap<u32, &ProcessInfo> = procs.iter().map(|p| (p.pid, p)).collect();
    raw.into_iter()
        .map(|r| Connection {
            proto: r.proto,
            state: r.state,
            local_port: r.local_port,
            reachable: scope(r.local) != Scope::Loopback,
            remote: r.remote.map(|(ip, port)| Remote {
                scope: scope(ip),
                port,
            }),
            pid: r.pid,
            process: by_pid.get(&r.pid).map(|p| (*p).clone()),
            foreign: true,
        })
        .collect()
}

/// Чьи соединения: по сеансу процесса ([`Sessions`]), а не по тому, кто за консолью. `after` — сеансы после чтения
/// таблицы соединений: процесс за это время завершился или PID достался другому — сеанс не определён.
pub fn attribute(
    conns: &mut [Connection],
    procs: &[ProcessInfo],
    after: &Marks,
    console: Option<u32>,
) {
    let before = procs.iter().filter_map(|p| Some(p.mark?.session)).collect();
    let after_all = after.values().map(|m| m.session).collect();
    let sessions = Sessions::new(console, &[before, after_all]);
    for c in conns {
        let mark = c.process.as_ref().and_then(|p| p.mark);
        let same = mark.filter(|m| after.get(&c.pid) == Some(m));
        c.foreign = sessions.is_foreign(same.map(|m| m.session));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Label {
    ListensAllInterfaces,
    UnsignedUnusualOutbound,
}

impl Label {
    fn subject(self) -> &'static str {
        match self {
            Label::ListensAllInterfaces => SUBJECT_LISTENS_ALL_INTERFACES,
            Label::UnsignedUnusualOutbound => SUBJECT_UNSIGNED_UNUSUAL_OUTBOUND,
        }
    }
    fn severity(self) -> Severity {
        match self {
            Label::ListensAllInterfaces => Severity::Low,
            Label::UnsignedUnusualOutbound => Severity::Medium,
        }
    }
}

/// Необычное соединение. Адресов нет: порт и класс адреса — в `key`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unusual {
    pub label: Label,
    /// Обезличенный путь процесса (для события); `None` — путь отброшен нормализатором.
    pub path: Option<String>,
    /// Стабильный ключ «то же самое необычное соединение» между снимками: метка, путь, порт, класс адреса.
    pub key: String,
    /// Соединение другого сеанса или неизвестно чьё ([`Connection::foreign`]).
    pub foreign: bool,
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Analysis {
    pub unusual: Vec<Unusual>,
    /// Не у всех кандидатов подпись удалось проверить (нет прав на путь процесса или таймаут проверки подписи): «чисто» утверждать нельзя.
    pub unverified: bool,
}

/// Подкаталоги `Windows`, куда по умолчанию могут писать обычные пользователи или службы без прав администратора:
/// файл оттуда доверенным не считается. Список неполный (права могут быть изменены), проверка прав записи по DACL —
/// отдельная задача.
// ponytail: чёрный список известных каталогов; точнее — читать DACL каталога и всех его родителей.
const WRITABLE_UNDER_WINDOWS: [&str; 10] = [
    r"\windows\temp\",
    r"\windows\tasks\",
    r"\windows\tracing\",
    r"\windows\registration\crmlog\",
    r"\windows\debug\wia\",
    r"\windows\system32\tasks\",
    r"\windows\system32\spool\drivers\color\",
    r"\windows\system32\microsoft\crypto\rsa\machinekeys\",
    r"\windows\system32\catroot2\",
    r"\windows\syswow64\tasks\",
];

/// Каталоги, куда обычный пользователь без прав администратора писать не может (`Program Files`, `Windows` за
/// вычетом известных записываемых подкаталогов). Путь уже нормализован: `..`, переменные и регистр разобраны.
fn in_trusted_dir(path: &str, system_drive: char) -> bool {
    let p = path.to_lowercase();
    let sd = system_drive.to_ascii_lowercase();
    if WRITABLE_UNDER_WINDOWS
        .iter()
        .any(|d| p.starts_with(&format!("{sd}:{d}")))
    {
        return false;
    }
    [r"\program files\", r"\program files (x86)\", r"\windows\"]
        .iter()
        .any(|d| {
            p.strip_prefix(&format!("{sd}:{d}"))
                .is_some_and(|rest| !rest.is_empty())
        })
}

/// Вердикт по подписи: `Some(true)` — не доверяем, `Some(false)` — подписан, `None` — проверить не удалось.
/// `Failed` не слабее «не подписан»: для образа уже запущенного процесса «занят», «недоступен» и «не локальный том»
/// (запуск с сетевой папки или флешки, exe без общего доступа на чтение) создаёт сам автор программы, поэтому они
/// вердикта не снимают. Без вердикта (`None`) — только таймаут.
pub fn untrusted(t: &FileTrust) -> Option<bool> {
    match t.signature {
        SignatureStatus::Signed => Some(false),
        SignatureStatus::Unsigned | SignatureStatus::Invalid => Some(true),
        SignatureStatus::Failed => match t.hash {
            HashStatus::TimedOut => None,
            HashStatus::Ok
            | HashStatus::TooLarge
            | HashStatus::NotFixedDrive
            | HashStatus::Failed => Some(true),
        },
    }
}

/// Не больше событий от модуля сети за проверку (схема отчёта — до 1000 событий на все модули).
const MAX_UNUSUAL: usize = 100;

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Находит необычные соединения. `trust(соединение)` — проверка подписи процесса; вызывается не чаще раза на PID и
/// только для кандидатов (исходящее на публичный адрес по нестандартному порту).
///
/// Кандидат, о котором судить нельзя (процесса нет в списке, путь не прочитан), даёт `unverified`, а не молчаливый
/// пропуск: «чисто» там, где не смотрели, утверждать нельзя.
// ponytail: подпись относится к файлу по пути на момент проверки; подмену образа уже запущенного процесса
// (hollowing, замена файла после запуска) этот признак не ловит. Сверка с образом в памяти — отдельная задача.
pub fn analyze(
    conns: &[Connection],
    system_drive: char,
    trust: impl FnMut(&Connection) -> Option<bool>,
) -> Analysis {
    cap(analyze_uncapped(conns, system_drive, trust))
}

/// `analyze` без предела событий (для отсева уже известных до обрезки, см. `fresh`).
fn analyze_uncapped(
    conns: &[Connection],
    system_drive: char,
    mut trust: impl FnMut(&Connection) -> Option<bool>,
) -> Analysis {
    // Слушающие порты — по паре (PID, порт): входящим считается только соединение на порт, который слушает тот же
    // процесс; чужой слушатель на том же номере порта исходящее соединение не прячет.
    let listening: HashSet<(u32, u16)> = conns
        .iter()
        .filter(|c| c.proto == Proto::Tcp && c.state == State::Listen && c.reachable)
        .map(|c| (c.pid, c.local_port))
        .collect();
    let mut out = Analysis::default();
    let mut seen = HashSet::new();
    let mut verdicts: HashMap<u32, Option<bool>> = HashMap::new();
    for c in conns.iter().filter(|c| c.pid > 4) {
        let listener = c.proto == Proto::Tcp && c.state == State::Listen && c.reachable;
        let outbound = match (c.proto, c.state, c.remote) {
            (Proto::Tcp, State::Active, Some(r))
                if r.scope == Scope::Public
                    && !STANDARD_PORTS.contains(&r.port)
                    && !listening.contains(&(c.pid, c.local_port)) =>
            {
                Some(r)
            }
            _ => None,
        };
        if !listener && outbound.is_none() {
            continue;
        }
        let Some(p) = &c.process else {
            out.unverified = true;
            continue;
        };
        let path = p.subject.path();
        // Путь не прочитан (нет прав) — судить нельзя. Отброшенный нормализатором путь — «нестандартный или скрыт»
        // (имя файла выбирает автор программы): слушатель и исходящее соединение считаются подозрительными.
        if path.is_none() && !p.path_dropped {
            out.unverified = true;
            continue;
        }
        let label = if listener {
            if path.is_some_and(|p| in_trusted_dir(p, system_drive)) {
                continue;
            }
            Label::ListensAllInterfaces
        } else {
            outbound.expect("кандидат: слушатель или исходящее");
            // Подпись скрытого пути не проверить: не подтверждена — то же, что «не подписан».
            let verdict = if path.is_none() {
                Some(true)
            } else {
                *verdicts.entry(c.pid).or_insert_with(|| trust(c))
            };
            match verdict {
                Some(true) => Label::UnsignedUnusualOutbound,
                Some(false) => continue,
                None => {
                    out.unverified = true;
                    continue;
                }
            }
        };
        // Один процесс и один признак — одно событие, сколько бы портов и соединений ни было (иначе программа
        // раздует отчёт сверх схемы). Процессы с отброшенным путём различаются по PID.
        let who = path.map_or_else(|| format!("<pid:{}>", c.pid), str::to_lowercase);
        // Та же программа в двух сеансах — два события: своё и чужое.
        let key = format!("{label:?}|{who}{}", if c.foreign { "|foreign" } else { "" });
        if seen.insert(key.clone()) {
            out.unusual.push(Unusual {
                label,
                path: path.map(str::to_owned),
                key,
                foreign: c.foreign,
            });
        }
    }
    out
}

/// Верхний предел событий модуля: серьёзные признаки не вытесняются менее серьёзными, свои — чужими; при обрезке —
/// «неполно».
fn cap(mut a: Analysis) -> Analysis {
    if a.unusual.len() > MAX_UNUSUAL {
        a.unusual
            .sort_by_key(|u| (u.foreign, std::cmp::Reverse(rank(u.label.severity()))));
        a.unusual.truncate(MAX_UNUSUAL);
        a.unverified = true;
    }
    a
}

/// Общий бюджет времени на проверку подписей за один проход. Вердикт один на полный путь файла: сотни процессов из
/// одного exe проверяются один раз. Бюджет исчерпан — остальные пути дают `None` («неполно»), найденное сохраняется;
/// своими многочисленными копиями программа может вытеснить другие проверки, но это видно как «неполно», не «чисто».
// ponytail: 30 с — запас на сотни обычных файлов (десятки мс каждый) и потолок для службы; один тяжёлый файл
// (чтение/хеш до 15 с) не растягивает проход бесконечно. Точнее — подбор по замерам на реальных машинах.
pub const SIGNATURE_BUDGET: std::time::Duration = std::time::Duration::from_secs(30);

pub struct SignatureBudget {
    limit: std::time::Duration,
    verdicts: HashMap<String, Option<bool>>,
}

impl SignatureBudget {
    pub fn new(limit: std::time::Duration) -> Self {
        Self {
            limit,
            verdicts: HashMap::new(),
        }
    }

    /// `elapsed` — время с начала прохода (часы передаются параметром); `check` вызывается не более раза на путь.
    pub fn verdict(
        &mut self,
        path: &str,
        elapsed: impl Fn() -> std::time::Duration,
        check: impl FnOnce() -> Option<bool>,
    ) -> Option<bool> {
        let key = path.to_owned();
        if let Some(v) = self.verdicts.get(&key) {
            return *v;
        }
        if elapsed() >= self.limit {
            return None; // не кешируем: уже проверенное по другим путям не теряется, а этот путь — «неполно»
        }
        let v = check();
        self.verdicts.insert(key, v);
        v
    }
}

/// Оставляет только «новые» необычные соединения: которых не было в `seen` (ключи прошлых снимков). Сначала
/// отсеиваются известные, потом применяется предел: при постоянном переполнении новая программа не теряется. В `seen`
/// дописываются только показанные ключи. Первый снимок — без базы: сообщается всё найденное, чтобы уже существующее
/// не скрывалось.
// ponytail: база только в памяти службы; после перезапуска всё необычное снова «новое». Хранить — вместе со снимками (F004).
pub fn fresh(seen: &mut HashSet<String>, found: Analysis) -> Analysis {
    let new = Analysis {
        unusual: found
            .unusual
            .into_iter()
            .filter(|u| !seen.contains(&u.key))
            .collect(),
        unverified: found.unverified,
    };
    let shown = cap(new);
    seen.extend(shown.unusual.iter().map(|u| u.key.clone()));
    shown
}

impl Analysis {
    /// События схемы: kind `unusual_connection`, subject — наша метка (+ обезличенный путь процесса).
    pub fn to_events(
        &self,
        now: &str,
        id: &Identity,
        mut new_id: impl FnMut() -> String,
    ) -> Result<Vec<SecurityEvent>, Error> {
        self.unusual
            .iter()
            .map(|u| u.to_event(now, id, new_id()))
            .collect()
    }
}

impl Unusual {
    fn to_event(&self, now: &str, id: &Identity, event_id: String) -> Result<SecurityEvent, Error> {
        anonymize::event(
            event_id,
            now.to_owned(),
            EventKind::UnusualConnection,
            Component::Network,
            self.label.severity(),
            Some(RawSubject {
                name: self.label.subject().to_owned(),
                publisher: None,
                path: self.path.clone(),
            }),
            id,
        )
    }
}

/// Результат сбора → вклад в отчёт. `Err` — `check_failed`, компонент не «проверен». `processes_incomplete` —
/// пути процессов видны не у большинства (`process::is_incomplete`, например под LocalService): тогда «чисто» по
/// путям утверждать нельзя — компонент «неполный», а не «проверен».
pub fn report_part<E>(
    result: Result<Analysis, E>,
    processes_incomplete: bool,
    now: &str,
    id: &Identity,
    mut new_id: impl FnMut() -> String,
) -> Result<ReportPart, Error> {
    match result {
        Err(_) => part::failed(Component::Network, now, new_id()),
        Ok(a) => {
            let (mut events, mut foreign) = (vec![], vec![]);
            for u in &a.unusual {
                let e = u.to_event(now, id, new_id())?;
                if u.foreign {
                    foreign.push(e.event_id().to_owned());
                }
                events.push(e);
            }
            Ok(ReportPart {
                foreign,
                events,
                checked: Some(Component::Network),
                incomplete: (processes_incomplete || a.unverified)
                    .then_some((Component::Network, IncompleteReason::SourceUnread))
                    .into_iter()
                    .collect(),
            })
        }
    }
}

#[cfg(windows)]
pub use win::{collect, scan};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::anonymize::normalize_path;
    use crate::process;
    use crate::signature::{inspect, TrustCache};
    use std::io;
    use std::path::Path;
    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
        MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
    };
    use windows_sys::Win32::Networking::WinSock::{AF_INET, AF_INET6};

    const NO_ERROR: u32 = 0;
    const ERROR_INSUFFICIENT_BUFFER: u32 = 122;
    const MIB_TCP_STATE_LISTEN: u32 = 2;
    const MIB_TCP_STATE_SYN_SENT: u32 = 3;
    const MIB_TCP_STATE_ESTAB: u32 = 5;

    /// Таблица целиком: размер запрашивается, буфер растёт, пока таблица меняется между вызовами.
    /// `u32`-буфер — выравнивание строк таблицы (все поля — `u32`/байты).
    fn table(call: impl Fn(*mut core::ffi::c_void, *mut u32) -> u32) -> io::Result<Vec<u32>> {
        let mut size = 0u32;
        let mut buf: Vec<u32> = Vec::new();
        for _ in 0..8 {
            let rc = call(buf.as_mut_ptr().cast(), &mut size);
            match rc {
                NO_ERROR => return Ok(buf),
                ERROR_INSUFFICIENT_BUFFER => buf = vec![0; (size as usize).div_ceil(4) + 64],
                e => return Err(io::Error::from_raw_os_error(e as i32)),
            }
        }
        Err(io::Error::other("таблица соединений постоянно растёт"))
    }

    /// Строки таблицы `{ dwNumEntries; row[] }` с проверкой границ буфера.
    fn rows<R: Copy>(buf: &[u32]) -> Vec<R> {
        let n = buf.first().copied().unwrap_or(0) as usize;
        let size = std::mem::size_of::<R>();
        if 4usize.saturating_add(n.saturating_mul(size)) > buf.len() * 4 {
            return Vec::new();
        }
        let base = buf.as_ptr().cast::<u8>();
        (0..n)
            // SAFETY: граница проверена выше; строки лежат подряд после счётчика, читаем без требований к выравниванию.
            .map(|i| unsafe { base.add(4 + i * size).cast::<R>().read_unaligned() })
            .collect()
    }

    fn port(dw: u32) -> u16 {
        u16::from_be((dw & 0xFFFF) as u16)
    }

    fn tcp_state(s: u32) -> State {
        match s {
            MIB_TCP_STATE_LISTEN => State::Listen,
            MIB_TCP_STATE_SYN_SENT | MIB_TCP_STATE_ESTAB => State::Active,
            _ => State::Other,
        }
    }

    fn v4(a: u32) -> IpAddr {
        IpAddr::V4(std::net::Ipv4Addr::from(a.to_ne_bytes()))
    }

    /// Все TCP/UDP-соединения (IPv4 и IPv6) с PID владельца. Сырые адреса — только в возвращаемом значении.
    fn raw_table() -> io::Result<Vec<RawConn>> {
        let mut out = Vec::new();
        for af in [AF_INET as u32, AF_INET6 as u32] {
            let t = table(|p, s| unsafe {
                // SAFETY: p — буфер размером *s байт (или null при запросе размера), s валиден.
                GetExtendedTcpTable(p, s, 0, af, TCP_TABLE_OWNER_PID_ALL, 0)
            })?;
            let u = table(|p, s| unsafe {
                // SAFETY: как выше.
                GetExtendedUdpTable(p, s, 0, af, UDP_TABLE_OWNER_PID, 0)
            })?;
            if af == AF_INET as u32 {
                for r in rows::<MIB_TCPROW_OWNER_PID>(&t) {
                    let listen = r.dwState == MIB_TCP_STATE_LISTEN;
                    out.push(RawConn {
                        proto: Proto::Tcp,
                        state: tcp_state(r.dwState),
                        local: v4(r.dwLocalAddr),
                        local_port: port(r.dwLocalPort),
                        remote: (!listen).then(|| (v4(r.dwRemoteAddr), port(r.dwRemotePort))),
                        pid: r.dwOwningPid,
                    });
                }
                for r in rows::<MIB_UDPROW_OWNER_PID>(&u) {
                    out.push(RawConn {
                        proto: Proto::Udp,
                        state: State::Other,
                        local: v4(r.dwLocalAddr),
                        local_port: port(r.dwLocalPort),
                        remote: None,
                        pid: r.dwOwningPid,
                    });
                }
            } else {
                for r in rows::<MIB_TCP6ROW_OWNER_PID>(&t) {
                    let listen = r.dwState == MIB_TCP_STATE_LISTEN;
                    out.push(RawConn {
                        proto: Proto::Tcp,
                        state: tcp_state(r.dwState),
                        local: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                        local_port: port(r.dwLocalPort),
                        remote: (!listen).then(|| {
                            (
                                IpAddr::V6(Ipv6Addr::from(r.ucRemoteAddr)),
                                port(r.dwRemotePort),
                            )
                        }),
                        pid: r.dwOwningPid,
                    });
                }
                for r in rows::<MIB_UDP6ROW_OWNER_PID>(&u) {
                    out.push(RawConn {
                        proto: Proto::Udp,
                        state: State::Other,
                        local: IpAddr::V6(Ipv6Addr::from(r.ucLocalAddr)),
                        local_port: port(r.dwLocalPort),
                        remote: None,
                        pid: r.dwOwningPid,
                    });
                }
            }
        }
        Ok(out)
    }

    /// Снимок соединений, привязанный к списку процессов и к сеансам. `console` — сеанс пользователя за консолью.
    pub fn collect(procs: &[ProcessInfo], console: Option<u32>) -> io::Result<Vec<Connection>> {
        let mut conns = join(raw_table()?, procs);
        attribute(
            &mut conns,
            procs,
            &process::marks().unwrap_or_default(),
            console,
        );
        Ok(conns)
    }

    /// Снимок → необычные соединения (подпись — `signature::inspect`), оставляя только новые относительно `seen`.
    pub fn scan(
        procs: &[ProcessInfo],
        seen: &mut HashSet<String>,
        console: Option<u32>,
    ) -> io::Result<Analysis> {
        let conns = collect(procs, console)?;
        let mut cache = TrustCache::default();
        let id = Identity::from_system();
        let started = std::time::Instant::now();
        let mut budget = SignatureBudget::new(SIGNATURE_BUDGET);
        let found = analyze_uncapped(&conns, id.system_drive, |c| {
            let known = c.process.as_ref()?.subject.path()?;
            // Сырой путь — заново и только для проверки; нормализованный полный путь обязан совпасть с путём из
            // снимка процессов (PID мог смениться между снимком и запросом).
            let raw = process::image_path(c.pid).filter(|p| {
                let long = crate::long_path::expand(p, id.system_drive);
                normalize_path(&long, &id).as_deref() == Some(known)
            })?;
            // Ключ — сырой путь, который реально проверяется (только в памяти): нормализованный путь у разных
            // профилей пользователей совпадает и дал бы чужой вердикт.
            budget.verdict(
                &raw,
                || started.elapsed(),
                || untrusted(&inspect(Path::new(&raw), &mut cache)),
            )
        });
        Ok(fresh(seen, found))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{normalize, RawProcess};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn proc(pid: u32, name: &str, path: Option<&str>) -> ProcessInfo {
        normalize(
            RawProcess {
                pid,
                parent_pid: 1,
                name: name.into(),
                image_path: path.map(Into::into),
            },
            &Identity::default(),
        )
    }

    fn raw(
        proto: Proto,
        state: State,
        local: &str,
        lport: u16,
        remote: Option<(&str, u16)>,
        pid: u32,
    ) -> RawConn {
        RawConn {
            proto,
            state,
            local: ip(local),
            local_port: lport,
            remote: remote.map(|(a, p)| (ip(a), p)),
            pid,
        }
    }

    const APP: &str = r"C:\Users\Ivan\Downloads\app.exe";
    const OK_EXE: &str = r"C:\Program Files\Acme\acme.exe";

    fn procs() -> Vec<ProcessInfo> {
        vec![
            proc(100, "app.exe", Some(APP)),
            proc(200, "acme.exe", Some(OK_EXE)),
            proc(300, "svchost.exe", Some(r"C:\Windows\System32\svchost.exe")),
            proc(400, "tmp.exe", Some(r"C:\Windows\Temp\tmp.exe")),
            proc(500, "hidden.exe", None),
        ]
    }

    fn run(raws: Vec<RawConn>, trust: Option<bool>) -> Analysis {
        analyze(&join(raws, &procs()), 'C', |_| trust)
    }

    fn labels(a: &Analysis) -> Vec<Label> {
        a.unusual.iter().map(|u| u.label).collect()
    }

    #[test]
    fn scope_classifies_without_keeping_the_address() {
        for (a, want) in [
            ("127.0.0.1", Scope::Loopback),
            ("::1", Scope::Loopback),
            ("10.1.2.3", Scope::Private),
            ("192.168.0.5", Scope::Private),
            ("172.16.0.1", Scope::Private),
            ("169.254.1.1", Scope::Private),
            ("100.64.0.1", Scope::Private),
            ("fe80::1", Scope::Private),
            ("fd12::1", Scope::Private),
            ("::ffff:192.168.1.1", Scope::Private),
            ("::ffff:8.8.8.8", Scope::Public),
            ("8.8.8.8", Scope::Public),
            ("172.32.0.1", Scope::Public),
            ("2001:4860:4860::8888", Scope::Public),
        ] {
            assert_eq!(scope(ip(a)), want, "{a}");
        }
    }

    #[test]
    fn connection_holds_no_raw_addresses() {
        let c = join(
            vec![raw(
                Proto::Tcp,
                State::Active,
                "192.168.77.5",
                50000,
                Some(("203.0.113.9", 4444)),
                100,
            )],
            &procs(),
        );
        let dump = format!("{c:?}");
        assert!(
            !dump.contains("203.0.113") && !dump.contains("192.168"),
            "{dump}"
        );
        assert_eq!(
            c[0].remote,
            Some(Remote {
                scope: Scope::Public,
                port: 4444
            })
        );
        assert!(c[0].reachable); // локальный адрес 192.168.0.2 — не loopback (важно только для слушателей)
        assert_eq!(c[0].process.as_ref().unwrap().subject.name(), "app.exe");
    }

    #[test]
    fn unknown_pid_has_no_process() {
        let c = join(
            vec![raw(Proto::Udp, State::Other, "0.0.0.0", 5353, None, 999)],
            &procs(),
        );
        assert!(c[0].process.is_none() && c[0].reachable);
    }

    #[test]
    fn listening_on_all_interfaces_outside_trusted_dirs_is_unusual() {
        let a = run(
            vec![
                raw(Proto::Tcp, State::Listen, "0.0.0.0", 8000, None, 100), // профиль пользователя
                raw(Proto::Tcp, State::Listen, "::", 8000, None, 100), // тот же порт по IPv6 — одна запись
                raw(Proto::Tcp, State::Listen, "0.0.0.0", 9000, None, 400), // Windows\Temp
                raw(Proto::Tcp, State::Listen, "0.0.0.0", 9001, None, 200), // Program Files
                raw(Proto::Tcp, State::Listen, "0.0.0.0", 135, None, 300), // Windows
                raw(Proto::Tcp, State::Listen, "127.0.0.1", 8001, None, 100), // только локально
                raw(Proto::Udp, State::Other, "0.0.0.0", 5353, None, 100), // UDP не слушатель в этом смысле
                raw(Proto::Tcp, State::Listen, "0.0.0.0", 445, None, 4),   // System
            ],
            None,
        );
        assert_eq!(labels(&a), [Label::ListensAllInterfaces; 2]);
        assert_eq!(
            a.unusual[0].path.as_deref(),
            Some(r"%USERPROFILE%\Downloads\app.exe")
        );
        assert!(!a.unverified);
    }

    /// Слушатель на конкретном сетевом адресе доступен из сети так же, как на `0.0.0.0`; loopback (в том числе
    /// IPv4-mapped) — нет.
    #[test]
    fn listener_on_specific_address_counts_except_loopback() {
        for (addr, want) in [
            ("192.168.1.5", true),
            ("203.0.113.5", true),
            ("fe80::1", true),
            ("127.0.0.1", false),
            ("127.5.5.5", false),
            ("::1", false),
            ("::ffff:127.0.0.1", false),
            ("::ffff:192.168.1.5", true),
        ] {
            let a = run(
                vec![raw(Proto::Tcp, State::Listen, addr, 8000, None, 100)],
                None,
            );
            assert_eq!(labels(&a).len(), usize::from(want), "{addr}");
        }
    }

    #[test]
    fn candidate_without_process_or_path_is_unverified_not_clean() {
        // Слушатель с непрочитанным путём и слушатель процесса, которого нет в списке, — «не проверено».
        for pid in [500, 999] {
            let a = run(
                vec![raw(Proto::Tcp, State::Listen, "0.0.0.0", 9002, None, pid)],
                None,
            );
            assert!(a.unusual.is_empty() && a.unverified, "{pid}");
        }
        // Не кандидат (loopback) — вопросов нет.
        let a = run(
            vec![raw(Proto::Tcp, State::Listen, "127.0.0.1", 9002, None, 500)],
            None,
        );
        assert!(!a.unverified);
    }

    #[test]
    fn foreign_listener_on_same_port_number_does_not_hide_outbound() {
        let a = run(
            vec![
                raw(Proto::Tcp, State::Listen, "127.0.0.1", 50000, None, 200),
                out(("203.0.113.9", 4444), 50000, 100),
            ],
            Some(true),
        );
        assert_eq!(labels(&a), [Label::UnsignedUnusualOutbound]);
    }

    /// Невидимый символ в имени exe (путь отброшен нормализатором) не уводит исходящее соединение от NET-002,
    /// а путь, не прочитанный из-за прав, по-прежнему даёт только «неполно».
    #[test]
    fn dropped_path_outbound_is_unsigned_but_unread_path_is_unverified() {
        let hidden = [proc(600, "x.exe", Some("file:///C:/x.exe"))];
        assert!(hidden[0].path_dropped);
        let c = join(vec![out(("203.0.113.9", 4444), 50000, 600)], &hidden);
        let mut calls = 0;
        let a = analyze(&c, 'C', |_| {
            calls += 1;
            Some(false)
        });
        assert_eq!(labels(&a), [Label::UnsignedUnusualOutbound]);
        assert!(!a.unverified);
        assert_eq!(calls, 0, "подпись скрытого пути не проверяется");

        let unread = [proc(700, "a.exe", None)];
        assert!(!unread[0].path_dropped);
        let c = join(vec![out(("203.0.113.9", 4444), 50000, 700)], &unread);
        let a = analyze(&c, 'C', |_| Some(true));
        assert!(a.unusual.is_empty() && a.unverified);
    }

    #[test]
    fn dropped_path_counts_as_outside_trusted_dirs() {
        let p = [proc(600, "x.exe", Some("file:///C:/x.exe"))];
        assert!(p[0].path_dropped);
        let c = join(
            vec![raw(Proto::Tcp, State::Listen, "0.0.0.0", 1, None, 600)],
            &p,
        );
        assert_eq!(
            labels(&analyze(&c, 'C', |_| None)),
            [Label::ListensAllInterfaces]
        );
    }

    #[test]
    fn trusted_dir_check_is_strict() {
        for (p, want) in [
            (r"C:\Program Files\A\a.exe", true),
            (r"c:\program files (x86)\a\a.exe", true),
            (r"C:\Windows\System32\a.exe", true),
            (r"C:\Windows\Temp\a.exe", false),
            (r"C:\Windows\Tasks\a.exe", false),
            (r"c:\windows\system32\spool\drivers\color\a.exe", false),
            (r"C:\Program Files\", false),
            (r"C:\Program Files Evil\a.exe", false),
            (r"D:\Program Files\a.exe", false),
            (r"%USERPROFILE%\Program Files\a.exe", false),
            (r"C:\ProgramData\a.exe", false),
        ] {
            assert_eq!(in_trusted_dir(p, 'C'), want, "{p}");
        }
    }

    fn out(remote: (&str, u16), lport: u16, pid: u32) -> RawConn {
        raw(
            Proto::Tcp,
            State::Active,
            "192.168.0.2",
            lport,
            Some(remote),
            pid,
        )
    }

    #[test]
    fn unsigned_outbound_to_public_nonstandard_port_is_unusual() {
        let a = run(vec![out(("203.0.113.9", 4444), 50000, 100)], Some(true));
        assert_eq!(labels(&a), [Label::UnsignedUnusualOutbound]);
        assert!(!a.unverified);
        // Подписан — не необычно.
        assert!(
            run(vec![out(("203.0.113.9", 4444), 50000, 100)], Some(false))
                .unusual
                .is_empty()
        );
    }

    #[test]
    fn ordinary_outbound_is_not_unusual_and_signature_is_not_even_checked() {
        for c in [
            out(("203.0.113.9", 443), 50000, 200),  // стандартный порт
            out(("192.168.0.9", 4444), 50000, 200), // частная сеть
            out(("127.0.0.1", 4444), 50000, 200),   // loopback
            out(("203.0.113.9", 51000), 8000, 200), // входящее на наш слушающий порт 8000
        ] {
            // Слушатель — на всех интерфейсах у программы из Program Files (сама не признак).
            let mut listening = vec![raw(Proto::Tcp, State::Listen, "0.0.0.0", 8000, None, 200)];
            listening.push(c);
            let a = analyze(&join(listening, &procs()), 'C', |_| {
                panic!("проверка подписи не нужна")
            });
            assert!(a.unusual.is_empty() && !a.unverified);
        }
    }

    /// Слушатель на loopback не прячет исходящее соединение с того же порта.
    #[test]
    fn loopback_listener_does_not_hide_outbound_from_same_port() {
        let a = run(
            vec![
                raw(Proto::Tcp, State::Listen, "127.0.0.1", 8000, None, 100),
                out(("203.0.113.9", 4444), 8000, 100),
            ],
            Some(true),
        );
        assert_eq!(labels(&a), [Label::UnsignedUnusualOutbound]);
    }

    #[test]
    fn signature_budget_one_verdict_per_path_and_exhaustion_is_unverified() {
        use std::cell::Cell;
        use std::time::Duration;
        let clock = Cell::new(0u64);
        let calls = Cell::new(0u32);
        let mut b = SignatureBudget::new(Duration::from_secs(10));
        let verdict = |b: &mut SignatureBudget, path: &str| {
            b.verdict(
                path,
                || Duration::from_secs(clock.get()),
                || {
                    calls.set(calls.get() + 1);
                    clock.set(clock.get() + 4);
                    Some(true)
                },
            )
        };
        assert_eq!(verdict(&mut b, r"C:\a\x.exe"), Some(true));
        assert_eq!(verdict(&mut b, r"C:\a\x.exe"), Some(true)); // тот же путь — из кеша, времени не тратит
        assert_eq!(verdict(&mut b, r"C:\b\y.exe"), Some(true));
        assert_eq!(verdict(&mut b, r"C:\c\z.exe"), Some(true)); // 8 с < 10 с — ещё в бюджете
        assert_eq!(verdict(&mut b, r"C:\d\w.exe"), None); // 12 с: бюджет исчерпан
        assert_eq!(verdict(&mut b, r"C:\a\x.exe"), Some(true)); // найденное сохраняется
        assert_eq!(calls.get(), 3);
        // В analyze отсутствие вердикта даёт «неполно», а не «чисто».
        let a = run(vec![out(("203.0.113.9", 4444), 50000, 100)], None);
        assert!(a.unusual.is_empty() && a.unverified);
    }

    /// Пути разных профилей обезличиваются одинаково, но проверяются раздельно: вердикт — по сырому пути.
    #[test]
    fn budget_verdicts_are_per_raw_path_even_if_anonymized_alike() {
        use std::time::Duration;
        let id = Identity {
            users: vec!["A".into(), "B".into()],
            ..Identity::default()
        };
        let (a, b) = (r"C:\Users\A\x.exe", r"C:\Users\B\x.exe");
        assert_eq!(
            crate::anonymize::normalize_path(a, &id),
            crate::anonymize::normalize_path(b, &id)
        );
        let mut budget = SignatureBudget::new(Duration::from_secs(10));
        let zero = || Duration::ZERO;
        assert_eq!(budget.verdict(a, zero, || Some(false)), Some(false)); // подписан
        assert_eq!(budget.verdict(b, zero, || Some(true)), Some(true)); // неподписан — не унаследовал «доверяем»
    }

    /// Два файла с одним обезличенным путём — одно событие, но неподписанный не теряется из-за подписанного.
    #[test]
    fn unsigned_is_not_lost_behind_signed_with_same_anonymized_path() {
        let same = r"C:\Users\Ivan\Downloads\x.exe";
        let ps = [
            proc(100, "x.exe", Some(same)),
            proc(101, "x.exe", Some(same)),
        ];
        for order in [[100, 101], [101, 100]] {
            let c = join(
                order
                    .iter()
                    .map(|&pid| out(("203.0.113.9", 4444), 50000 + pid as u16, pid))
                    .collect(),
                &ps,
            );
            let a = analyze(&c, 'C', |c| Some(c.pid == 101));
            assert_eq!(labels(&a), [Label::UnsignedUnusualOutbound], "{order:?}");
        }
    }

    /// 100 известных и одна новая: новая не теряется из-за предела.
    #[test]
    fn new_unusual_is_not_lost_behind_known_ones_at_the_cap() {
        let mut ps = Vec::new();
        let mut raws = Vec::new();
        for i in 1..=101u32 {
            ps.push(proc(
                1000 + i,
                "p.exe",
                Some(&format!(r"C:\Users\Ivan\Downloads\p{i}.exe")),
            ));
            raws.push(raw(
                Proto::Tcp,
                State::Listen,
                "0.0.0.0",
                3000,
                None,
                1000 + i,
            ));
        }
        let all = analyze_uncapped(&join(raws, &ps), 'C', |_| None);
        assert_eq!(all.unusual.len(), 101);
        let mut seen: HashSet<String> = all.unusual[..100].iter().map(|u| u.key.clone()).collect();
        let shown = fresh(&mut seen, all);
        assert_eq!(shown.unusual.len(), 1);
        assert!(!shown.unverified);
    }

    #[test]
    fn unverifiable_signature_is_unverified_not_clean() {
        // Подпись проверить не удалось: нет вердикта — не «подписан» и не находка, а «неполно».
        let a = run(vec![out(("203.0.113.9", 4444), 50000, 100)], None);
        assert!(a.unusual.is_empty() && a.unverified);
        // Путь не виден — проверять нечего, тоже «неполно».
        let a = run(vec![out(("203.0.113.9", 4444), 50000, 500)], Some(false));
        assert!(a.unusual.is_empty() && a.unverified);
    }

    #[test]
    fn signature_check_runs_once_per_pid() {
        let mut calls = 0;
        let c = join(
            vec![
                out(("203.0.113.9", 4444), 50000, 100),
                out(("203.0.113.9", 4445), 50001, 100),
            ],
            &procs(),
        );
        let a = analyze(&c, 'C', |_| {
            calls += 1;
            Some(true)
        });
        assert_eq!(calls, 1);
        assert_eq!(a.unusual.len(), 1); // разные порты одного процесса — одно событие
    }

    fn trust(sig: SignatureStatus, hash: HashStatus) -> FileTrust {
        FileTrust {
            sha256: None,
            hash,
            signature: sig,
            publisher: Some("Acme".into()),
            catalog_signed: false,
            revocation: crate::signature::Revocation::NotApplicable,
        }
    }

    /// Правило DI-007: `Failed` не слабее «не подписан»; вердикта нет только при таймауте. «Занят/недоступен»
    /// (`Failed`) и не локальный том (`NotFixedDrive`) для запущенного процесса создаёт сам атакующий.
    #[test]
    fn failed_signature_is_not_weaker_than_unsigned_except_for_environmental_causes() {
        use HashStatus::*;
        assert_eq!(untrusted(&trust(SignatureStatus::Unsigned, Ok)), Some(true));
        assert_eq!(untrusted(&trust(SignatureStatus::Invalid, Ok)), Some(true));
        assert_eq!(untrusted(&trust(SignatureStatus::Signed, Ok)), Some(false));
        for hash in [Ok, TooLarge, NotFixedDrive, Failed] {
            assert_eq!(
                untrusted(&trust(SignatureStatus::Failed, hash)),
                Some(true),
                "{hash:?}"
            );
        }
        assert_eq!(untrusted(&trust(SignatureStatus::Failed, TimedOut)), None);
    }

    #[test]
    fn only_new_unusual_connections_are_reported() {
        let mk = || {
            run(
                vec![raw(Proto::Tcp, State::Listen, "0.0.0.0", 8000, None, 100)],
                None,
            )
        };
        let mut seen = HashSet::new();
        assert_eq!(fresh(&mut seen, mk()).unusual.len(), 1);
        assert!(fresh(&mut seen, mk()).unusual.is_empty());
        // Другой признак того же процесса — новое событие; другой порт того же признака — нет.
        let other = run(vec![out(("203.0.113.9", 4444), 50000, 100)], Some(true));
        assert_eq!(fresh(&mut seen, other).unusual.len(), 1);
        // «Не проверено» не теряется при фильтрации.
        let a = Analysis {
            unusual: vec![],
            unverified: true,
        };
        assert!(fresh(&mut seen, a).unverified);
    }

    const NOW: &str = "2026-12-21T10:00:00Z";

    fn ids() -> impl FnMut() -> String {
        let mut n = 0u32;
        move || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012x}")
        }
    }

    #[test]
    fn events_carry_label_severity_and_anonymized_path_but_no_address() {
        let a = run(
            vec![
                raw(Proto::Tcp, State::Listen, "0.0.0.0", 8000, None, 100),
                out(("203.0.113.9", 4444), 50000, 100),
            ],
            Some(true),
        );
        let id = Identity {
            users: vec!["Ivan".into()],
            ..Identity::default()
        };
        let ev = a.to_events(NOW, &id, ids()).unwrap();
        assert_eq!(ev.len(), 2);
        for e in &ev {
            assert_eq!(e.kind(), EventKind::UnusualConnection);
            assert_eq!(e.component(), Component::Network);
            assert!(e.anonymized());
            assert_eq!(
                e.subject().unwrap().path(),
                Some(r"%USERPROFILE%\Downloads\app.exe")
            );
        }
        assert_eq!(
            ev[0].subject().unwrap().name(),
            SUBJECT_LISTENS_ALL_INTERFACES
        );
        assert_eq!(ev[0].severity(), Severity::Low);
        assert_eq!(
            ev[1].subject().unwrap().name(),
            SUBJECT_UNSIGNED_UNUSUAL_OUTBOUND
        );
        assert_eq!(ev[1].severity(), Severity::Medium);
        let all = format!("{ev:?}");
        assert!(!all.contains("203.0.113") && !all.contains("Ivan"), "{all}");
    }

    #[test]
    fn report_part_error_is_check_failed_and_not_checked() {
        let p = report_part::<()>(Err(()), false, NOW, &Identity::default(), ids()).unwrap();
        assert_eq!(p.events.len(), 1);
        assert_eq!(p.events[0].kind(), EventKind::CheckFailed);
        assert_eq!(p.events[0].component(), Component::Network);
        assert!(p.checked.is_none() && p.incomplete.is_empty());
    }

    #[test]
    fn report_part_marks_incomplete_instead_of_clean() {
        let id = Identity::default();
        let ok = report_part::<()>(Ok(Analysis::default()), false, NOW, &id, ids()).unwrap();
        assert_eq!(
            (ok.checked, ok.incomplete),
            (Some(Component::Network), vec![])
        );
        // Пути процессов не видны (LocalService) — «неполно».
        let hid = report_part::<()>(Ok(Analysis::default()), true, NOW, &id, ids()).unwrap();
        assert_eq!(
            hid.incomplete,
            [(Component::Network, IncompleteReason::SourceUnread)]
        );
        let unv = Analysis {
            unusual: vec![],
            unverified: true,
        };
        let p = report_part::<()>(Ok(unv), false, NOW, &id, ids()).unwrap();
        assert_eq!(
            p.incomplete,
            [(Component::Network, IncompleteReason::SourceUnread)]
        );
    }

    #[cfg(windows)]
    #[test]
    fn live_snapshot() {
        let id = Identity::from_system();
        let procs = crate::process::collect(&id).expect("процессы");
        let conns = collect(&procs, None).expect("соединения");
        assert!(!conns.is_empty());
        for c in &conns {
            let d = format!("{c:?}");
            assert!(!d.contains("127.0.0.1"), "сырой адрес в Connection");
        }
    }

    /// Замер нагрузки (T-0026) — зависит от машины, поэтому не в обычном прогоне. Команда и пороги — в README агента.
    #[cfg(windows)]
    #[test]
    #[ignore = "замер: запуск через --ignored"]
    fn live_snapshot_cost() {
        use std::time::Instant;
        use windows_sys::Win32::System::ProcessStatus::{
            K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS,
        };
        use windows_sys::Win32::System::Threading::GetCurrentProcess;
        fn peak_ws() -> usize {
            // SAFETY: структура нулевая с заданным cb; GetCurrentProcess — псевдо-дескриптор.
            let mut m: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
            m.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
            unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut m, m.cb) };
            m.PeakWorkingSetSize
        }
        let id = Identity::from_system();
        let procs = crate::process::collect(&id).expect("процессы");
        let before = peak_ws();
        let t = Instant::now();
        let conns = collect(&procs, None).expect("соединения");
        let ms = t.elapsed().as_secs_f64() * 1000.0;
        let grow = peak_ws().saturating_sub(before) as f64 / 1048576.0;
        // Подпись не считается: она нужна только кандидатам и измеряется отдельно (scan).
        let mut seen = HashSet::new();
        let t2 = Instant::now();
        let a = scan(&procs, &mut seen, None).expect("анализ");
        let ms2 = t2.elapsed().as_secs_f64() * 1000.0;
        println!(
            "network snapshot: {} conns, collect {ms:.1} ms, scan(+signatures) {ms2:.1} ms, peak working set growth {grow:.1} MiB, unusual {}",
            conns.len(),
            a.unusual.len()
        );
        assert!(
            ms < 500.0 && ms2 < SIGNATURE_BUDGET.as_secs_f64() * 1000.0 && grow < 20.0,
            "сбор: {ms} мс, с подписями {ms2} мс, +{grow} МиБ"
        );
    }
}
