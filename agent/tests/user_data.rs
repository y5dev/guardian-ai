//! УГ-13: данные пользователя получает только учётная запись, в сеансе которой они собраны; данные компьютера — все.
//! Учётные записи здесь — только строки SID: путь тот же, что у службы (проверка → отчёт в памяти и файл → ответ
//! IPC), кроме самого канала, который берёт SID из токена клиента (`guardian_ipc::pipe`).

use guardian_agent::anonymize::{self, scoped, Identity, RawSubject};
use guardian_agent::autostart::{self, RawEntry, Snapshot, Source};
use guardian_agent::baseline::Baseline;
use guardian_agent::cloud_events;
use guardian_agent::history::Reader;
use guardian_agent::network::{self, Proto, RawConn, State};
use guardian_agent::owner::{OwnedReport, Owner};
use guardian_agent::part::ReportPart;
use guardian_agent::process::{self, Mark, Marks, RawProcess};
use guardian_agent::report_journal::Journal;
use guardian_agent::report_state::{LiveReport, Parts};
use guardian_agent::report_store::{read_report, ReportStore};
use guardian_agent::scan::{Outcome, Scanner};
use guardian_agent::threats::{self, Accounts, Found, RawDetection, RawThreat};
use guardian_ipc::{CloudDeviceState, HistoryPage, LocalData, NoJournal, ReportBackend, Session};
use guardian_rules_engine::vulns;
use guardian_shared_types::{
    parse_ipc_response, Component, DataScope, EventKind, InfectionAssessment, IpcError,
    IpcResponse, ReportState, ReportStatus, ScanReport, SecurityEvent, Severity, ThreatCategory,
    ThreatInfo, ThreatState, SUBJECT_LISTENS_ALL_INTERFACES,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const A: &str = "S-1-5-21-111-222-333-1001";
const B: &str = "S-1-5-21-111-222-333-1002";
const WAIT: Duration = Duration::from_secs(10);

/// Имена объектов: машинные видны всем, остальные — владельцу.
const MACHINE: [&str; 2] = ["MachineProgram", "MachineAutostart"];
const USER: [&str; 4] = [
    "UserTask",
    "UnmarkedProgram",
    "UserConnection",
    "UserThreat",
];

fn id() -> String {
    guardian_ipc::new_uuid().unwrap()
}

fn event(
    kind: EventKind,
    component: Component,
    severity: Severity,
    name: Option<&str>,
    scope: Option<DataScope>,
) -> SecurityEvent {
    let e = anonymize::event(
        id(),
        "2026-12-20T10:00:00Z".into(),
        kind,
        component,
        severity,
        // У соединения имя — метка правила, программа видна по пути.
        name.map(|n| match kind {
            EventKind::UnusualConnection => RawSubject {
                name: SUBJECT_LISTENS_ALL_INTERFACES.into(),
                publisher: None,
                path: Some(format!(r"C:\Apps\{n}.exe")),
            },
            _ => RawSubject {
                name: n.into(),
                publisher: None,
                path: None,
            },
        }),
        &Identity::default(),
    )
    .unwrap();
    match scope {
        Some(s) => scoped(&e, s).unwrap(),
        None => e,
    }
}

/// Угроза Defender: с именем и путём (владелец известен) или без них.
fn threat(name: Option<&str>, state: ThreatState) -> SecurityEvent {
    anonymize::threat(
        id(),
        "2026-12-20T10:00:00Z".into(),
        Severity::High,
        name.map(|n| RawSubject {
            name: n.into(),
            publisher: None,
            path: Some(format!(r"D:\{n}.exe")),
        }),
        ThreatInfo::new(state, ThreatCategory::Trojan).unwrap(),
        &Identity::default(),
    )
    .unwrap()
}

/// События проверки: первые три — данные компьютера, остальные — данные пользователя.
fn events() -> Vec<SecurityEvent> {
    use DataScope::{Machine, User};
    use EventKind::*;
    let (info, high) = (Severity::Info, Severity::High);
    vec![
        event(
            ProtectionStateChanged,
            Component::Firewall,
            high,
            None,
            None,
        ),
        event(
            ProgramInstalled,
            Component::Program,
            info,
            Some(MACHINE[0]),
            Some(Machine),
        ),
        event(
            AutostartAdded,
            Component::Autostart,
            info,
            Some(MACHINE[1]),
            Some(Machine),
        ),
        event(
            AutostartAdded,
            Component::Autostart,
            info,
            Some(USER[0]),
            Some(User),
        ),
        // Вид, который без отметки ни к одной группе не отнесён.
        event(
            ProgramInstalled,
            Component::Program,
            info,
            Some(USER[1]),
            None,
        ),
        event(
            UnusualConnection,
            Component::Network,
            Severity::Medium,
            Some(USER[2]),
            None,
        ),
        threat(Some(USER[3]), ThreatState::Active),
    ]
}

const ALL: [Component; 7] = [
    Component::Defender,
    Component::Firewall,
    Component::WindowsUpdate,
    Component::Autostart,
    Component::Program,
    Component::Process,
    Component::Network,
];

fn parts(events: Vec<SecurityEvent>, owner: Option<&str>) -> Parts {
    let mut other: Vec<ReportPart> = ALL
        .iter()
        .map(|c| ReportPart {
            checked: Some(*c),
            ..ReportPart::default()
        })
        .collect();
    other[0].events = events;
    Parts {
        other,
        owner: Owner::new(owner.map(str::to_owned), vec![]),
        ..Parts::default()
    }
}

struct Files(PathBuf);
impl LocalData for Files {
    fn export_page(&self, sid: &str, offset: usize, budget: usize) -> Option<HistoryPage> {
        ReportStore::new(&self.0).page(sid, offset, budget).ok()
    }
    fn forget_device(&self) -> CloudDeviceState {
        CloudDeviceState::None
    }
}

/// Служба без канала: каждая проверка берёт следующие вклады из очереди, отчёт пишется журналом отчётов.
struct Service {
    dir: PathBuf,
    scanner: Scanner,
    queue: Arc<Mutex<Vec<Parts>>>,
    log: Arc<Mutex<Vec<&'static str>>>,
}

impl Service {
    fn new() -> Self {
        static N: AtomicU32 = AtomicU32::new(0);
        let dir = std::env::temp_dir().join(format!(
            "guardian-user-data-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&dir).unwrap();
        let queue: Arc<Mutex<Vec<Parts>>> = Arc::default();
        let log: Arc<Mutex<Vec<&'static str>>> = Arc::default();
        let (jobs, lines, reports) = (queue.clone(), log.clone(), dir.clone());
        let scanner = Scanner::with_interval(
            Arc::new(LiveReport::new()),
            Box::new(move |_| Outcome::Done(jobs.lock().unwrap().remove(0))),
            // Каждому отчёту — свой журнал: ограничение частоты записи здесь не проверяется.
            Box::new(move |r| {
                let lines = lines.clone();
                Journal::new(&reports, move |m| lines.lock().unwrap().push(m))
                    .offer(r, Instant::now());
            }),
            Duration::ZERO,
        );
        scanner.watch_history(Reader::new(&dir));
        Self {
            dir,
            scanner,
            queue,
            log,
        }
    }

    fn scan(&self, parts: Parts) {
        self.queue.lock().unwrap().push(parts);
        assert_eq!(self.scanner.rescan().state, ReportState::ScanStarted);
        assert!(self.scanner.wait_idle(WAIT));
    }

    fn file(&self) -> PathBuf {
        let latest = self.scanner.live().latest().unwrap().for_viewer("");
        self.dir.join(format!("report-{}.json", latest.report_id()))
    }

    /// Ответ клиенту с этим SID подключения; `extra` — добавка к запросу.
    fn ask(&self, sid: &str, command: &str, extra: &str) -> IpcResponse {
        let snap = id();
        let (session, hello) = Session::new(&snap).unwrap();
        let req = format!(
            r#"{{"schema_version":"2.0","token":"{}","snapshot_id":"{}","command":"{command}"{extra}}}"#,
            hello.token(),
            hello.snapshot_id()
        );
        let local = Files(self.dir.clone());
        let r = session.answer_with(
            req.as_bytes(),
            &snap,
            sid,
            &self.scanner,
            &NoJournal,
            &local,
        );
        let text = serde_json::to_string(&r).unwrap();
        assert!(!text.contains("S-1-5-21"), "SID в ответе: {text}");
        // То, что ушло по каналу, клиент примет.
        parse_ipc_response(&text).unwrap()
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

const COMMANDS: [&str; 3] = ["latest_report", "history", "export_history"];

/// Сказано ли в ответе, что часть данных относится к другой учётной записи.
fn says_hidden(r: &IpcResponse) -> bool {
    let one = |r: &ScanReport| r.other_account_data() == Some(true);
    r.report().is_some_and(one)
        || r.history()
            .is_some_and(|h| h.other_account_data() == Some(true))
        || r.export_reports().is_some_and(|v| v.iter().any(one))
}

fn assert_sees(r: &IpcResponse, names: &[&str], not: &[&str], what: &str) {
    let text = serde_json::to_string(r).unwrap();
    for n in names {
        assert!(text.contains(n), "{what}: нет {n}");
    }
    for n in not {
        assert!(!text.contains(n), "{what}: есть {n}");
    }
}

#[test]
fn user_data_goes_only_to_its_account_in_every_command() {
    let s = Service::new();
    s.scan(parts(events(), Some(A)));
    for c in COMMANDS {
        let own = s.ask(A, c, "");
        assert_sees(&own, &MACHINE, &[], c);
        assert_sees(&own, &USER, &[], c);
        assert!(!says_hidden(&own), "{c}");
        // Другая учётная запись и неизвестная.
        for other in [B, ""] {
            let r = s.ask(other, c, "");
            assert_sees(&r, &MACHINE, &USER, c);
            assert_sees(&r, &["FW-001"], &[], c);
            assert!(says_hidden(&r), "{c}: о скрытом не сказано");
        }
    }
    assert!(s.log.lock().unwrap().is_empty());
}

/// Сопоставление программ с уязвимостями (T-0155) — данные пользователя: и из памяти, и из файла — только владельцу.
#[test]
fn vulnerability_matches_go_only_to_their_account() {
    let s = Service::new();
    let mut p = parts(events()[..3].to_vec(), Some(A));
    let check = vulns::check(&[], None, &[], 0).unwrap();
    p.vulnerabilities = Some(check.clone());
    s.scan(p);
    for c in ["latest_report", "export_history"] {
        let found = |sid| {
            let r = s.ask(sid, c, "");
            let v = match r.export_reports() {
                Some(list) => list[0].vulnerabilities().cloned(),
                None => r.report().unwrap().vulnerabilities().cloned(),
            };
            (v, says_hidden(&r))
        };
        assert_eq!(found(A), (Some(check.clone()), false), "{c}");
        for other in [B, ""] {
            assert_eq!(found(other), (None, true), "{c}");
        }
    }
}

/// Итог чужой учётной записи посчитан по показанному: число баллов и признак заражения скрытого не выдают.
#[test]
fn score_and_status_do_not_reveal_hidden_findings() {
    let s = Service::new();
    // Только данные пользователя: для другой учётной записи — ни находок, ни «в порядке».
    s.scan(parts(events().split_off(3), Some(A)));
    let own = s.ask(A, "latest_report", "").report().unwrap().clone();
    assert_eq!(
        own.infection_assessment(),
        InfectionAssessment::IndicatorsFound
    );
    let other = s.ask(B, "latest_report", "").report().unwrap().clone();
    assert!(other.events().is_empty() && other.findings().is_empty());
    assert_eq!(
        (other.score(), other.status(), other.infection_assessment()),
        (
            100,
            ReportStatus::Attention,
            InfectionAssessment::NotAssessed
        )
    );
    // Скрывать нечего — отчёт одинаков для всех и без пометки.
    s.scan(parts(events()[..3].to_vec(), Some(A)));
    let (a, b) = (s.ask(A, "latest_report", ""), s.ask(B, "latest_report", ""));
    assert_eq!(a.report(), b.report());
    assert!(!says_hidden(&b));
    assert_eq!(b.report().unwrap().status(), ReportStatus::Risk);
}

#[test]
fn sid_or_name_in_the_request_is_rejected() {
    let s = Service::new();
    s.scan(parts(events(), Some(A)));
    for c in COMMANDS {
        let before = s.ask(B, c, "");
        for extra in [
            format!(r#","user_sid":"{A}""#),
            format!(r#","client_sid":"{A}""#),
            format!(r#","offset":"{A}""#),
            r#","user":"Ivan""#.to_owned(),
        ] {
            let r = s.ask(B, c, &extra);
            assert_eq!(r.error(), Some(IpcError::BadRequest), "{c} {extra}");
            assert!(r.report().is_none() && r.history().is_none() && r.export_reports().is_none());
        }
        let after = s.ask(B, c, "");
        assert_eq!(
            (after.report(), after.history(), after.export_reports()),
            (before.report(), before.history(), before.export_reports()),
            "{c}"
        );
    }
}

/// Владелец неизвестен (в памяти и в файле) и файл прежнего формата: данных пользователя не получает никто.
#[test]
fn report_without_owner_gives_machine_data_only() {
    let s = Service::new();
    s.scan(parts(events(), None));
    // Прежний формат — сам отчёт, без полей рядом с ним; отметок `scope` в нём нет.
    let mut old: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(s.file()).unwrap()).unwrap();
    for e in old["events"].as_array_mut().unwrap() {
        e.as_object_mut().unwrap().remove("scope");
    }
    let old_id = id();
    old["report_id"] = old_id.clone().into();
    let file = s.dir.join(format!("report-{old_id}.json"));
    fs::write(&file, old.to_string()).unwrap();
    assert!(read_report(&file).unwrap().owner().sid().is_none());
    for c in COMMANDS {
        for sid in [A, B, ""] {
            let r = s.ask(sid, c, "");
            assert_sees(&r, &["FW-001", MACHINE[0]], &USER, c);
            assert!(says_hidden(&r), "{c}");
        }
    }
    // В прежнем файле без отметок данными компьютера остаются только состояния защиты.
    let r = read_report(&file).unwrap().for_viewer(A);
    assert_eq!(r.events().len(), 1);
    assert_eq!(r.events()[0].component(), Component::Firewall);
}

/// Испорченные поля владельца не расширяют доступ.
#[test]
fn damaged_owner_fields_do_not_open_user_data() {
    let s = Service::new();
    s.scan(parts(events(), Some(A)));
    let file = s.file();
    let good: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
    assert!(read_report(&file).unwrap().owner().is(A));
    for bad in ["", "S-1-5-18", "S-1-1-0", "Ivan"] {
        let mut v = good.clone();
        v["owner_sid"] = bad.into();
        fs::write(&file, v.to_string()).unwrap();
        let r = read_report(&file).unwrap();
        for viewer in [A, B, bad] {
            assert_eq!(r.for_viewer(viewer).events().len(), 3, "{bad:?} {viewer:?}");
        }
    }
    let mut extra = good.clone();
    extra["viewers"] = serde_json::json!([B]);
    let mut no_owner = good;
    no_owner.as_object_mut().unwrap().remove("owner_sid");
    for v in [extra, no_owner] {
        fs::write(&file, v.to_string()).unwrap();
        assert!(read_report(&file).is_none());
    }
}

#[test]
fn after_console_user_change_memory_is_filtered_like_files() {
    let s = Service::new();
    s.scan(parts(events(), Some(A)));
    let same = |sid: &str| {
        let latest = s.ask(sid, "latest_report", "").report().unwrap().clone();
        let page = s.ask(sid, "export_history", "");
        let files = page.export_reports().unwrap();
        let file = files
            .iter()
            .find(|r| r.report_id() == latest.report_id())
            .expect("отчёт записан");
        assert_eq!(&latest, file);
        latest
    };
    assert_eq!(same(A).events().len(), 7);
    assert_eq!(same(B).events().len(), 3);
    // Перепроверка брандмауэра при другом пользователе консоли владельца остальных данных не меняет.
    let fresh = ReportPart {
        checked: Some(Component::Firewall),
        ..ReportPart::default()
    };
    let r = s.scanner.live().publish_firewall(u64::MAX, fresh, id);
    assert!(r.unwrap().unwrap().owner().is(A));
    assert_sees(&s.ask(B, "latest_report", ""), &MACHINE, &USER, "recheck");
    assert_sees(&s.ask(A, "latest_report", ""), &USER, &[], "recheck");
    // Проверка в сеансе второй учётной записи: теперь скрыто от первой.
    s.scan(parts(events(), Some(B)));
    assert_eq!(same(B).events().len(), 7);
    assert_eq!(same(A).events().len(), 3);
}

/// Кэш истории одной учётной записи не отдаётся другой; находку пользователя отчёт чужого сеанса не «закрывает».
#[test]
fn history_is_built_for_each_account() {
    let s = Service::new();
    s.scan(parts(events(), Some(A)));
    for _ in 0..2 {
        assert_sees(&s.ask(A, "history", ""), &USER, &[], "A");
        assert_sees(&s.ask(B, "history", ""), &MACHINE, &USER, "B");
    }
    s.scan(parts(vec![], Some(B)));
    let h = s.ask(A, "history", "").history().unwrap().clone();
    let find = |name: &str| {
        h.items()
            .iter()
            .find(|i| {
                i.event()
                    .and_then(|e| e.subject())
                    .is_some_and(|s| s.name() == name || s.path().is_some_and(|p| p.contains(name)))
            })
            .unwrap()
    };
    assert!(find(USER[2]).gone_at().is_none());
    assert!(find(MACHINE[0]).gone_at().is_some());
}

/// SID лежит только в файле отчёта службы, рядом с отчётом: ни в самом отчёте, ни в пакетах облака, ни в журнале его нет
/// (ответы всех команд, в том числе выгрузки, проверяет `Service::ask`).
#[test]
fn sid_stays_in_the_service_file() {
    let s = Service::new();
    s.scan(parts(events(), Some(A)));
    let latest: Arc<OwnedReport> = s.scanner.live().latest().unwrap();
    let text = fs::read_to_string(s.file()).unwrap();
    assert_eq!(text.matches(A).count(), 1);
    let stored: serde_json::Value = serde_json::from_str(&text).unwrap();
    assert_eq!(stored["owner_sid"], A);
    // В отладочном выводе — ни SID, ни данных отчёта.
    assert_eq!(format!("{latest:?}"), "OwnedReport(Owner(известен))");
    // Владелец видит отчёт целиком — и SID в нём нет.
    let latest = latest.for_viewer(A);
    assert_eq!(latest.events().len(), 7);
    assert!(!serde_json::to_string(&latest).unwrap().contains(A));
    let batches = cloud_events::batches(true, latest.events());
    assert!(!batches.is_empty());
    assert!(!serde_json::to_string(&batches).unwrap().contains("S-1-"));
    // Сбой записи (каталога нет) — в журнале фиксированная строка.
    let other = Service::new();
    fs::remove_dir(&other.dir).unwrap();
    other.scan(parts(events(), Some(A)));
    assert_eq!(*other.log.lock().unwrap(), ["report: not saved"]);
}

/// Задача принадлежит учётной записи, от которой выполняется, а не сеансу, в котором замечена: в сеансе другой её не
/// видно, и проверка с неизвестным сеансом или перезапуск службы этого не меняют.
#[test]
fn task_is_seen_only_by_the_account_it_runs_as() {
    let s = Service::new();
    let path = s.dir.join("baseline.json");
    let task = |name: &str, user: &str| RawEntry {
        source: Source::Tasks,
        name: name.into(),
        command: Some(r"C:\Apps\a.exe".into()),
        content: Some(format!(
            "<Task><Principals><Principal><UserId>{user}</UserId></Principal></Principals></Task>"
        )),
    };
    let tasks = autostart::normalize(
        vec![
            task("TaskOfA", A),
            task("TaskOfB", B),
            task("TaskOfNobody", r"PC\user"),
            task("TaskOfSystem", "S-1-5-18"),
        ],
        vec![],
    );
    let scan = |now: u64, session: Option<&str>| {
        let base = Baseline::load(&path);
        let who = Identity::default();
        let part = autostart::report_part(&base, &tasks, now, session, &who, id).unwrap();
        let mut p = parts(vec![], None);
        p.owner = Owner::new(session.map(str::to_owned), part.foreign.clone());
        p.other.push(part);
        s.scan(p);
        assert!(!fs::read_to_string(&path).unwrap().contains("S-1-"));
    };
    let first = Baseline::load(&path);
    let empty = Snapshot::default();
    autostart::report_part(&first, &empty, 1, None, &Identity::default(), id).unwrap();
    // Кто видит: [A, B] после проверки в сеансе `session`.
    for (now, session, seen) in [
        (2, None, [&[][..], &[]]),
        (3, Some(B), [&[], &["TaskOfB"]]),
        (4, Some(A), [&["TaskOfA"], &[]]),
    ] {
        scan(now, session);
        for (sid, own) in [A, B].into_iter().zip(seen) {
            let r = s.ask(sid, "latest_report", "");
            let hidden: Vec<&str> = ["TaskOfA", "TaskOfB", "TaskOfNobody"]
                .into_iter()
                .filter(|n| !own.contains(n))
                .collect();
            assert_sees(
                &r,
                &["TaskOfSystem", "<unknown owner>"],
                &hidden,
                "latest_report",
            );
            assert_sees(&r, own, &[], "latest_report");
            assert!(says_hidden(&r));
        }
    }
    // В истории и выгрузке у каждой — своё из отчёта её сеанса.
    for c in ["history", "export_history"] {
        assert_sees(
            &s.ask(A, c, ""),
            &["TaskOfA"],
            &["TaskOfB", "TaskOfNobody"],
            c,
        );
        assert_sees(
            &s.ask(B, c, ""),
            &["TaskOfB"],
            &["TaskOfA", "TaskOfNobody"],
            c,
        );
    }
}

/// Номера сеансов, которые нигде больше не встретятся: их поиск в тексте — проверка, что номер наружу не вышел.
const SESSION_A: u32 = 71_301;
const SESSION_B: u32 = 71_302;

fn mark(session: u32) -> Option<Mark> {
    Some(Mark {
        session,
        created: 5,
    })
}

/// Вклад соединений тем же путём, что у службы: процесс `C:\Apps\<имя>.exe` слушает порт. `after` — сеанс и время
/// создания того же PID после чтения таблицы соединений (`None` — процесс завершился).
fn listeners(list: &[(&str, Option<Mark>, Option<Mark>)], console: u32) -> ReportPart {
    let (mut procs, mut raws, mut after) = (vec![], vec![], Marks::new());
    for (pid, (name, before, later)) in (100..).zip(list) {
        let mut p = process::normalize(
            RawProcess {
                pid,
                parent_pid: 1,
                name: format!("{name}.exe"),
                image_path: Some(format!(r"C:\Apps\{name}.exe")),
            },
            &Identity::default(),
        );
        p.mark = *before;
        procs.push(p);
        after.extend(later.map(|m| (pid, m)));
        raws.push(RawConn {
            proto: Proto::Tcp,
            state: State::Listen,
            local: "0.0.0.0".parse().unwrap(),
            local_port: 5000,
            remote: None,
            pid,
        });
    }
    let mut conns = network::join(raws, &procs);
    network::attribute(&mut conns, &procs, &after, Some(console));
    let found = network::analyze(&conns, 'C', |_| None);
    let now = "2026-12-20T10:00:00Z";
    network::report_part::<()>(Ok(found), false, now, &Identity::default(), id).unwrap()
}

/// Проверка, где из данных пользователя есть только соединения `part`; за консолью — `owner`.
fn scan_listeners(s: &Service, part: ReportPart, owner: &str) {
    let mut p = parts(vec![], None);
    p.owner = Owner::new(Some(owner.into()), part.foreign.clone());
    p.other.retain(|o| o.checked != Some(Component::Network));
    p.other.push(part);
    s.scan(p);
}

/// Соединение принадлежит учётной записи своего сеанса, а не тому, кто за консолью; одна программа в двух сеансах —
/// два соединения. Сеанс 0 (службы) — как прочие данные проверки.
#[test]
fn connections_are_seen_only_by_the_account_of_their_session() {
    let s = Service::new();
    let (a, b) = (mark(SESSION_A), mark(SESSION_B));
    let all = [
        ("AppOfA", a, a),
        ("AppOfB", b, b),
        ("Shared", a, a),
        ("Shared", b, b),
        ("Service", mark(0), mark(0)),
    ];
    for (sid, session, own, other) in [
        (A, SESSION_A, "AppOfA", "AppOfB"),
        (B, SESSION_B, "AppOfB", "AppOfA"),
    ] {
        let part = listeners(&all, session);
        assert_eq!((part.events.len(), part.foreign.len()), (5, 2));
        scan_listeners(&s, part, sid);
        let r = s.ask(sid, "latest_report", "");
        assert_sees(&r, &[own, "Shared", "Service"], &[other], sid);
        assert_eq!(r.report().unwrap().events().len(), 3);
        assert!(says_hidden(&r));
        // Номера сеанса нет ни в файле службы, ни в отладочном выводе; ответы проверены ниже.
        let stored = fs::read_to_string(s.file()).unwrap();
        let latest = s.scanner.live().latest().unwrap();
        for text in [stored, format!("{latest:?}")] {
            assert!(!text.contains("7130"), "{text}");
        }
        assert!(cloud_events::batches(true, latest.for_viewer(sid).events()).is_empty());
    }
    // Отчёт сеанса B: у A своих соединений в нём нет, но о скрытом сказано — без числа и подробностей.
    let r = s.ask(A, "latest_report", "");
    assert_sees(&r, &[], &["AppOf", "Shared", "Service"], "A");
    assert!(says_hidden(&r));
    for (sid, own, other) in [(A, "AppOfA", "AppOfB"), (B, "AppOfB", "AppOfA")] {
        for c in COMMANDS {
            let r = s.ask(sid, c, "");
            let text = serde_json::to_string(&r).unwrap();
            assert!(!text.contains("7130") && !text.contains("session"), "{c}");
            assert_sees(&r, &[], &[other], c);
            if c != "latest_report" {
                assert_sees(&r, &[own], &[], c);
            }
        }
    }
    assert!(s.log.lock().unwrap().is_empty());
}

/// Открыто несколько сеансов: сеанс процесса не определён, процесс завершился или его PID достался другому за время
/// сбора — соединения не видит никто.
#[test]
fn connection_of_unknown_session_is_shown_to_nobody() {
    let s = Service::new();
    let (a, b) = (mark(SESSION_A), mark(SESSION_B));
    let reused = Some(Mark {
        session: SESSION_A,
        created: 6,
    });
    let list = [
        ("Known", a, a),
        ("Other", b, b),
        ("Unread", None, a),
        ("Exited", a, None),
        ("Reused", a, reused),
        ("Moved", a, b),
    ];
    for (sid, session) in [(B, SESSION_B), (A, SESSION_A)] {
        scan_listeners(&s, listeners(&list, session), sid);
    }
    let lost = ["Unread", "Exited", "Reused", "Moved"];
    for c in COMMANDS {
        for sid in [A, B, ""] {
            let r = s.ask(sid, c, "");
            assert_sees(&r, &[], &lost, c);
            assert!(says_hidden(&r), "{c}");
        }
    }
    assert_sees(&s.ask(A, "latest_report", ""), &["Known"], &["Other"], "A");
}

/// Открыт один сеанс (кроме служб) — отчёт как до разделения по сеансам: всё у пользователя за консолью, пометки нет.
#[test]
fn single_session_report_is_unchanged() {
    let s = Service::new();
    let a = mark(SESSION_A);
    let list = [
        ("Known", a, a),
        ("Unread", None, a),
        ("Exited", a, None),
        ("Service", mark(0), mark(0)),
    ];
    let part = listeners(&list, SESSION_A);
    assert!(part.foreign.is_empty());
    scan_listeners(&s, part, A);
    let r = s.ask(A, "latest_report", "");
    assert_sees(&r, &["Known", "Unread", "Exited", "Service"], &[], "A");
    assert!(!says_hidden(&r));
    // Ответ — отчёт службы без изменений.
    let stored: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(s.file()).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(r.report().unwrap()).unwrap(),
        stored["report"]
    );
}

/// Оценка и статус не строятся на скрытых соединениях молча: находок и «обратить внимание» от них нет, но итог не «в
/// порядке», и сказано, что показано не всё.
#[test]
fn hidden_connections_do_not_change_the_result_silently() {
    let s = Service::new();
    let (a, b) = (mark(SESSION_A), mark(SESSION_B));
    scan_listeners(&s, listeners(&[("AppOfB", b, b)], SESSION_A), A);
    let hidden = s.ask(A, "latest_report", "").report().unwrap().clone();
    assert!(hidden.events().is_empty() && hidden.findings().is_empty());
    assert_eq!(hidden.status(), ReportStatus::Attention);
    assert_eq!(
        hidden.infection_assessment(),
        InfectionAssessment::NotAssessed
    );
    assert_eq!(hidden.other_account_data(), Some(true));
    // Своё соединение рядом с чужим: оценка — по своему.
    scan_listeners(
        &s,
        listeners(&[("AppOfA", a, a), ("AppOfB", b, b)], SESSION_A),
        A,
    );
    let r = s.ask(A, "latest_report", "").report().unwrap().clone();
    assert_eq!((r.events().len(), r.findings().len()), (1, 1));
    assert_eq!(r.other_account_data(), Some(true));
}

/// Вклад угроз тем же путём, что у службы: (имя, пользователь по Defender, состояние `ThreatStatusID`). Уровень — high.
fn defender(list: &[(&str, &str, u8)], console: &str) -> ReportPart {
    let found = Found {
        threats: (1..)
            .zip(list)
            .map(|(id, (name, ..))| RawThreat {
                id,
                name: Some((*name).into()),
                severity: Some(4),
                category: Some(8),
                active: None,
            })
            .collect(),
        detections: (1..)
            .zip(list)
            .map(|(threat_id, (name, user, status))| RawDetection {
                threat_id,
                status: Some(*status),
                success: Some(true),
                user: Some((*user).into()),
                resources: vec![format!(r"file:_D:\{name}.exe")],
                at: Some(1),
            })
            .collect(),
    };
    let accounts = Accounts {
        profiles: vec![],
        sid_of: &|u| match u {
            r"PC\a" => Some(A.into()),
            r"PC\b" => Some(B.into()),
            _ => None,
        },
    };
    let now = 1_790_000_000;
    threats::report_part::<()>(
        Ok(found),
        Some(console),
        &accounts,
        now,
        &Identity::default(),
        id,
    )
    .unwrap()
}

fn scan_threats(s: &Service, part: ReportPart, owner: &str) {
    let mut p = parts(vec![], None);
    p.owner = Owner::new(Some(owner.into()), part.foreign.clone());
    p.other.push(part);
    s.scan(p);
}

/// Имя и путь угрозы видит только её владелец, кто бы ни был за консолью; владелец не определён — их не видит никто, а
/// что угроза есть, её уровень и состояние видят оба.
#[test]
fn threat_name_is_seen_only_by_its_owner() {
    let s = Service::new();
    let all = [
        ("ThreatOfA", r"PC\a", 1),
        ("ThreatOfB", r"PC\b", 1),
        ("ThreatOfSystem", r"NT AUTHORITY\SYSTEM", 1),
    ];
    for (sid, own, other) in [(A, "ThreatOfA", "ThreatOfB"), (B, "ThreatOfB", "ThreatOfA")] {
        scan_threats(&s, defender(&all, sid), sid);
        for c in COMMANDS {
            let r = s.ask(sid, c, "");
            assert_sees(&r, &[own, "THR-001"], &[other, "ThreatOfSystem"], c);
            assert!(says_hidden(&r), "{c}");
        }
    }
    // Последний отчёт собран в сеансе B: A видит в нём только угрозу без владельца.
    for sid in [A, ""] {
        let r = s.ask(sid, "latest_report", "").report().unwrap().clone();
        let [e] = r.events() else { panic!("{sid}") };
        assert!(e.subject().is_none());
        assert_eq!(e.severity(), Severity::High);
        assert_eq!(e.threat().unwrap().state(), ThreatState::Active);
        assert_eq!(r.findings()[0].severity(), Severity::High);
        assert_eq!(
            r.infection_assessment(),
            InfectionAssessment::IndicatorsFound
        );
    }
    assert!(s.log.lock().unwrap().is_empty());
}

/// Угроза появляется в «Истории» и остаётся там после устранения; устранённая на итог не влияет.
#[test]
fn threat_stays_in_history_after_it_is_resolved() {
    let s = Service::new();
    let found = |status| defender(&[("Threat", r"PC\a", status)], A);
    let rules = |s: &Service| -> Vec<(String, bool)> {
        let h = s.ask(A, "history", "");
        let mut v: Vec<_> = h
            .history()
            .unwrap()
            .items()
            .iter()
            .map(|i| (i.finding().rule_id().to_owned(), i.gone_at().is_some()))
            .collect();
        v.sort();
        v
    };
    scan_threats(&s, found(1), A);
    assert_eq!(rules(&s), [("THR-001".to_owned(), false)]);
    let r = s.ask(A, "latest_report", "").report().unwrap().clone();
    assert_eq!(r.status(), ReportStatus::Attention);
    scan_threats(&s, found(3), A);
    let r = s.ask(A, "latest_report", "").report().unwrap().clone();
    assert_eq!(
        (r.status(), r.score(), r.infection_assessment()),
        (ReportStatus::Ok, 100, InfectionAssessment::NotAssessed)
    );
    assert_eq!(rules(&s).len(), 2);
    // Defender забыл об угрозе — история помнит.
    scan_threats(&s, defender(&[], A), A);
    let h = rules(&s);
    assert_eq!(
        h.iter().map(|(r, _)| r.as_str()).collect::<Vec<_>>(),
        ["THR-001", "THR-003"]
    );
}
