//! Путь службы: сборщики → вклады → состояние отчёта → ответы IPC (T-0022). Сами сборщики подменены — проверяется
//! то, что служба делает с их результатами: «не удалось» и закрытые процессы чужих сеансов не дают «проверен»,
//! в отчёт идёт полный анализ соединений, отмена и частота запросов ограничены, ответ по IPC целый и разбирается.
use guardian_agent::anonymize::Identity;
use guardian_agent::autostart;
use guardian_agent::network::{self, Analysis, Label, Unusual};
use guardian_agent::part::{self, ReportPart};
use guardian_agent::process::{self, ProcessInfo, RawProcess};
use guardian_agent::programs::{self, Inventory, MissingSource};
use guardian_agent::report_state::{LiveReport, Parts};
use guardian_agent::scan::{inventory_parts, run_stages, Outcome, Scanner};
use guardian_ipc::{report_info, ReportBackend, Session};
use guardian_rules_engine::report::Weights;
use guardian_rules_engine::risk::{assess, Category, RiskConfig};
use guardian_shared_types::{
    parse_ipc_response, Component, EventKind, IpcCommand, IpcRequest, ReportState, ReportStatus,
    ScanReport, SchemaVersion,
};
use std::collections::HashSet;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::time::Duration;

const NOW: &str = "2026-12-20T10:00:00Z";
const WAIT: Duration = Duration::from_secs(10);

fn ids() -> impl FnMut() -> String {
    let mut n = 0u32;
    move || {
        n += 1;
        format!("00000000-0000-4000-8000-{n:012}")
    }
}

/// Четыре обязательных компонента проверены (как после настоящих этапов 0–3); остальное — из `inventory_parts`.
fn base() -> Vec<ReportPart> {
    [
        Component::Defender,
        Component::Firewall,
        Component::WindowsUpdate,
        Component::Autostart,
    ]
    .into_iter()
    .map(|c| ReportPart {
        checked: Some(c),
        // Как этап 3 службы: пользовательская автозагрузка не читается (T-0095).
        incomplete: autostart::incomplete().filter(|a| *a == c),
        ..ReportPart::default()
    })
    .collect()
}

fn proc_list(visible: usize, hidden: usize) -> Vec<ProcessInfo> {
    let id = Identity::default();
    let mk = |i: usize, path: Option<&str>| {
        process::normalize(
            RawProcess {
                pid: 100 + i as u32,
                parent_pid: 1,
                name: "a.exe".into(),
                image_path: path.map(Into::into),
            },
            &id,
        )
    };
    (0..visible)
        .map(|i| mk(i, Some(r"C:\Windows\a.exe")))
        .chain((0..hidden).map(|i| mk(visible + i, None)))
        .collect()
}

fn no_conn(_: &[ProcessInfo], _: &mut HashSet<String>) -> io::Result<Analysis> {
    Ok(Analysis::default())
}

fn inventory(complete: bool) -> Inventory {
    Inventory {
        programs: vec![],
        missing: if complete {
            vec![]
        } else {
            vec![MissingSource::Hklm32]
        },
    }
}

/// Сканер с заданным результатом сбора программ/процессов (путь службы: `inventory_parts` → `LiveReport`).
fn scanner(
    programs: fn() -> io::Result<Inventory>,
    procs: fn() -> io::Result<Vec<ProcessInfo>>,
) -> Scanner {
    let live = Arc::new(LiveReport::new());
    Scanner::new(
        live,
        Box::new(move |run| {
            run_stages(
                1,
                |_, parts| {
                    parts.other.extend(base());
                    parts.other.extend(inventory_parts(
                        programs(),
                        procs(),
                        no_conn,
                        NOW,
                        &Identity::default(),
                        ids(),
                    )?);
                    Ok(())
                },
                run,
            )
        }),
        Box::new(|_| {}),
    )
}

fn scan_once(s: &Scanner) -> ScanReport {
    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    assert!(s.wait_idle(WAIT), "проверка не закончилась");
    let a = s.latest_report();
    assert_eq!(a.state, ReportState::Report, "{a:?}");
    a.report.expect("отчёт приложен")
}

fn checked(r: &ScanReport, c: Component) -> bool {
    r.checked_components().contains(&c)
}

#[test]
fn collector_errors_never_give_checked() {
    let s = scanner(
        || Err(io::Error::other("реестр")),
        || Err(io::Error::other("снимок")),
    );
    let r = scan_once(&s);
    for c in [Component::Program, Component::Process, Component::Network] {
        assert!(!checked(&r, c), "{c:?} не проверен");
        assert!(!r.incomplete_components().contains(&c));
        assert!(
            r.events()
                .iter()
                .any(|e| e.kind() == EventKind::CheckFailed && e.component() == c),
            "{c:?}: событие «не удалось проверить»"
        );
    }
}

#[test]
fn closed_foreign_sessions_are_incomplete_not_checked() {
    // Видны только свои процессы: у остальных путь закрыт (LocalService не открывает чужие сеансы).
    let s = scanner(|| Ok(inventory(true)), || Ok(proc_list(3, 5)));
    let r = scan_once(&s);
    for c in [Component::Process, Component::Network] {
        assert!(!checked(&r, c), "{c:?} не может быть «проверен»");
        assert!(r.incomplete_components().contains(&c), "{c:?}");
    }
}

#[test]
fn incomplete_program_list_is_incomplete() {
    let s = scanner(|| Ok(inventory(false)), || Ok(proc_list(3, 0)));
    let r = scan_once(&s);
    assert!(!checked(&r, Component::Program));
    assert!(r.incomplete_components().contains(&Component::Program));
    assert!(checked(&r, Component::Process) && checked(&r, Component::Network));
}

/// В отчёт идёт полный результат анализа соединений: то же необычное соединение есть и во втором отчёте подряд.
/// `fresh()` — только для уведомлений «появилось новое» — съел бы его (`seen` общий между проверками).
#[test]
fn unusual_connection_stays_in_every_report() {
    let found = || Analysis {
        unusual: vec![Unusual {
            label: Label::UnsignedUnusualOutbound,
            path: None,
            key: "UnsignedUnusualOutbound|<no-path>|443".into(),
        }],
        unverified: false,
    };
    // Как настоящий `network::scan`: анализ, затем `fresh` по переданному множеству «виденного».
    let scan = |_: &[ProcessInfo], seen: &mut HashSet<String>| Ok(network::fresh(seen, found()));
    let live = LiveReport::new();
    let unusual = |r: &ScanReport| {
        r.events()
            .iter()
            .filter(|e| e.kind() == EventKind::UnusualConnection)
            .count()
    };
    for round in 1..=3 {
        let mut parts = Parts {
            other: base(),
            ..Parts::default()
        };
        parts.other.extend(
            inventory_parts(
                Ok(inventory(true)),
                Ok(proc_list(3, 0)),
                scan,
                NOW,
                &Identity::default(),
                ids(),
            )
            .unwrap(),
        );
        let r = live
            .complete(parts, NOW, || {
                format!("00000000-0000-4000-8000-{round:012}")
            })
            .unwrap();
        assert_eq!(unusual(&r), 1, "проверка {round}");
    }
}

/// Перепроверка брандмауэра заменяет оценку в отчёте, который отдаёт служба по IPC.
#[test]
fn firewall_recheck_updates_the_report_served_over_ipc() {
    let s = scanner(|| Ok(inventory(true)), || Ok(proc_list(3, 0)));
    assert!(checked(&scan_once(&s), Component::Firewall));
    let at = s.live().stamp() + 1;
    let failed = part::failed(
        Component::Firewall,
        NOW,
        "00000000-0000-4000-8000-0000000000aa".into(),
    )
    .unwrap();
    s.live()
        .publish_firewall(at, failed, || "00000000-0000-4000-8000-0000000000bb".into())
        .unwrap()
        .expect("отчёт перестроен");
    let r = s.latest_report().report.unwrap();
    assert!(!checked(&r, Component::Firewall));
}

fn ask(s: &Scanner, command: IpcCommand) -> guardian_shared_types::IpcResponse {
    let snap = guardian_ipc::new_uuid().unwrap();
    let (session, hello) = Session::new(&snap).unwrap();
    let req = IpcRequest::new(
        SchemaVersion::V20,
        hello.token().into(),
        hello.snapshot_id().into(),
        command,
        None,
    )
    .unwrap();
    let resp = session.answer(&serde_json::to_vec(&req).unwrap(), &snap, s);
    // Ответ проходит разбор клиента: то, что ушло по каналу, клиент примет.
    parse_ipc_response(&serde_json::to_string(&resp).unwrap()).unwrap()
}

#[test]
fn ipc_path_before_during_and_after_a_scan() {
    let (release, gate) = mpsc::channel::<()>();
    let gate = Mutex::new(gate);
    let live = Arc::new(LiveReport::new());
    let s = Scanner::new(
        live,
        Box::new(move |run| {
            run_stages(
                2,
                |i, parts| {
                    if i == 0 {
                        // Первый этап ждёт разрешения: проверка «идёт».
                        let _ = gate.lock().unwrap().recv_timeout(WAIT);
                        parts.other.extend(base());
                    }
                    Ok(())
                },
                run,
            )
        }),
        Box::new(|_| {}),
    );

    // Ничего не строилось — не «в порядке».
    assert_eq!(
        report_info(&ask(&s, IpcCommand::LatestReport))
            .unwrap()
            .state,
        ReportState::NoReport
    );
    assert_eq!(
        report_info(&ask(&s, IpcCommand::CancelScan)).unwrap().state,
        ReportState::NotRunning
    );
    assert_eq!(
        report_info(&ask(&s, IpcCommand::Rescan)).unwrap().state,
        ReportState::ScanStarted
    );
    // Запросы сливаются: вторая проверка не запускается, ответ — «уже идёт» с прогрессом.
    let again = report_info(&ask(&s, IpcCommand::Rescan)).unwrap();
    assert_eq!(
        (again.state, again.report),
        (ReportState::ScanRunning, None)
    );
    let running = report_info(&ask(&s, IpcCommand::LatestReport)).unwrap();
    assert_eq!(running.state, ReportState::ScanRunning);
    assert!(running.progress.is_some() && running.report.is_none());
    release.send(()).unwrap();
    assert!(s.wait_idle(WAIT));
    let done = report_info(&ask(&s, IpcCommand::LatestReport)).unwrap();
    assert_eq!(done.state, ReportState::Report);
    assert!(done.report.is_some_and(|r| r.truncated().is_none()) && done.progress.is_none());
    // Слишком часто: следующая проверка — не раньше минимального интервала.
    assert_eq!(
        report_info(&ask(&s, IpcCommand::Rescan)).unwrap().state,
        ReportState::TooOften
    );
}

/// Отменённая проверка не заменяет прошлый полный отчёт и не выдаётся за завершённую; отмена останавливает работу
/// между этапами; проверка после отменённой отмене не поддаётся и доходит до конца.
#[test]
fn canceled_scan_keeps_previous_report_and_stops_between_stages() {
    let (release, gate) = mpsc::channel::<()>();
    let (started_tx, started) = mpsc::channel::<()>();
    let (gate, started_tx) = (Mutex::new(gate), Mutex::new(started_tx));
    let (calls, stages_run) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (c, r) = (calls.clone(), stages_run.clone());
    let s = Scanner::with_interval(
        Arc::new(LiveReport::new()),
        Box::new(move |run| {
            let first = c.fetch_add(1, Ordering::Relaxed) == 0;
            run_stages(
                3,
                |i, parts| {
                    if first {
                        parts.other.extend(base());
                        return Ok(());
                    }
                    r.fetch_add(1, Ordering::Relaxed);
                    if i == 0 {
                        // Этап 0 ждёт разрешения: за это время приходит отмена.
                        let _ = started_tx.lock().unwrap().send(());
                        let _ = gate.lock().unwrap().recv_timeout(WAIT);
                    }
                    Ok(())
                },
                run,
            )
        }),
        Box::new(|_| {}),
        Duration::ZERO, // интервал между проверками проверяется в `scan::tests`; здесь важны отмена и отчёт
    );
    let first = scan_once(&s);

    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    started.recv_timeout(WAIT).expect("этап 0 начался");
    assert_eq!(s.cancel_scan().state, ReportState::ScanCanceled);
    release.send(()).unwrap();
    assert!(s.wait_idle(WAIT));
    let a = s.latest_report();
    assert_eq!(a.state, ReportState::ScanCanceled, "{a:?}");
    assert_eq!(
        a.report.as_ref(),
        Some(&first),
        "прошлый полный отчёт на месте"
    );
    assert_eq!(
        stages_run.load(Ordering::Relaxed),
        1,
        "этапы 1 и 2 не начаты"
    );

    // Следующая проверка отмене не поддаётся и завершается отчётом.
    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    started.recv_timeout(WAIT).expect("этап 0 начался");
    assert_eq!(s.cancel_scan().state, ReportState::ScanRunning);
    release.send(()).unwrap();
    assert!(s.wait_idle(WAIT));
    let b = s.latest_report();
    assert_eq!(b.state, ReportState::Report, "{b:?}");
    assert_ne!(b.report.unwrap().report_id(), first.report_id());
}

#[test]
fn failed_scan_is_failed_not_clean() {
    let s = Scanner::new(
        Arc::new(LiveReport::new()),
        Box::new(|_| Outcome::Failed),
        Box::new(|_| {}),
    );
    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    assert!(s.wait_idle(WAIT));
    let a = s.latest_report();
    assert_eq!((a.state, a.report), (ReportState::ScanFailed, None));
}

#[test]
fn panic_in_collector_does_not_wedge_the_service() {
    let s = Scanner::new(
        Arc::new(LiveReport::new()),
        Box::new(|_| panic!("сборщик упал")),
        Box::new(|_| {}),
    );
    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    assert!(s.wait_idle(WAIT), "проверка помечена оконченной");
    assert_eq!(s.latest_report().state, ReportState::ScanFailed);
}

/// T-0095: HKLM прочитан целиком, но пользовательские источники не читаются — Autostart и Program неполны
/// (не «проверены»), пока признаки не включены (T-0080); находки по прочитанному остаются.
#[test]
fn unread_user_sources_make_autostart_and_program_incomplete() {
    let s = scanner(|| Ok(inventory(true)), || Ok(proc_list(3, 0)));
    let r = scan_once(&s);
    for (c, read) in [
        (Component::Autostart, autostart::USER_SOURCES_COLLECTED),
        (Component::Program, programs::USER_SOURCE_COLLECTED),
    ] {
        assert_eq!(r.incomplete_components().contains(&c), !read, "{c:?}");
        assert_eq!(checked(&r, c), read, "{c:?}");
    }
    // Неизвестно ≠ здорово: статус не «Ok», а у движка `complete = false`.
    assert_ne!(r.status(), ReportStatus::Ok);
    let a = assess(&r, &[], &Weights::builtin(), &RiskConfig::builtin());
    assert_eq!(
        a.complete,
        autostart::USER_SOURCES_COLLECTED && programs::USER_SOURCE_COLLECTED
    );
    // Постоянная неполнота: Autostart обязателен → категория не ниже Medium, Score не 100.
    if !autostart::USER_SOURCES_COLLECTED {
        assert!(a.overall >= Category::Medium);
        assert!(r.score() < 100);
    }
}
