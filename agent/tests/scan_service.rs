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
use guardian_agent::scan::{inventory_parts, run_stages, Outcome, Scanner, Stage, Steps};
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

/// Четыре обязательных компонента проверены (как после настоящих этапов до программ); остальное — из `inventory_parts`.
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
        incomplete: autostart::incomplete()
            .filter(|_| c == Component::Autostart)
            .map(|r| (c, r))
            .into_iter()
            .collect(),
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

fn inventory_steps(
    st: &mut Steps<'_>,
    programs: fn() -> io::Result<Inventory>,
    procs: fn() -> io::Result<Vec<ProcessInfo>>,
    scan: fn(&[ProcessInfo], &mut HashSet<String>) -> io::Result<Analysis>,
) -> Result<Parts, guardian_agent::scan::Stop> {
    let mut parts = Parts {
        other: base(),
        ..Parts::default()
    };
    parts.other.extend(inventory_parts(
        st,
        programs,
        procs,
        scan,
        NOW,
        Arc::new(Identity::default()),
    )?);
    Ok(parts)
}

/// Сканер с заданным результатом сбора программ/процессов (путь службы: `inventory_parts` → `LiveReport`).
fn scanner(
    programs: fn() -> io::Result<Inventory>,
    procs: fn() -> io::Result<Vec<ProcessInfo>>,
) -> Scanner {
    let live = Arc::new(LiveReport::new());
    Scanner::new(
        live,
        Box::new(move |run| run_stages(run, 3, |st| inventory_steps(st, programs, procs, no_conn))),
        Box::new(|_| {}),
    )
}

fn scan_once(s: &Scanner) -> ScanReport {
    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    assert!(s.wait_idle(WAIT), "проверка не закончилась");
    let a = s.latest_report("");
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
    fn found() -> Analysis {
        Analysis {
            unusual: vec![Unusual {
                label: Label::UnsignedUnusualOutbound,
                path: None,
                key: "UnsignedUnusualOutbound|<no-path>|443".into(),
                foreign: false,
            }],
            unverified: false,
        }
    }
    // Как настоящий `network::scan`: анализ, затем `fresh` по переданному множеству «виденного».
    fn scan(_: &[ProcessInfo], seen: &mut HashSet<String>) -> io::Result<Analysis> {
        Ok(network::fresh(seen, found()))
    }
    let live = LiveReport::new();
    let unusual = |r: &ScanReport| {
        r.events()
            .iter()
            .filter(|e| e.kind() == EventKind::UnusualConnection)
            .count()
    };
    for round in 1..=3 {
        let Outcome::Done(mut parts) = run_stages(&Default::default(), 3, |st| {
            inventory_steps(st, || Ok(inventory(true)), || Ok(proc_list(3, 0)), scan)
        }) else {
            panic!("проверка не завершилась")
        };
        // Соединения — данные пользователя (УГ-13): их видит владелец.
        const ME: &str = "S-1-5-21-1-2-3-1001";
        parts.owner = guardian_agent::owner::Owner::new(Some(ME.into()), vec![]);
        let r = live
            .complete(parts, NOW, || {
                format!("00000000-0000-4000-8000-{round:012}")
            })
            .unwrap()
            .for_viewer(ME);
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
    let r = s.latest_report("").report.unwrap();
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
    let gate = Arc::new(Mutex::new(gate));
    let live = Arc::new(LiveReport::new());
    let s = Scanner::new(
        live,
        Box::new(move |run| {
            let gate = gate.clone();
            run_stages(run, 2, |st| {
                // Первый этап ждёт разрешения: проверка «идёт».
                st.run(Stage::Defender, WAIT, move || {
                    let _ = gate.lock().unwrap().recv_timeout(WAIT);
                    Ok(())
                })?;
                st.run(Stage::Firewall, WAIT, || Ok(()))?;
                Ok(Parts {
                    other: base(),
                    ..Parts::default()
                })
            })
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

/// Отменённая проверка не заменяет прошлый полный отчёт и не выдаётся за завершённую; отмена действует, пока идёт
/// этап, и следующие этапы не начинаются; проверка после отменённой отмене не поддаётся и доходит до конца.
#[test]
fn canceled_scan_keeps_previous_report_and_stops_between_stages() {
    let (release, gate) = mpsc::channel::<()>();
    let (started_tx, started) = mpsc::channel::<()>();
    let (gate, started_tx) = (Arc::new(Mutex::new(gate)), Arc::new(Mutex::new(started_tx)));
    let (calls, stages_run) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (c, r) = (calls.clone(), stages_run.clone());
    let s = Scanner::with_interval(
        Arc::new(LiveReport::new()),
        Box::new(move |run| {
            let first = c.fetch_add(1, Ordering::Relaxed) == 0;
            run_stages(run, 3, |st| {
                if !first {
                    for i in 0..3 {
                        let (r, gate, started_tx) = (r.clone(), gate.clone(), started_tx.clone());
                        st.run(
                            [Stage::Defender, Stage::Firewall, Stage::Autostart][i],
                            WAIT,
                            move || {
                                r.fetch_add(1, Ordering::Relaxed);
                                if i == 0 {
                                    // Этап 0 ждёт разрешения: за это время приходит отмена.
                                    let _ = started_tx.lock().unwrap().send(());
                                    let _ = gate.lock().unwrap().recv_timeout(WAIT);
                                }
                                Ok(())
                            },
                        )?;
                    }
                }
                Ok(Parts {
                    other: base(),
                    ..Parts::default()
                })
            })
        }),
        Box::new(|_| {}),
        Duration::ZERO, // интервал между проверками проверяется в `scan::tests`; здесь важны отмена и отчёт
    );
    let first = scan_once(&s);

    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    started.recv_timeout(WAIT).expect("этап 0 начался");
    assert_eq!(s.cancel_scan().state, ReportState::ScanCanceled);
    // Отмена не ждёт, пока этап 0 доработает.
    assert!(s.wait_idle(WAIT));
    let a = s.latest_report("");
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
    release.send(()).unwrap(); // брошенный этап 0 дорабатывает сам
    wait_stages_free(&s); // пока его поток жив, место занято и следующая проверка этап 0 не запустит

    // Следующая проверка отмене не поддаётся и завершается отчётом.
    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    started.recv_timeout(WAIT).expect("этап 0 начался");
    assert_eq!(s.cancel_scan().state, ReportState::ScanRunning);
    release.send(()).unwrap();
    assert!(s.wait_idle(WAIT));
    let b = s.latest_report("");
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
    let a = s.latest_report("");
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
    assert_eq!(s.latest_report("").state, ReportState::ScanFailed);
}

/// Путь службы при сбое и зависании этапа: ошибка схемы, паника и зависание дают `check_failed` только своему
/// компоненту, отчёт сохраняется; отмена действует во время зависшего этапа; следующая проверка проходит без
/// перезапуска.
#[test]
fn broken_or_hung_stage_fails_only_its_component_and_next_scan_runs() {
    let (release, gate) = mpsc::channel::<()>();
    let gate = Arc::new(Mutex::new(gate));
    let (started_tx, started) = mpsc::channel::<()>();
    let hang_limit = Arc::new(Mutex::new(Duration::from_millis(50)));
    let (g, l) = (gate.clone(), hang_limit.clone());
    let s = Scanner::with_interval(
        Arc::new(LiveReport::new()),
        Box::new(move |run| {
            let (gate, limit) = (g.clone(), *l.lock().unwrap());
            let started_tx = started_tx.clone();
            run_stages(run, 4, |st| {
                let ok = |c| {
                    move || {
                        Ok(ReportPart {
                            checked: Some(c),
                            ..ReportPart::default()
                        })
                    }
                };
                let schema_error = || {
                    Err(guardian_shared_types::Subject::new(String::new(), None, None).unwrap_err())
                };
                let mut parts = Parts::default();
                parts.other.push(st.part(
                    Stage::Defender,
                    Component::Defender,
                    WAIT,
                    NOW,
                    schema_error,
                )?);
                parts.other.push(st.part(
                    Stage::WindowsUpdate,
                    Component::WindowsUpdate,
                    WAIT,
                    NOW,
                    || panic!("сборщик упал"),
                )?);
                let hung = st.part(
                    Stage::Firewall,
                    Component::Firewall,
                    limit,
                    NOW,
                    move || {
                        let _ = started_tx.send(());
                        // Как зависший запрос WMI.
                        let _ = gate.lock().unwrap().recv_timeout(WAIT);
                        ok(Component::Firewall)()
                    },
                )?;
                parts.firewall = Some((0, hung));
                parts.other.push(st.part(
                    Stage::Autostart,
                    Component::Autostart,
                    WAIT,
                    NOW,
                    ok(Component::Autostart),
                )?);
                Ok(parts)
            })
        }),
        Box::new(|_| {}),
        Duration::ZERO,
    );
    let failed = |r: &ScanReport, c| {
        !checked(r, c)
            && r.events()
                .iter()
                .any(|e| e.kind() == EventKind::CheckFailed && e.component() == c)
    };
    let r = scan_once(&s);
    for c in [
        Component::Defender,
        Component::WindowsUpdate,
        Component::Firewall,
    ] {
        assert!(failed(&r, c), "{c:?}: «не удалось проверить»");
    }
    assert!(checked(&r, Component::Autostart), "остальные этапы прошли");

    // Зависший этап проверки 1 отпущен: у этапа одно место, пока его поток жив, новый не запускается.
    release.send(()).unwrap();
    wait_stages_free(&s);
    started
        .recv_timeout(WAIT)
        .expect("брандмауэр проверки 1 начался"); // забрать сигнал, чтобы ниже ждать новый

    // Отмена во время зависшего этапа (предел большой) срабатывает, не дожидаясь его.
    *hang_limit.lock().unwrap() = WAIT * 10;
    assert_eq!(s.rescan().state, ReportState::ScanStarted);
    started.recv_timeout(WAIT).expect("брандмауэр начался");
    assert_eq!(s.cancel_scan().state, ReportState::ScanCanceled);
    assert!(s.wait_idle(WAIT), "отмена не ждала зависший этап");
    assert_eq!(s.latest_report("").state, ReportState::ScanCanceled);

    // Следующая проверка — без перезапуска службы, хотя поток брандмауэра от отменённой ещё висит: брандмауэр
    // сразу «не удалось проверить» (второй поток не запускается), остальные этапы проходят.
    *hang_limit.lock().unwrap() = Duration::from_millis(50);
    assert_eq!(s.stage_threads(), 1);
    let again = scan_once(&s);
    assert!(failed(&again, Component::Firewall));
    assert!(checked(&again, Component::Autostart));
    assert_ne!(again.report_id(), r.report_id());
    assert_eq!(
        s.stage_threads(),
        1,
        "второй поток зависшего этапа не запущен"
    );
    release.send(()).unwrap();
    wait_stages_free(&s);
}

fn wait_stages_free(s: &Scanner) {
    let end = std::time::Instant::now() + WAIT;
    while s.stage_threads() > 0 && std::time::Instant::now() < end {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(s.stage_threads(), 0, "зависшие потоки не кончились");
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

/// T-0146: облако — отдельный поток со своим транспортом; сеть, которая висит и падает, не задерживает локальную
/// проверку и не меняет её итог.
#[test]
fn cloud_network_failure_does_not_affect_local_scan() {
    use guardian_agent::cloud_auth::Credentials;
    use guardian_agent::cloud_client::{
        self, Config, Endpoint, NetError, Response, Transport, Vault,
    };

    // Сообщает о попытке и «висит», пока тест не бросит отправителя `hang`, затем обрыв.
    struct Down(mpsc::Sender<()>, mpsc::Receiver<()>);
    impl Transport for Down {
        fn post(&self, _: &str, _: &[(&str, String)], _: &[u8]) -> Result<Response, NetError> {
            let _ = self.0.send(());
            let _ = self.1.recv();
            Err(NetError::Network)
        }
    }
    struct NoVault;
    impl Vault for NoVault {
        fn load(&self) -> io::Result<Option<Credentials>> {
            Ok(None)
        }
        fn save(&self, _: &Credentials) -> io::Result<()> {
            Ok(())
        }
    }

    let summary = |r: &ScanReport| {
        (
            r.score(),
            r.status(),
            r.checked_components().to_vec(),
            r.incomplete_components().to_vec(),
            r.incomplete_reasons().to_vec(),
            r.findings().len(),
        )
    };
    let collect = || scanner(|| Ok(inventory(true)), || Ok(proc_list(3, 0)));
    let offline = summary(&scan_once(&collect()));

    let (called, calls) = mpsc::channel();
    let (hang, hung) = mpsc::channel::<()>();
    let on = Config {
        enabled: true,
        url: "https://cloud.guardian.invalid",
    };
    let transport = move |_: &Endpoint| Some(Down(called, hung));
    let worker =
        cloud_client::start(&on, transport, NoVault, |_| {}).expect("поток облака запущен");
    // Сначала попытка, потом проверка: иначе под нагрузкой проверка кончается раньше, чем поток облака начал.
    calls
        .recv_timeout(WAIT)
        .expect("облако действительно пыталось");
    let t = std::time::Instant::now();
    let with_cloud_down = summary(&scan_once(&collect()));
    assert!(t.elapsed() < WAIT);
    assert_eq!(
        with_cloud_down, offline,
        "итог проверки не зависит от облака"
    );
    drop(worker);
    drop(hang); // отпустить «сеть»
}

/// T-0146: облако — отдельный поток со своим транспортом; сеть, которая висит и падает, не задерживает локальную
/// проверку и не меняет её итог.
#[test]
fn t0237_repro_old() {
    use guardian_agent::cloud_auth::Credentials;
    use guardian_agent::cloud_client::{
        self, Config, Endpoint, NetError, Response, Transport, Vault,
    };

    // Сообщает о попытке и «висит», пока тест не бросит отправителя `hang`, затем обрыв.
    struct Down(mpsc::Sender<()>, mpsc::Receiver<()>);
    impl Transport for Down {
        fn post(&self, _: &str, _: &[(&str, String)], _: &[u8]) -> Result<Response, NetError> {
            let _ = self.0.send(());
            let _ = self.1.recv();
            Err(NetError::Network)
        }
    }
    struct NoVault;
    impl Vault for NoVault {
        fn load(&self) -> io::Result<Option<Credentials>> {
            Ok(None)
        }
        fn save(&self, _: &Credentials) -> io::Result<()> {
            Ok(())
        }
    }

    let summary = |r: &ScanReport| {
        (
            r.score(),
            r.status(),
            r.checked_components().to_vec(),
            r.incomplete_components().to_vec(),
            r.incomplete_reasons().to_vec(),
            r.findings().len(),
        )
    };
    let collect = || scanner(|| Ok(inventory(true)), || Ok(proc_list(3, 0)));
    let offline = summary(&scan_once(&collect()));

    let (called, calls) = mpsc::channel();
    let (hang, hung) = mpsc::channel::<()>();
    let on = Config {
        enabled: true,
        url: "https://cloud.guardian.invalid",
    };
    let transport = move |_: &Endpoint| {
        std::thread::sleep(Duration::from_secs(2));
        Some(Down(called, hung))
    };
    let worker =
        cloud_client::start(&on, transport, NoVault, |_| {}).expect("поток облака запущен");
    // Сначала попытка, потом проверка: иначе под нагрузкой проверка кончается раньше, чем поток облака начал.
    let t = std::time::Instant::now();
    let with_cloud_down = summary(&scan_once(&collect()));
    assert!(t.elapsed() < WAIT);
    assert_eq!(
        with_cloud_down, offline,
        "итог проверки не зависит от облака"
    );
    assert!(calls.try_recv().is_ok(), "старая проверка: сразу после");
    drop(worker);
    drop(hang); // отпустить «сеть»
}

/// T-0146: облако — отдельный поток со своим транспортом; сеть, которая висит и падает, не задерживает локальную
/// проверку и не меняет её итог.
#[test]
fn t0237_never_called() {
    use guardian_agent::cloud_auth::Credentials;
    use guardian_agent::cloud_client::{
        self, Config, Endpoint, NetError, Response, Transport, Vault,
    };

    // Сообщает о попытке и «висит», пока тест не бросит отправителя `hang`, затем обрыв.
    struct Down(mpsc::Sender<()>, mpsc::Receiver<()>);
    impl Transport for Down {
        fn post(&self, _: &str, _: &[(&str, String)], _: &[u8]) -> Result<Response, NetError> {
            let _ = self.0.send(());
            let _ = self.1.recv();
            Err(NetError::Network)
        }
    }
    struct NoVault;
    impl Vault for NoVault {
        fn load(&self) -> io::Result<Option<Credentials>> {
            Ok(None)
        }
        fn save(&self, _: &Credentials) -> io::Result<()> {
            Ok(())
        }
    }

    let summary = |r: &ScanReport| {
        (
            r.score(),
            r.status(),
            r.checked_components().to_vec(),
            r.incomplete_components().to_vec(),
            r.incomplete_reasons().to_vec(),
            r.findings().len(),
        )
    };
    let collect = || scanner(|| Ok(inventory(true)), || Ok(proc_list(3, 0)));
    let offline = summary(&scan_once(&collect()));

    let (called, calls) = mpsc::channel();
    let (hang, hung) = mpsc::channel::<()>();
    let on = Config {
        enabled: true,
        url: "https://cloud.guardian.invalid",
    };
    let transport = move |_: &Endpoint| {
        drop(Down(called, hung));
        None::<Down>
    };
    let worker =
        cloud_client::start(&on, transport, NoVault, |_| {}).expect("поток облака запущен");
    // Сначала попытка, потом проверка: иначе под нагрузкой проверка кончается раньше, чем поток облака начал.
    calls
        .recv_timeout(WAIT)
        .expect("облако действительно пыталось");
    let t = std::time::Instant::now();
    let with_cloud_down = summary(&scan_once(&collect()));
    assert!(t.elapsed() < WAIT);
    assert_eq!(
        with_cloud_down, offline,
        "итог проверки не зависит от облака"
    );
    drop(worker);
    drop(hang); // отпустить «сеть»
}

/// Сбой сборщика SmartScreen (ошибка, паника, зависание): `check_failed` только у него, остальные проверки идут.
#[test]
fn broken_smartscreen_stage_does_not_stop_the_scan() {
    for kind in 0..3 {
        let s = Scanner::with_interval(
            Arc::new(LiveReport::new()),
            Box::new(move |run| {
                run_stages(run, 2, |st| {
                    let mut parts = Parts::default();
                    parts.other.push(st.part(
                        Stage::Smartscreen,
                        Component::Smartscreen,
                        if kind == 2 {
                            Duration::from_millis(50)
                        } else {
                            WAIT
                        },
                        NOW,
                        move || {
                            match kind {
                                0 => Err(guardian_shared_types::Subject::new(
                                    String::new(),
                                    None,
                                    None,
                                )
                                .unwrap_err()),
                                1 => panic!("сборщик упал"),
                                _ => {
                                    std::thread::sleep(Duration::from_millis(500));
                                    Ok(ReportPart::default())
                                }
                            }
                        },
                    )?);
                    parts.other.push(st.part(
                        Stage::Autostart,
                        Component::Autostart,
                        WAIT,
                        NOW,
                        || {
                            Ok(ReportPart {
                                checked: Some(Component::Autostart),
                                ..ReportPart::default()
                            })
                        },
                    )?);
                    Ok(parts)
                })
            }),
            Box::new(|_| {}),
            Duration::ZERO,
        );
        let r = scan_once(&s);
        assert!(!checked(&r, Component::Smartscreen), "{kind}");
        assert!(r.findings().iter().any(|f| f.rule_id() == "CHK-005"));
        assert!(checked(&r, Component::Autostart), "{kind}");
        wait_stages_free(&s);
    }
}
