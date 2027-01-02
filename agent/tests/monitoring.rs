//! Фоновый мониторинг (T-0037): изменения относительно базового состояния, перезагрузка, сон, отсутствие сети.
//! Сборщики подменены: проверяется то, что служба делает с их результатами.
use guardian_agent::anonymize::Identity;
use guardian_agent::autostart::{self, RawEntry, Snapshot, Source};
use guardian_agent::baseline::{Baseline, RECENT_SECS};
use guardian_agent::monitor::{self, Schedule, Signal, INTERVAL, RESUME_DELAY, START_DELAY};
use guardian_agent::programs::{self, Inventory, MissingSource, RawProgram};
use guardian_agent::report_state::{LiveReport, Parts};
use guardian_agent::report_store::RETENTION_DAYS;
use guardian_agent::scan::{inventory_parts, run_stages, Outcome, Run, Scanner};
use guardian_ipc::ReportBackend;
use guardian_shared_types::{Component, EventKind, IncompleteReason, ProgramSource, SecurityEvent};
use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

const DAY0: u64 = 1_790_000_000;

fn ids() -> impl FnMut() -> String {
    static N: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
    || {
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        format!("00000000-0000-4000-8000-{n:012}")
    }
}

fn snap(names: &[&str], failed: Vec<Source>) -> Snapshot {
    let raw = names
        .iter()
        .map(|n| RawEntry {
            source: Source::RunHklm,
            name: (*n).into(),
            command: Some(format!("\"C:\\Program Files\\{n}\\{n}.exe\"")),
            content: None,
        })
        .collect();
    autostart::normalize(raw, failed)
}

fn inv(names: &[&str], missing: Vec<MissingSource>) -> Inventory {
    let raw = names
        .iter()
        .map(|n| RawProgram {
            key_name: (*n).into(),
            display_name: Some((*n).into()),
            source: Some(ProgramSource::Machine),
            ..RawProgram::default()
        })
        .collect();
    Inventory {
        programs: programs::normalize(raw),
        missing,
    }
}

fn autostart_at(b: &Baseline, s: &Snapshot, at: u64) -> Vec<SecurityEvent> {
    autostart::report_part(b, s, at, None, &Identity::default(), ids())
        .unwrap()
        .events
}

fn programs_at(b: &Baseline, i: &Inventory, at: u64) -> Vec<SecurityEvent> {
    programs::changes(b, i, at, &Identity::default(), ids())
        .unwrap()
        .0
}

fn names(ev: &[SecurityEvent]) -> Vec<&str> {
    ev.iter()
        .filter_map(|e| e.subject())
        .map(|s| s.name())
        .collect()
}

fn file(tag: &str) -> std::path::PathBuf {
    let d = std::env::temp_dir().join(format!("guardian-baseline-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d.join("baseline.json")
}

fn cleanup(file: &std::path::Path) {
    let _ = std::fs::remove_dir_all(file.parent().unwrap());
}

#[test]
fn first_scan_is_the_baseline_then_new_items_become_events() {
    let b = Baseline::in_memory();
    assert!(autostart_at(&b, &snap(&["a"], vec![]), DAY0).is_empty());
    assert!(programs_at(&b, &inv(&["p"], vec![]), DAY0).is_empty());

    let ev = autostart_at(&b, &snap(&["a", "evil"], vec![]), DAY0 + 60);
    assert_eq!(names(&ev), ["evil"]);
    assert_eq!(ev[0].kind(), EventKind::AutostartAdded);
    let ev = programs_at(&b, &inv(&["p", "Toolbar"], vec![]), DAY0 + 60);
    assert_eq!(names(&ev), ["Toolbar"]);
    assert_eq!(ev[0].kind(), EventKind::ProgramInstalled);
    assert_eq!(ev[0].component(), Component::Program);
}

/// Перезагрузка: новый экземпляр читает тот же файл и видит то, что изменилось, пока служба не работала. Событие то
/// же самое (id и время) в каждой проверке — иначе десктоп уведомлял бы повторно, — и пропадает через сутки
/// после передачи приложению.
#[test]
fn baseline_survives_restart_and_event_is_stable_for_a_day() {
    let path = file("restart");
    let b = Baseline::load(&path);
    autostart_at(&b, &snap(&["a"], vec![]), DAY0);
    programs_at(&b, &inv(&["p"], vec![]), DAY0);
    drop(b);

    let b = Baseline::load(&path);
    let first = autostart_at(&b, &snap(&["a", "new"], vec![]), DAY0 + 100);
    let prog = programs_at(&b, &inv(&["p", "New"], vec![]), DAY0 + 100);
    assert_eq!((first.len(), prog.len()), (1, 1));
    drop(b);

    let b = Baseline::load(&path);
    let again = autostart_at(&b, &snap(&["a", "new"], vec![]), DAY0 + 200);
    assert_eq!(again, first);
    assert_eq!(
        programs_at(&b, &inv(&["p", "New"], vec![]), DAY0 + 200),
        prog
    );

    // Сутки идут с передачи отчёта приложению (T-0149).
    b.events_delivered(&first, DAY0 + 100);
    b.events_delivered(&prog, DAY0 + 100);
    let later = DAY0 + 100 + RECENT_SECS;
    assert!(autostart_at(&b, &snap(&["a", "new"], vec![]), later).is_empty());
    assert!(programs_at(&b, &inv(&["p", "New"], vec![]), later).is_empty());

    // На диске — только хеши: ни имён, ни путей.
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        !text.contains("new") && !text.contains("Program Files"),
        "{text}"
    );
    cleanup(&path);
}

/// Непрочитанный источник не даёт ни базу, ни ложные «новые» после восстановления, ни забывание записей.
#[test]
fn unread_source_neither_forgets_nor_invents_changes() {
    let b = Baseline::in_memory();
    let unread = vec![Source::RunHklm];
    assert!(autostart_at(&b, &snap(&[], unread.clone()), DAY0)
        .iter()
        .all(|e| e.kind() == EventKind::CheckFailed));
    assert!(autostart_at(&b, &snap(&["a"], vec![]), DAY0 + 1).is_empty());
    autostart_at(&b, &snap(&[], unread), DAY0 + 2);
    assert!(autostart_at(&b, &snap(&["a"], vec![]), DAY0 + 3).is_empty());

    let missing = vec![MissingSource::Hklm32];
    assert!(programs_at(&b, &inv(&["p"], missing.clone()), DAY0).is_empty());
    assert!(programs_at(&b, &inv(&["p", "q"], vec![]), DAY0 + 1).is_empty());
    assert!(programs_at(&b, &inv(&["p"], missing), DAY0 + 2).is_empty());
    assert!(programs_at(&b, &inv(&["p", "q"], vec![]), DAY0 + 3).is_empty());
}

#[test]
fn hidden_entries_are_not_new_software() {
    let b = Baseline::in_memory();
    programs_at(&b, &inv(&["p"], vec![]), DAY0);
    let mut i = inv(&["p"], vec![]);
    i.programs.extend(programs::normalize(vec![RawProgram {
        key_name: "KB5000000".into(),
        display_name: Some("Update".into()),
        source: Some(ProgramSource::Machine),
        ..RawProgram::default()
    }]));
    assert!(programs_at(&b, &i, DAY0 + 1).is_empty());
}

#[test]
fn damaged_or_unwritable_baseline_does_not_stop_monitoring() {
    let path = file("damaged");
    std::fs::write(&path, b"{not json").unwrap();
    let b = Baseline::load(&path);
    assert!(autostart_at(&b, &snap(&["a"], vec![]), DAY0).is_empty());
    assert_eq!(
        autostart_at(&b, &snap(&["a", "b"], vec![]), DAY0 + 1).len(),
        1
    );

    let b = Baseline::load(path.join("no-such-dir").join("baseline.json"));
    autostart_at(&b, &snap(&["a"], vec![]), DAY0);
    assert_eq!(
        autostart_at(&b, &snap(&["a", "b"], vec![]), DAY0 + 1).len(),
        1
    );
    cleanup(&path);
}

#[test]
fn schedule_runs_after_start_then_every_interval() {
    let t = Instant::now();
    let mut s = Schedule::new(t);
    assert!(!s.due(t));
    assert!(s.due(t + START_DELAY));
    s.started(t + START_DELAY);
    assert!(!s.due(t + START_DELAY + INTERVAL - Duration::from_secs(1)));
    assert!(s.due(t + START_DELAY + INTERVAL));
}

/// Сон: пробуждение приносит одну скорую проверку, сколько бы событий питания ни пришло и сколько бы часов ни прошло
/// (пропущенные интервалы не догоняются).
#[test]
fn resume_and_long_sleep_give_exactly_one_scan() {
    let t = Instant::now();
    let mut s = Schedule::new(t);
    s.started(t);
    let wake = t + Duration::from_secs(60);
    s.resumed(wake);
    s.resumed(wake + Duration::from_secs(2)); // ResumeSuspend после ResumeAutomatic
    assert!(!s.due(wake));
    assert!(s.due(wake + RESUME_DELAY));

    let next_day = t + Duration::from_secs(16 * 3600);
    assert!(s.due(next_day));
    s.started(next_day);
    assert!(!s.due(next_day + Duration::from_secs(1)));
}

/// Цикл: пробуждение ускоряет проверку, отказ (проверка уже идёт) повторяется, остановка не виснет.
#[test]
fn loop_reacts_to_resume_retries_and_stops() {
    let (tx, rx) = mpsc::channel();
    let (seen_tx, seen_rx) = mpsc::channel();
    let fast = monitor::Timing {
        start: Duration::from_secs(3600),
        interval: Duration::from_secs(3600),
        resume: Duration::from_millis(20),
        retry: Duration::from_millis(20),
    };
    let h = std::thread::spawn(move || {
        let mut refused = false;
        monitor::run(&rx, Duration::from_millis(5), fast, move || {
            let started = refused;
            refused = true;
            seen_tx.send(started).unwrap();
            started
        })
    });
    assert!(seen_rx.recv_timeout(Duration::from_millis(100)).is_err());
    tx.send(Signal::Resumed).unwrap();
    let wait = Duration::from_secs(5);
    assert!(!seen_rx.recv_timeout(wait).unwrap());
    assert!(seen_rx.recv_timeout(wait).unwrap());
    tx.send(Signal::Stop).unwrap();
    h.join().unwrap();
}

/// Нет сети: сборщик соединений не удался — это только его `check_failed`, изменения всё равно замечаются, и
/// расписанию сеть не нужна (сигналы — только питание и часы).
#[test]
fn offline_network_stage_failure_does_not_hide_changes() {
    let base = Baseline::in_memory();
    programs_at(&base, &inv(&["p"], vec![]), DAY0);
    let now = inv(&["p", "Toolbar"], vec![]);
    let seen = now.clone();
    let out = run_stages(&Run::default(), 3, move |st| {
        let parts = inventory_parts(
            st,
            move || Ok(now),
            || Ok(vec![]),
            |_, _| Err(std::io::ErrorKind::NetworkDown.into()),
            "2026-12-20T10:00:00Z",
            std::sync::Arc::new(Identity::default()),
        )?;
        Ok(Parts {
            firewall: None,
            other: parts,
            defender: None,
            vulnerabilities: None,
            owner: Default::default(),
        })
    });
    let Outcome::Done(parts) = out else {
        panic!("проверка не завершилась")
    };
    assert!(parts
        .other
        .iter()
        .flat_map(|p| &p.events)
        .any(|e| e.component() == Component::Network && e.kind() == EventKind::CheckFailed));
    assert_eq!(names(&programs_at(&base, &seen, DAY0 + 1)), ["Toolbar"]);
}

/// Имя программы — недоверенный ввод: метки вместо имени пользователя удлиняют его сверх предела схемы — это не
/// должно ронять проверку и не должно прятать новую программу.
#[test]
fn name_that_breaks_the_schema_after_redaction_is_still_reported() {
    let ident = Identity {
        users: vec!["bob".into()],
        ..Identity::default()
    };
    let b = Baseline::in_memory();
    programs_at(&b, &inv(&["p"], vec![]), DAY0);
    let long = "bob ".repeat(64);
    let (ev, _) =
        programs::changes(&b, &inv(&["p", &long], vec![]), DAY0 + 1, &ident, ids()).unwrap();
    assert_eq!(names(&ev), ["<invalid>"]);
}

/// Новых программ больше предела: событий не больше предела, и это видно как «неполно», а не молчаливая обрезка.
#[test]
fn too_many_new_programs_are_reported_as_incomplete() {
    let b = Baseline::in_memory();
    programs_at(&b, &inv(&[], vec![]), DAY0);
    let max = autostart::MAX_ADDED_EVENTS;
    let many: Vec<String> = (0..=max).map(|i| format!("p{i}")).collect();
    let many: Vec<&str> = many.iter().map(String::as_str).collect();
    let run = |n: usize| {
        programs::changes(
            &b,
            &inv(&many[..n], vec![]),
            DAY0 + 1,
            &Identity::default(),
            ids(),
        )
        .unwrap()
    };
    let (ev, over) = run(max);
    assert_eq!((ev.len(), over), (max, false));
    let (ev, over) = run(max + 1);
    assert_eq!((ev.len(), over), (max, true));
}

// --- Сброс базы (T-0148) ---

const REPORT_FILE: &str = "report-22222222-2222-4222-8222-222222222222.json";

thread_local! {
    static JOURNAL: std::cell::RefCell<Vec<&'static str>> = const { std::cell::RefCell::new(Vec::new()) };
}

fn load_journaled(path: &std::path::Path) -> (Baseline, Vec<&'static str>) {
    JOURNAL.take();
    let b = Baseline::load_logged(path, |m| JOURNAL.with_borrow_mut(|j| j.push(m)));
    (b, JOURNAL.take())
}

/// Каталог отчётов: прежний отчёт есть, а что с `baseline.json` — решает вызывающий.
fn used_dir(tag: &str) -> std::path::PathBuf {
    let path = file(tag);
    std::fs::write(path.with_file_name(REPORT_FILE), b"{}").unwrap();
    path
}

/// Причины неполноты в отчёте, собранном из одной отметки базы.
fn gaps(b: &Baseline) -> Vec<(Component, IncompleteReason)> {
    let report = LiveReport::new()
        .complete(
            Parts {
                firewall: None,
                other: vec![b.reset_part()],
                defender: None,
                vulnerabilities: None,
                owner: Default::default(),
            },
            "2026-12-24T10:00:00Z",
            ids(),
        )
        .unwrap();
    report
        .for_viewer("")
        .incomplete_reasons()
        .iter()
        .map(|g| (g.component(), g.reason()))
        .collect()
}

fn assert_reset(b: &Baseline) {
    let got = gaps(b);
    for c in [Component::Autostart, Component::Program] {
        assert!(
            got.contains(&(c, IncompleteReason::BaselineReset)),
            "{got:?}"
        );
    }
}

#[test]
fn deleted_baseline_is_reported_as_reset() {
    let path = used_dir("deleted");
    let (b, journal) = load_journaled(&path);
    assert_reset(&b);
    assert_eq!(journal, ["baseline: missing, starting over"]);
    cleanup(&path);
}

#[test]
fn damaged_baseline_is_reported_as_reset() {
    let path = file("damaged-reset");
    std::fs::write(&path, b"{not json").unwrap();
    let (b, journal) = load_journaled(&path);
    assert_reset(&b);
    assert_eq!(journal, ["baseline: damaged, starting over"]);
    cleanup(&path);
}

#[test]
fn unreadable_baseline_is_reported_as_reset() {
    let path = file("unreadable");
    std::fs::create_dir(&path).unwrap(); // вместо файла каталог: не читается и не NotFound
    let (b, journal) = load_journaled(&path);
    assert_reset(&b);
    assert_eq!(
        journal,
        ["baseline: unreadable, starting over", "baseline: not saved"]
    );
    assert!(path.is_dir());
    assert_eq!(std::fs::read_dir(&path).unwrap().count(), 0);
    cleanup(&path);
}

/// Ссылка на каталог: на Windows — junction (без прав администратора), на Unix — symlink.
fn link_dir(target: &std::path::Path, link: &std::path::Path) {
    #[cfg(unix)]
    std::os::unix::fs::symlink(target, link).unwrap();
    #[cfg(windows)]
    assert!(std::process::Command::new("cmd")
        .args(["/c", "mklink", "/J"])
        .args([link, target])
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap()
        .success());
}

/// Каталог с одним файлом вне базы: цель junction, в которую служба ничего не пишет.
fn outside_dir(path: &std::path::Path) -> std::path::PathBuf {
    let d = path.with_file_name("outside");
    std::fs::create_dir(&d).unwrap();
    std::fs::write(d.join("keep.txt"), b"keep").unwrap();
    d
}

fn assert_outside_untouched(d: &std::path::Path) {
    assert_eq!(std::fs::read_dir(d).unwrap().count(), 1);
    assert_eq!(std::fs::read(d.join("keep.txt")).unwrap(), b"keep");
}

#[test]
fn junction_instead_of_baseline_is_reset_and_target_is_untouched() {
    let path = file("junction");
    let outside = outside_dir(&path);
    link_dir(&outside, &path);
    let (b, journal) = load_journaled(&path);
    assert_reset(&b);
    assert_eq!(journal[0], "baseline: unreadable, starting over");
    // Мониторинг работает и с базой в памяти.
    assert!(autostart_at(&b, &snap(&["a"], vec![]), DAY0).is_empty());
    assert_eq!(
        autostart_at(&b, &snap(&["a", "b"], vec![]), DAY0 + 1).len(),
        1
    );
    assert_outside_untouched(&outside);
    cleanup(&path);
}

/// Временный файл базы — ссылка: служба пишет не по ней, а в свой новый файл.
#[test]
fn linked_temporary_file_is_not_written_through() {
    for kind in ["hard", "symlink", "junction"] {
        let path = file(&format!("tmp-{kind}"));
        let tmp = path.with_file_name("baseline.json.tmp");
        let outside = outside_dir(&path);
        let keep = outside.join("keep.txt");
        match kind {
            "hard" => std::fs::hard_link(&keep, &tmp).unwrap(),
            "junction" => link_dir(&outside, &tmp),
            _ => {
                #[cfg(windows)]
                let made = std::os::windows::fs::symlink_file(&keep, &tmp);
                #[cfg(unix)]
                let made = std::os::unix::fs::symlink(&keep, &tmp);
                if cfg!(windows) && std::env::var_os("CI").is_none() && made.is_err() {
                    eprintln!("нет права на символьные ссылки — проверка пропущена");
                    cleanup(&path);
                    continue;
                }
                made.unwrap();
            }
        }
        let (_, journal) = load_journaled(&path);
        assert_outside_untouched(&outside);
        if kind == "junction" && cfg!(windows) {
            assert_eq!(journal, ["baseline: not saved"]);
        } else {
            assert!(journal.is_empty(), "{kind}: {journal:?}");
            assert!(std::fs::symlink_metadata(&path).unwrap().is_file());
            assert!(std::fs::symlink_metadata(&tmp).is_err());
        }
        cleanup(&path);
    }
}

/// База с одной записью `a` вне каталога отчётов: цель ссылки, которую служба не должна ни принять, ни изменить.
fn outside_baseline(path: &std::path::Path) -> (std::path::PathBuf, Vec<u8>) {
    let target = path.with_file_name("outside.json");
    autostart_at(&Baseline::load(&target), &snap(&["a"], vec![]), DAY0);
    let bytes = std::fs::read(&target).unwrap();
    (target, bytes)
}

/// На месте базы ссылка на `target`: сброс с записью в журнале, база по ссылке не принята, цель не изменена, а новая
/// база — свой обычный файл, который читается после перезапуска.
fn assert_link_is_replaced(path: &std::path::Path, target: &std::path::Path, bytes: &[u8]) {
    let (b, journal) = load_journaled(path);
    assert_reset(&b);
    assert_eq!(journal, ["baseline: unreadable, starting over"]);
    // Источник снимается заново: `b` — часть новой базы, а не изменение относительно базы по ссылке.
    assert!(autostart_at(&b, &snap(&["a", "b"], vec![]), DAY0 + 1).is_empty());
    assert_eq!(std::fs::read(target).unwrap(), bytes);
    assert!(std::fs::symlink_metadata(path).unwrap().is_file());

    let (b, journal) = load_journaled(path);
    assert!(journal.is_empty(), "{journal:?}");
    let ev = autostart_at(&b, &snap(&["a", "b", "c"], vec![]), DAY0 + 2);
    assert_eq!(names(&ev), ["c"]);
    assert_eq!(std::fs::read(target).unwrap(), bytes);
}

#[test]
fn hard_linked_baseline_is_reset_and_target_is_untouched() {
    let path = file("hardlink");
    let (target, bytes) = outside_baseline(&path);
    std::fs::hard_link(&target, &path).unwrap();
    assert_link_is_replaced(&path, &target, &bytes);
    cleanup(&path);
}

#[test]
fn symlinked_baseline_is_reset_and_target_is_untouched() {
    let path = file("symlink");
    let (target, bytes) = outside_baseline(&path);
    #[cfg(windows)]
    let made = std::os::windows::fs::symlink_file(&target, &path);
    #[cfg(unix)]
    let made = std::os::unix::fs::symlink(&target, &path);
    // На Windows без права SeCreateSymbolicLink ссылку не создать; в CI и на Linux тест обязателен.
    if cfg!(windows) && std::env::var_os("CI").is_none() && made.is_err() {
        eprintln!("нет права на символьные ссылки — проверка пропущена");
        return cleanup(&path);
    }
    made.unwrap();
    assert_link_is_replaced(&path, &target, &bytes);

    // Ссылка в никуда — тоже ссылка, а не «файла нет» (первый запуск).
    std::fs::remove_file(&path).unwrap();
    let nowhere = path.with_file_name("nowhere.json");
    #[cfg(windows)]
    std::os::windows::fs::symlink_file(&nowhere, &path).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&nowhere, &path).unwrap();
    let (b, journal) = load_journaled(&path);
    assert_reset(&b);
    assert_eq!(journal, ["baseline: unreadable, starting over"]);
    assert!(!nowhere.exists());
    cleanup(&path);
}

#[test]
fn first_start_after_install_is_not_a_reset() {
    let path = file("first");
    let (b, journal) = load_journaled(&path);
    assert!(gaps(&b).is_empty());
    assert!(journal.is_empty());
    // Служба перезапущена до первой записи базы, а отчёт уже есть: это всё ещё не сброс.
    std::fs::write(path.with_file_name(REPORT_FILE), b"{}").unwrap();
    let (b, journal) = load_journaled(&path);
    assert!(gaps(&b).is_empty());
    assert!(journal.is_empty());
    cleanup(&path);
}

#[test]
fn baseline_of_previous_version_is_not_a_reset() {
    let path = used_dir("previous");
    std::fs::write(&path, br#"{"autostart:RunHklm":{}}"#).unwrap();
    let (b, journal) = load_journaled(&path);
    assert!(gaps(&b).is_empty());
    assert!(journal.is_empty());
    cleanup(&path);
}

#[test]
fn reset_mark_survives_restart_until_delivered_to_the_app() {
    let path = used_dir("delivered");
    drop(Baseline::load(&path));
    let base = Arc::new(Baseline::load(&path)); // перезапуск до передачи
    let job = base.clone();
    let scanner = Scanner::new(
        Arc::new(LiveReport::new()),
        Box::new(move |_| {
            Outcome::Done(Parts {
                firewall: None,
                other: vec![job.reset_part()],
                defender: None,
                vulnerabilities: None,
                owner: Default::default(),
            })
        }),
        Box::new(|_| {}),
    );
    scanner.watch_baseline(base.clone());
    scanner.rescan();
    assert!(scanner.wait_idle(Duration::from_secs(10)));
    // Отчёт собран и прочитан из службы, но до приложения не дошёл — отметка на месте.
    let report = scanner.latest_report("").report.unwrap();
    assert_reset(&base);
    assert_reset(&Baseline::load(&path));

    scanner.delivered(&report);
    assert!(gaps(&base).is_empty());
    assert!(gaps(&Baseline::load(&path)).is_empty());
    cleanup(&path);
}

// --- Новая, пока отчёт не отдан приложению (T-0149) ---

const HOUR: u64 = 60 * 60;

/// База с одной записью `new`, замеченной в `DAY0`.
fn with_new_entry(b: &Baseline) -> Vec<SecurityEvent> {
    autostart_at(b, &snap(&["a"], vec![]), DAY0 - 1);
    autostart_at(b, &snap(&["a", "new"], vec![]), DAY0)
}

fn now_names(b: &Baseline, at: u64) -> Vec<String> {
    names(&autostart_at(b, &snap(&["a", "new"], vec![]), at))
        .into_iter()
        .map(str::to_owned)
        .collect()
}

#[test]
fn undelivered_entry_is_still_new_after_three_days() {
    let b = Baseline::in_memory();
    let first = with_new_entry(&b);
    programs_at(&b, &inv(&["p"], vec![]), DAY0 - 1);
    let prog = programs_at(&b, &inv(&["p", "New"], vec![]), DAY0);
    let later = DAY0 + 72 * HOUR;
    assert_eq!(autostart_at(&b, &snap(&["a", "new"], vec![]), later), first);
    assert_eq!(programs_at(&b, &inv(&["p", "New"], vec![]), later), prog);
}

#[test]
fn entry_stops_being_new_a_day_after_first_delivery_across_restarts() {
    let path = file("delivery");
    let b = Baseline::load(&path);
    let first = with_new_entry(&b);
    let at = DAY0 + 72 * HOUR;
    b.events_delivered(&first, at);
    // Повторная передача срок не продлевает.
    b.events_delivered(&first, at + HOUR);
    drop(b);

    let b = Baseline::load(&path);
    let before = autostart_at(&b, &snap(&["a", "new"], vec![]), at + RECENT_SECS - 1);
    assert_eq!(before, first);
    assert!(now_names(&b, at + RECENT_SECS).is_empty());
    cleanup(&path);
}

#[test]
fn removed_entry_leaves_the_report() {
    let b = Baseline::in_memory();
    with_new_entry(&b);
    assert!(autostart_at(&b, &snap(&["a"], vec![]), DAY0 + HOUR).is_empty());
}

#[test]
fn undelivered_entry_expires_after_ninety_days_and_clock_rollback_is_harmless() {
    let limit = RETENTION_DAYS * 24 * HOUR;
    let b = Baseline::in_memory();
    let first = with_new_entry(&b);
    assert_eq!(now_names(&b, DAY0 + limit - 1), ["new"]);
    assert!(now_names(&b, DAY0 + limit).is_empty());
    // Часы назад — ни паники, ни переполнения: возраст считается нулевым.
    assert_eq!(now_names(&b, DAY0 - 72 * HOUR), ["new"]);
    b.events_delivered(&first, DAY0 + 72 * HOUR);
    assert_eq!(now_names(&b, DAY0), ["new"]);
}

#[test]
fn baseline_without_delivery_mark_is_read_and_not_damaged() {
    let path = used_dir("no-mark");
    let b = Baseline::load(&path);
    with_new_entry(&b);
    drop(b);
    let old = std::fs::read_to_string(&path)
        .unwrap()
        .replace(",\"delivered\":null", "");
    assert!(!old.contains("delivered"), "{old}");
    std::fs::write(&path, old).unwrap();

    let (b, journal) = load_journaled(&path);
    assert!(journal.is_empty() || journal == ["baseline: missing, starting over"]);
    assert_eq!(now_names(&b, DAY0 + HOUR), ["new"]);
    cleanup(&path);
}

/// Передача службой отчёта приложению (IPC) запускает суточный срок; сборка отчёта без передачи — нет.
#[test]
fn delivering_the_report_starts_the_day() {
    let base = Arc::new(Baseline::in_memory());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let found = now - 72 * HOUR;
    autostart_at(&base, &snap(&["a"], vec![]), found - 1);
    let job = base.clone();
    let scanner = Scanner::new(
        Arc::new(LiveReport::new()),
        Box::new(move |_| {
            let part = autostart::report_part(
                &job,
                &snap(&["a", "new"], vec![]),
                found,
                None,
                &Identity::default(),
                ids(),
            )
            .unwrap();
            Outcome::Done(Parts {
                firewall: None,
                other: vec![part],
                defender: None,
                vulnerabilities: None,
                owner: Default::default(),
            })
        }),
        Box::new(|_| {}),
    );
    scanner.watch_baseline(base.clone());
    scanner.rescan();
    assert!(scanner.wait_idle(Duration::from_secs(10)));
    let report = scanner.latest_report("").report.unwrap();
    assert_eq!(now_names(&base, now + 2 * RECENT_SECS), ["new"]);

    scanner.delivered(&report);
    assert_eq!(now_names(&base, now + HOUR), ["new"]);
    assert!(now_names(&base, now + RECENT_SECS + HOUR).is_empty());
}
