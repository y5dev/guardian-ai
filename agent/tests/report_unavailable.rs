//! Сборщик → события → отчёт: «не удалось проверить» не превращается в «защищён» (ревью PR #93, #94).
use guardian_agent::autostart;
use guardian_agent::defender::{events_from_check, DefenderStatus};
use guardian_agent::firewall::{FirewallStatus, Unavailable};
use guardian_agent::part::ReportPart;
use guardian_agent::process::{self, ProcessInfo, RawProcess};
use guardian_agent::programs::{self, Inventory, MissingSource};
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{
    Component, EventKind, IncompleteReason, ReportStatus, ScanReport, SecurityEvent,
};

const NOW: &str = "2026-12-20T10:00:00Z";

fn ids() -> impl FnMut() -> String {
    let mut n = 0u32;
    move || {
        n += 1;
        format!("00000000-0000-4000-8000-{n:012}")
    }
}

fn report(
    events: Vec<SecurityEvent>,
    checked: &[Component],
    incomplete: &[Component],
) -> ScanReport {
    build_report(
        &Engine::builtin(),
        &Weights::builtin(),
        ReportInput {
            report_id: "22222222-2222-4222-8222-222222222222".into(),
            generated_at: NOW.into(),
            events,
            checked: checked.to_vec(),
            incomplete: incomplete
                .iter()
                .map(|c| (*c, IncompleteReason::SourceUnread))
                .collect(),
        },
    )
    .unwrap()
}

const BOTH: [Component; 4] = [
    Component::Defender,
    Component::Firewall,
    Component::WindowsUpdate,
    Component::Autostart,
];

/// Как служба/CLI собирают отчёт: вклады сборщиков + четыре обязательных компонента.
fn with_parts(parts: Vec<ReportPart>) -> ScanReport {
    let (mut ev, mut checked, mut inc) = (vec![], BOTH.to_vec(), vec![]);
    for p in parts {
        p.merge_into(&mut ev, &mut checked, &mut inc);
    }
    report(ev, &checked, &inc)
}

fn proc_list(visible: usize, hidden: usize) -> Vec<ProcessInfo> {
    let id = guardian_agent::anonymize::Identity::default();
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

#[test]
fn defender_unavailable_is_not_protected() {
    let ev = events_from_check::<()>(Err(()), NOW, ids()).unwrap();
    let r = report(ev, &BOTH, &[]);
    assert!(!r.checked_components().contains(&Component::Defender));
    assert!(r.checked_components().contains(&Component::Firewall));
    assert_eq!(r.findings()[0].rule_id(), "CHK-001");
    assert_eq!((r.score(), r.status()), (90, ReportStatus::Attention));
}

#[test]
fn firewall_unavailable_is_not_protected() {
    let ev = FirewallStatus::Unavailable(Unavailable::AccessDenied)
        .to_events(NOW, ids())
        .unwrap();
    let r = report(ev, &BOTH, &[]);
    assert!(!r.checked_components().contains(&Component::Firewall));
    assert_eq!(r.findings()[0].rule_id(), "CHK-002");
    assert_eq!((r.score(), r.status()), (90, ReportStatus::Attention));
}

#[test]
fn collector_that_did_not_run_is_not_checked() {
    let r = report(vec![], &[], &[]);
    assert!(r.checked_components().is_empty());
    assert_eq!((r.score(), r.status()), (60, ReportStatus::Attention));
}

#[test]
fn healthy_defender_needs_a_mark_to_count() {
    let ev = DefenderStatus {
        mode: guardian_agent::defender::Mode::Active,
        antivirus_enabled: Some(true),
        realtime_enabled: Some(true),
        signature_age_days: Some(0),
        tamper_protected: Some(true),
    }
    .to_events(NOW, ids())
    .unwrap();
    assert!(ev.is_empty());
    assert_eq!(report(ev.clone(), &BOTH, &[]).score(), 100);
    assert!(report(ev, &BOTH[1..], &[]).score() < 100);
}

#[test]
fn incomplete_inventory_is_reported_as_incomplete() {
    let inv = Inventory {
        programs: vec![],
        missing: vec![MissingSource::Hklm32],
    };
    let incomplete: Vec<Component> = if inv.is_complete() {
        vec![]
    } else {
        vec![Component::Program]
    };
    let r = report(
        vec![],
        &[
            Component::Defender,
            Component::Firewall,
            Component::WindowsUpdate,
            Component::Autostart,
            Component::Program,
        ],
        &incomplete,
    );
    assert_eq!(r.incomplete_components(), [Component::Program]);
    assert!(!r.checked_components().contains(&Component::Program));
    assert_ne!(r.status(), ReportStatus::Ok);
}

#[test]
fn programs_err_is_check_failed_and_not_checked() {
    let p = programs::report_part::<()>(Err(()), NOW, ids()).unwrap();
    assert_eq!(p.events[0].kind(), EventKind::CheckFailed);
    assert_eq!(p.events[0].component(), Component::Program);
    assert!(p.checked.is_none());
    let r = with_parts(vec![p]);
    assert!(!r.checked_components().contains(&Component::Program));
    assert_ne!(r.status(), ReportStatus::Ok);
    assert!(r.findings().iter().any(|f| f.rule_id() == "CHK-100"));
}

#[test]
fn processes_err_is_check_failed_and_not_checked() {
    let p = process::report_part::<()>(Err(()), NOW, ids()).unwrap();
    assert_eq!(p.events[0].kind(), EventKind::CheckFailed);
    assert_eq!(p.events[0].component(), Component::Process);
    let r = with_parts(vec![p]);
    assert!(!r.checked_components().contains(&Component::Process));
    assert_ne!(r.status(), ReportStatus::Ok);
}

#[test]
fn complete_collectors_are_checked() {
    let inv = Inventory {
        programs: vec![],
        missing: vec![],
    };
    let r = with_parts(vec![
        programs::report_part::<()>(Ok(inv), NOW, ids()).unwrap(),
        process::report_part::<()>(Ok(proc_list(10, 0)), NOW, ids()).unwrap(),
    ]);
    assert!(r.checked_components().contains(&Component::Process));
    // Program «проверен» только когда читается и раздел пользователя (T-0095).
    assert_eq!(
        r.checked_components().contains(&Component::Program),
        programs::USER_SOURCE_COLLECTED
    );
    assert_eq!(
        r.incomplete_components().contains(&Component::Program),
        !programs::USER_SOURCE_COLLECTED
    );
}

/// T-0095: HKLM прочитан целиком, но HKCU нет — Program неполон; снимается вместе с `USER_SOURCE_COLLECTED`.
#[test]
fn program_is_incomplete_while_user_source_unread() {
    let inv = Inventory {
        programs: vec![],
        missing: vec![],
    };
    let p = programs::report_part::<()>(Ok(inv), NOW, ids()).unwrap();
    let expected: Vec<_> = (!programs::USER_SOURCE_COLLECTED)
        .then_some((Component::Program, IncompleteReason::UserProfileUnread))
        .into_iter()
        .collect();
    assert_eq!(p.incomplete, expected);
    let r = with_parts(vec![p]);
    assert_eq!(
        r.incomplete_components().contains(&Component::Program),
        !programs::USER_SOURCE_COLLECTED
    );
}

/// T-0095: то же для автозагрузки; находки по прочитанным источникам не теряются.
#[test]
fn autostart_is_incomplete_while_user_sources_unread() {
    assert_eq!(
        autostart::incomplete(),
        (!autostart::USER_SOURCES_COLLECTED).then_some(IncompleteReason::UserProfileUnread)
    );
    let part = ReportPart {
        checked: Some(Component::Autostart),
        incomplete: autostart::incomplete()
            .map(|r| (Component::Autostart, r))
            .into_iter()
            .collect(),
        ..ReportPart::default()
    };
    let others: Vec<ReportPart> = [
        Component::Defender,
        Component::Firewall,
        Component::WindowsUpdate,
    ]
    .into_iter()
    .map(|c| ReportPart {
        checked: Some(c),
        ..ReportPart::default()
    })
    .collect();
    let (mut ev, mut checked, mut inc) = (vec![], vec![], vec![]);
    for p in others.into_iter().chain([part]) {
        p.merge_into(&mut ev, &mut checked, &mut inc);
    }
    let r = report(ev, &checked, &inc);
    assert_eq!(
        r.incomplete_components().contains(&Component::Autostart),
        !autostart::USER_SOURCES_COLLECTED
    );
    assert_eq!(
        r.checked_components().contains(&Component::Autostart),
        autostart::USER_SOURCES_COLLECTED
    );
}

#[test]
fn hidden_processes_under_service_are_incomplete_not_clean() {
    let p = process::report_part::<()>(Ok(proc_list(10, 1)), NOW, ids()).unwrap();
    assert_eq!(
        p.incomplete,
        [(Component::Process, IncompleteReason::SourceUnread)]
    );
    let r = with_parts(vec![p]);
    assert_eq!(r.incomplete_components(), [Component::Process]);
    assert!(!r.checked_components().contains(&Component::Process));
    assert!(r.findings().iter().any(|f| f.rule_id() == "CHK-101"));
}

#[test]
fn incomplete_programs_make_part_incomplete() {
    let inv = Inventory {
        programs: vec![],
        missing: vec![MissingSource::Hklm32],
    };
    let p = programs::report_part::<()>(Ok(inv), NOW, ids()).unwrap();
    assert_eq!(
        p.incomplete[0],
        (Component::Program, IncompleteReason::SourceUnread)
    );
    // Вторая причина (профиль) не затирает первую: в отчёте видны обе, а компонент в списке один раз.
    let r = with_parts(vec![p]);
    assert_eq!(r.incomplete_components(), [Component::Program]);
    let reasons: Vec<_> = r
        .incomplete_reasons()
        .iter()
        .map(|g| (g.component(), g.reason()))
        .collect();
    assert!(reasons.contains(&(Component::Program, IncompleteReason::SourceUnread)));
    assert_eq!(
        reasons.contains(&(Component::Program, IncompleteReason::UserProfileUnread)),
        !programs::USER_SOURCE_COLLECTED
    );
}

#[test]
fn empty_process_list_is_not_checked_whole() {
    {
        let list = proc_list(0, 0);
        let p = process::report_part::<()>(Ok(list), NOW, ids()).unwrap();
        assert_eq!(
            p.incomplete,
            [(Component::Process, IncompleteReason::SourceUnread)]
        );
    }
    // Только PID 0 и 4 — тоже не снимок.
    let id = guardian_agent::anonymize::Identity::default();
    let only_system: Vec<ProcessInfo> = [(0, "System Idle Process"), (4, "System")]
        .into_iter()
        .map(|(pid, name)| {
            process::normalize(
                RawProcess {
                    pid,
                    parent_pid: 0,
                    name: name.into(),
                    image_path: None,
                },
                &id,
            )
        })
        .collect();
    assert!(process::is_incomplete(&only_system));
}

#[test]
fn one_unreadable_path_makes_processes_incomplete_but_system_children_do_not() {
    let id = guardian_agent::anonymize::Identity::default();
    let mk = |pid: u32, parent_pid: u32, path: Option<&str>| {
        process::normalize(
            RawProcess {
                pid,
                parent_pid,
                name: "a.exe".into(),
                image_path: path.map(Into::into),
            },
            &id,
        )
    };
    let ok = r"C:\Windows\a.exe";
    // Потомок System (parent 4) без пути — норма.
    let base = vec![mk(4, 0, None), mk(300, 4, None), mk(500, 300, Some(ok))];
    assert!(!process::is_incomplete(&base));
    // Один чужой процесс без пути — неполно.
    let mut one = base.clone();
    one.push(mk(900, 500, None));
    assert!(process::is_incomplete(&one));
    // Имя «System» у постороннего процесса исключения не даёт.
    let mut fake = base;
    fake.push(process::normalize(
        RawProcess {
            pid: 901,
            parent_pid: 500,
            name: "System".into(),
            image_path: None,
        },
        &id,
    ));
    assert!(process::is_incomplete(&fake));
}
