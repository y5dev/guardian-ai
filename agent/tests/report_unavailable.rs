//! Сборщик → события → отчёт: «не удалось проверить» не превращается в «защищён» (ревью PR #93, #94).
use guardian_agent::defender::{events_from_check, DefenderStatus};
use guardian_agent::firewall::{FirewallStatus, Unavailable};
use guardian_agent::programs::{Inventory, MissingSource};
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{Component, ReportStatus, ScanReport, SecurityEvent};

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
            incomplete: incomplete.to_vec(),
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
