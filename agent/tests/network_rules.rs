//! Соединения → события → отчёт (T-0026): необычное соединение — «обратить внимание», а не заражение и не потеря
//! баллов; сбой и неполнота — не «чисто».
use guardian_agent::anonymize::Identity;
use guardian_agent::network::{self, join, Analysis, Proto, RawConn, State};
use guardian_agent::process::{normalize, ProcessInfo, RawProcess};
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{Component, InfectionAssessment, ReportStatus, ScanReport};

const NOW: &str = "2026-12-21T10:00:00Z";

fn ids() -> impl FnMut() -> String {
    let mut n = 0u32;
    move || {
        n += 1;
        format!("00000000-0000-4000-8000-{n:012}")
    }
}

const REQUIRED: [Component; 4] = [
    Component::Defender,
    Component::Firewall,
    Component::WindowsUpdate,
    Component::Autostart,
];

fn procs() -> Vec<ProcessInfo> {
    vec![normalize(
        RawProcess {
            pid: 100,
            parent_pid: 1,
            name: "app.exe".into(),
            image_path: Some(r"C:\Users\Ivan\Downloads\app.exe".into()),
        },
        &Identity::default(),
    )]
}

fn listen_all() -> Vec<RawConn> {
    vec![RawConn {
        proto: Proto::Tcp,
        state: State::Listen,
        local: "0.0.0.0".parse().unwrap(),
        local_port: 8000,
        remote: None,
        pid: 100,
    }]
}

fn report(part: guardian_agent::part::ReportPart) -> ScanReport {
    let (mut events, mut checked, mut incomplete) = (vec![], REQUIRED.to_vec(), vec![]);
    part.merge_into(&mut events, &mut checked, &mut incomplete);
    build_report(
        &Engine::builtin(),
        &Weights::builtin(),
        ReportInput {
            report_id: "22222222-2222-4222-8222-222222222222".into(),
            generated_at: NOW.into(),
            events,
            checked,
            incomplete,
            defender_summary: None,
        },
    )
    .unwrap()
}

fn part(a: Analysis, hidden: bool) -> guardian_agent::part::ReportPart {
    network::report_part::<()>(Ok(a), hidden, NOW, &Identity::default(), ids()).unwrap()
}

#[test]
fn unusual_connection_is_attention_without_score_loss_or_infection() {
    let a = network::analyze(&join(listen_all(), &procs()), 'C', |_| None);
    let r = report(part(a, false));
    let f: Vec<_> = r.findings().iter().map(|f| f.rule_id()).collect();
    assert_eq!(f, ["NET-001"]);
    assert_eq!(r.score(), 100, "признак не снимает баллов защиты");
    assert_eq!(
        r.status(),
        ReportStatus::Attention,
        "«Ок» с признаком нельзя"
    );
    assert_eq!(r.infection_assessment(), InfectionAssessment::NotAssessed);
    assert!(r.checked_components().contains(&Component::Network));
    assert_eq!(r.findings()[0].points(), 0);
}

#[test]
fn nothing_unusual_and_complete_is_ok() {
    let r = report(part(Analysis::default(), false));
    assert!(r.findings().is_empty());
    assert_eq!(r.status(), ReportStatus::Ok);
}

#[test]
fn collector_error_is_check_failed_finding_not_clean() {
    let p = network::report_part::<()>(Err(()), false, NOW, &Identity::default(), ids()).unwrap();
    let r = report(p);
    assert!(!r.checked_components().contains(&Component::Network));
    assert_eq!(
        r.findings().iter().map(|f| f.rule_id()).collect::<Vec<_>>(),
        ["NET-003"]
    );
    assert_ne!(r.status(), ReportStatus::Ok);
}

#[test]
fn hidden_process_paths_make_network_incomplete_not_clean() {
    let r = report(part(Analysis::default(), true));
    assert_eq!(r.incomplete_components(), [Component::Network]);
    assert!(!r.checked_components().contains(&Component::Network));
    assert_ne!(r.status(), ReportStatus::Ok);
}

fn many_procs(n: u32) -> Vec<ProcessInfo> {
    (1..=n)
        .map(|i| {
            normalize(
                RawProcess {
                    pid: 1000 + i,
                    parent_pid: 1,
                    name: format!("p{i}.exe"),
                    image_path: Some(format!(r"C:\Users\Ivan\Downloads\p{i}.exe")),
                },
                &Identity::default(),
            )
        })
        .collect()
}

fn listen(pid: u32, port: u16) -> RawConn {
    RawConn {
        proto: Proto::Tcp,
        state: State::Listen,
        local: "0.0.0.0".parse().unwrap(),
        local_port: port,
        remote: None,
        pid,
    }
}

/// Один процесс с тысячами слушающих портов — одно событие, отчёт строится и не «неполный».
#[test]
fn one_process_with_many_ports_is_one_event_and_report_builds() {
    let raws: Vec<_> = (1..=1500u16).map(|p| listen(100, 2000 + p)).collect();
    let a = network::analyze(&join(raws, &procs()), 'C', |_| None);
    assert_eq!(a.unusual.len(), 1);
    let r = report(part(a, false));
    assert_eq!(r.findings().len(), 1);
    assert!(!r.incomplete_components().contains(&Component::Network));
}

/// Очень много процессов: событий от сети не больше предела, отчёт строится, компонент «неполный», а более
/// серьёзный признак не вытеснен менее серьёзными.
#[test]
fn many_processes_are_capped_incomplete_and_severity_is_kept() {
    let mut ps = many_procs(1500);
    ps.extend(procs());
    let mut raws: Vec<_> = (1..=1500u32).map(|i| listen(1000 + i, 3000)).collect();
    raws.push(RawConn {
        proto: Proto::Tcp,
        state: State::Active,
        local: "192.168.0.2".parse().unwrap(),
        local_port: 50000,
        remote: Some(("203.0.113.9".parse().unwrap(), 4444)),
        pid: 100,
    });
    let a = network::analyze(&join(raws, &ps), 'C', |_| Some(true));
    assert!(a.unusual.len() <= 100 && a.unverified);
    let r = report(part(a, false));
    let f: Vec<_> = r.findings().iter().map(|f| f.rule_id()).collect();
    assert!(f.contains(&"NET-002"), "серьёзный признак вытеснен");
    assert!(r.incomplete_components().contains(&Component::Network));
}
