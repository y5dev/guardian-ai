//! Фикстуры состояния Defender → `defender::to_events` → встроенные правила → ожидаемые находки.
use guardian_agent::defender::{
    classify, events_from_check, summary_from_check, DefenderStatus, Mode, RawDefender,
};
use guardian_agent::security_center::{Host, ThirdParty};
use guardian_notify::State;
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{Component, RealtimeState, ReportStatus, Severity};

const NOW: &str = "2026-12-20T10:00:00Z";

fn ids(status: Option<RawDefender>) -> Vec<String> {
    run(classify(status))
}

fn run(s: DefenderStatus) -> Vec<String> {
    let mut n = 0u32;
    let ev = s
        .to_events(NOW, || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .unwrap();
    Engine::builtin()
        .evaluate_events(&ev)
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

fn raw(rt: bool, mode: &str, age: u32) -> RawDefender {
    RawDefender {
        service_enabled: Some(true),
        antivirus_enabled: Some(true),
        realtime_enabled: Some(rt),
        running_mode: Some(mode.into()),
        signature_age_days: Some(age),
        tamper_protected: Some(true),
    }
}

#[test]
fn defender_fixtures_give_expected_findings() {
    assert!(ids(Some(raw(true, "Normal", 0))).is_empty());
    assert_eq!(ids(Some(raw(false, "Normal", 0))), ["DEF-001"]);
    assert_eq!(ids(Some(raw(true, "Normal", 9))), ["DEF-003"]);
    // Пассивный и отсутствующий Defender без проверки стороннего антивируса (клиентская Windows) — как выключенная
    // защита; DEF-002/DEF-004 — только на серверной Windows без Центра безопасности (security_center_rules.rs).
    assert_eq!(ids(Some(raw(true, "Passive", 0))), ["DEF-001"]);
    assert_eq!(ids(Some(raw(false, "SxS Passive mode", 30))), ["DEF-001"]);
    assert_eq!(ids(None), ["DEF-001"]);
    // Active, но ни антивирус, ни защита в реальном времени не определены — «не проверено», не «здоров».
    assert_eq!(ids(Some(RawDefender::default())), ["CHK-001"]);
    // Защита от подделки выключена — своя находка, без действия «включить защиту в реальном времени».
    let mut r = raw(true, "Normal", 0);
    r.tamper_protected = Some(false);
    assert_eq!(ids(Some(r.clone())), ["DEF-005"]);
    // Защита от подделки неизвестна — «не проверено», не «здоров».
    r.tamper_protected = None;
    assert_eq!(ids(Some(r)), ["CHK-001"]);
}

// T-0222: без AMRunningMode режим Active только предположен — проверка неполная, а не «здоров».
#[test]
fn assumed_active_mode_is_not_a_full_check() {
    for mode in [None, Some(String::new())] {
        let mut r = raw(true, "Normal", 0);
        r.running_mode = mode;
        assert_eq!(ids(Some(r)), ["CHK-001"]);
    }
    // Выключенная защита остаётся находкой, а проверка — тоже неполной.
    let mut r = raw(false, "Normal", 0);
    r.running_mode = None;
    let found = ids(Some(r));
    assert!(found.contains(&"DEF-001".to_string()) && found.contains(&"CHK-001".to_string()));
}

#[test]
fn read_failure_is_a_finding_not_silence() {
    let ev = events_from_check::<()>(Err(()), NOW, || {
        "00000000-0000-4000-8000-000000000001".into()
    })
    .unwrap();
    let f = Engine::builtin().evaluate_events(&ev);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "CHK-001");
}

/// T-0205: инвариант для уведомлений по всем сочетаниям полей. При неполной проверке находка high — только из прямо
/// прочитанного «выключено», отчёт не «в порядке» и помечен непроверенным; сводка «включено» — только из прочитанного.
#[test]
fn incomplete_check_gives_high_only_from_read_values() {
    let (engine, weights) = (Engine::builtin(), Weights::builtin());
    let known = [None, Some(false), Some(true)];
    let mut raws = Vec::new();
    for service_enabled in known {
        for antivirus_enabled in known {
            for realtime_enabled in known {
                for tamper_protected in known {
                    for mode in [None, Some("Normal"), Some("Passive")] {
                        raws.push(RawDefender {
                            service_enabled,
                            antivirus_enabled,
                            realtime_enabled,
                            running_mode: mode.map(Into::into),
                            signature_age_days: Some(0),
                            tamper_protected,
                        });
                    }
                }
            }
        }
    }
    let (mut incomplete, mut high_seen, mut on_seen) = (0, 0, 0);
    for raw in raws {
        for av in [
            ThirdParty::Unknown,
            ThirdParty::None,
            ThirdParty::Unconfirmed,
            ThirdParty::Partial,
            ThirdParty::Confirmed,
        ] {
            for host in [Host::Client, Host::Server] {
                let status = classify(Some(raw.clone()));
                let summary = summary_from_check::<()>(&Ok(status), av).unwrap();
                let on = summary.realtime() == RealtimeState::On;
                let mut n = 0u32;
                let events = status
                    .to_events_with(av, host, NOW, || {
                        n += 1;
                        format!("00000000-0000-4000-8000-{n:012}")
                    })
                    .unwrap();
                let r = build_report(
                    &engine,
                    &weights,
                    ReportInput {
                        report_id: "22222222-2222-4222-8222-222222222222".into(),
                        generated_at: NOW.into(),
                        events,
                        checked: vec![
                            Component::Defender,
                            Component::Firewall,
                            Component::WindowsUpdate,
                            Component::Autostart,
                        ],
                        incomplete: vec![],
                        defender_summary: Some(summary),
                    },
                )
                .unwrap();
                let high = r
                    .findings()
                    .iter()
                    .any(|f| matches!(f.severity(), Severity::High | Severity::Critical));
                if on {
                    on_seen += 1;
                    assert_eq!(status.mode, Mode::Active, "{raw:?}");
                    assert_eq!(raw.realtime_enabled, Some(true), "{raw:?}");
                    assert!(!high, "{raw:?}");
                }
                if r.checked_components().contains(&Component::Defender) {
                    continue;
                }
                incomplete += 1;
                assert_ne!(r.status(), ReportStatus::Ok, "{raw:?}");
                assert!(
                    r.findings().iter().any(|f| f.rule_id() == "CHK-001"),
                    "{raw:?}"
                );
                if high {
                    high_seen += 1;
                    assert!(
                        [
                            raw.service_enabled,
                            raw.antivirus_enabled,
                            raw.realtime_enabled
                        ]
                        .contains(&Some(false)),
                        "{raw:?}"
                    );
                }
            }
        }
    }
    assert!(incomplete > 0 && high_seen > 0 && on_seen > 0);
}

/// T-0205, T-0222: защита от подделки или режим неизвестны, а выключение прочитано — проверка неполная, но
/// предупреждение приходит.
/// Весь путь: прочитанное → отчёт → уведомление.
#[test]
fn off_is_warned_about_when_tamper_protection_is_unknown() {
    let report = |raw: RawDefender| {
        let status = classify(Some(raw));
        let summary = summary_from_check::<()>(&Ok(status), ThirdParty::None).unwrap();
        let mut n = 0u32;
        let events = status
            .to_events_with(ThirdParty::None, Host::Client, NOW, || {
                n += 1;
                format!("00000000-0000-4000-8000-{n:012}")
            })
            .unwrap();
        build_report(
            &Engine::builtin(),
            &Weights::builtin(),
            ReportInput {
                report_id: "22222222-2222-4222-8222-222222222222".into(),
                generated_at: NOW.into(),
                events,
                checked: vec![Component::Defender],
                incomplete: vec![],
                defender_summary: Some(summary),
            },
        )
        .unwrap()
    };
    let healthy = report(raw(true, "Normal", 0));
    assert!(healthy.checked_components().contains(&Component::Defender));
    for (antivirus, realtime, mode, tamper) in [
        (Some(true), Some(false), Some("Normal"), None),
        (Some(false), Some(false), Some("Normal"), None),
        (None, Some(false), Some("Normal"), None),
        (Some(true), Some(false), None, Some(true)),
        (Some(false), Some(false), None, Some(true)),
    ] {
        let off = report(RawDefender {
            antivirus_enabled: antivirus,
            realtime_enabled: realtime,
            running_mode: mode.map(Into::into),
            tamper_protected: tamper,
            ..raw(false, "Normal", 0)
        });
        assert!(!off.checked_components().contains(&Component::Defender));
        let found = |id: &str| off.findings().iter().find(|f| f.rule_id() == id);
        assert!(found("CHK-001").is_some());
        assert_eq!(found("DEF-001").unwrap().severity(), Severity::High);

        let mut state = State::default();
        state.observe(&serde_json::to_value(&healthy).unwrap());
        assert_eq!(state.due(0, None), None);
        state.observe(&serde_json::to_value(&off).unwrap());
        let toast = state.due(0, None).unwrap();
        assert!(toast.warning);
        assert_eq!(toast.notices, ["defender"]);
    }
}
