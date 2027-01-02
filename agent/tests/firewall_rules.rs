//! Фикстуры профилей брандмауэра → `firewall::classify` → `to_events` → встроенные правила → находки.
use guardian_agent::firewall::{
    classify, classify_with_active, FirewallStatus, Profile, RawProfile, Unavailable,
};
use guardian_rules_engine::Engine;
use guardian_shared_types::{EventKind, Severity};

const NOW: &str = "2026-12-20T10:00:00Z";

fn row(name: &str, enabled: u32, inbound: u32) -> RawProfile {
    RawProfile {
        name: name.into(),
        enabled: Some(enabled),
        default_inbound: Some(inbound),
    }
}

fn ids(s: &FirewallStatus) -> Vec<String> {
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

fn with(domain: RawProfile, private: RawProfile, public: RawProfile) -> Vec<String> {
    ids(&classify(&[domain, private, public]))
}

#[test]
fn healthy_firewall_gives_nothing() {
    assert!(with(
        row("Domain", 1, 4),
        row("Private", 1, 4),
        row("Public", 1, 4)
    )
    .is_empty());
}

#[test]
fn public_off_is_fw001_private_or_domain_off_is_fw002() {
    assert_eq!(
        with(
            row("Domain", 1, 4),
            row("Private", 1, 4),
            row("Public", 0, 4)
        ),
        ["FW-001"]
    );
    assert_eq!(
        with(
            row("Domain", 1, 4),
            row("Private", 0, 4),
            row("Public", 1, 4)
        ),
        ["FW-002"]
    );
    assert_eq!(
        with(
            row("Domain", 0, 4),
            row("Private", 1, 4),
            row("Public", 1, 4)
        ),
        ["FW-002"]
    );
}

#[test]
fn inbound_allowed_is_fw002() {
    assert_eq!(
        with(
            row("Domain", 1, 4),
            row("Private", 1, 2),
            row("Public", 1, 4)
        ),
        ["FW-002"]
    );
}

#[test]
fn unknown_state_is_chk002_not_healthy() {
    // Профиль не вернулся.
    assert_eq!(
        ids(&classify(&[row("Domain", 1, 4), row("Private", 1, 4)])),
        ["CHK-002"]
    );
    // «Не задано».
    assert_eq!(
        with(
            row("Domain", 1, 4),
            row("Private", 2, 4),
            row("Public", 1, 4)
        ),
        ["CHK-002"]
    );
    // Чтение не удалось.
    assert_eq!(
        ids(&FirewallStatus::Unavailable(Unavailable::AccessDenied)),
        ["CHK-002"]
    );
}

#[test]
fn off_profile_and_unknown_give_both() {
    let got = with(
        row("Domain", 1, 4),
        row("Private", 2, 4),
        row("Public", 0, 4),
    );
    assert_eq!(got, ["FW-001", "CHK-002"]);
}

fn with_active(active: Option<&[Profile]>) -> Vec<String> {
    ids(&classify_with_active(
        &[
            row("Domain", 1, 4),
            row("Private", 1, 4),
            row("Public", 0, 4),
        ],
        active,
    ))
}

#[test]
fn public_off_active_is_fw001_inactive_is_fw005_unknown_stays_fw001() {
    assert_eq!(with_active(Some(&[Profile::Public])), ["FW-001"]);
    assert_eq!(with_active(Some(&[Profile::Domain])), ["FW-005"]); // Public неактивен: не ниже medium
                                                                   // Выключенный неактивный Domain — low, FW-004.
    let d = [
        row("Domain", 0, 4),
        row("Private", 1, 4),
        row("Public", 1, 4),
    ];
    assert_eq!(
        ids(&classify_with_active(&d, Some(&[Profile::Public]))),
        ["FW-004"]
    );
    assert_eq!(with_active(None), ["FW-001"]);
    assert_eq!(with_active(Some(&[])), ["FW-001"]);
}

#[test]
fn public_off_inactive_is_fw005_only_not_fw002_or_fw004() {
    // Дом: активна частная сеть, публичный выключен — medium, ровно одно правило.
    assert_eq!(with_active(Some(&[Profile::Private])), ["FW-005"]);
}

#[test]
fn inactive_profile_gives_exactly_one_rule_public_is_never_low() {
    const NAMES: [(&str, Profile); 3] = [
        ("Domain", Profile::Domain),
        ("Private", Profile::Private),
        ("Public", Profile::Public),
    ];
    // Выключен (0) или включён, но разрешает входящие (1, 2); активен какой-нибудь другой профиль.
    for (enabled, inbound) in [(0, 4), (0, 2), (1, 2)] {
        for (weak, profile) in NAMES {
            let rows = NAMES.map(|(n, _)| {
                if n == weak {
                    row(n, enabled, inbound)
                } else {
                    row(n, 1, 4)
                }
            });
            let want = if profile == Profile::Public {
                "FW-005"
            } else {
                "FW-004"
            };
            for (_, active) in NAMES.into_iter().filter(|(_, a)| *a != profile) {
                assert_eq!(
                    ids(&classify_with_active(&rows, Some(&[active]))),
                    [want],
                    "{weak} enabled={enabled} inbound={inbound}, активен {active:?}"
                );
            }
        }
    }
}

#[test]
fn public_allowing_inbound_active_or_unknown_is_fw002_only() {
    let rows = [
        row("Domain", 1, 4),
        row("Private", 1, 4),
        row("Public", 1, 2),
    ];
    for active in [Some(&[Profile::Public][..]), None] {
        assert_eq!(
            ids(&classify_with_active(&rows, active)),
            ["FW-002"],
            "{active:?}"
        );
    }
}

/// T-0205: инвариант для уведомлений: непрочитанное значение профиля не даёт находку high — только прямо прочитанное
/// «выключен».
#[test]
fn incomplete_check_gives_high_only_from_read_values() {
    let mut states = Vec::new();
    for enabled in [None, Some(0), Some(1), Some(2)] {
        for default_inbound in [None, Some(2), Some(4)] {
            states.push((enabled, default_inbound));
        }
    }
    let row = |name: &str, (enabled, default_inbound): (Option<u32>, Option<u32>)| RawProfile {
        name: name.into(),
        enabled,
        default_inbound,
    };
    let engine = Engine::builtin();
    let (mut incomplete, mut high_seen) = (0, 0);
    for public in &states {
        for other in &states {
            let rows = [
                row("Domain", (Some(1), Some(4))),
                row("Private", *other),
                row("Public", *public),
            ];
            for active in [
                None,
                Some(&[Profile::Private][..]),
                Some(&[Profile::Public][..]),
            ] {
                let mut n = 0u32;
                let events = classify_with_active(&rows, active)
                    .to_events(NOW, || {
                        n += 1;
                        format!("00000000-0000-4000-8000-{n:012}")
                    })
                    .unwrap();
                if !events.iter().any(|e| e.kind() == EventKind::CheckFailed) {
                    continue;
                }
                incomplete += 1;
                let found = engine.evaluate_events(&events);
                if found
                    .iter()
                    .any(|f| matches!(f.severity, Severity::High | Severity::Critical))
                {
                    high_seen += 1;
                    assert!(
                        rows.iter().any(|r| r.enabled == Some(0)),
                        "{rows:?} {active:?}"
                    );
                }
            }
        }
    }
    assert!(incomplete > 0 && high_seen > 0);
}
