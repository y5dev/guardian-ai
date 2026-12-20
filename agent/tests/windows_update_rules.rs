//! Фикстуры состояния Windows Update → `RawUpdate::to_events` → встроенные правила → ожидаемые находки.
use guardian_agent::windows_update::{events_from_check, RawUpdate};
use guardian_rules_engine::Engine;

const NOW: &str = "2026-12-20T10:00:00Z";
/// 2026-12-20 в днях с 1970-01-01.
const TODAY: i64 = 20_807;

fn healthy() -> RawUpdate {
    RawUpdate {
        major: Some(10),
        build: Some(26200),
        edition: Some("Core".into()),
        policy_no_auto_update: None,
        policy_au_options: None,
        policy_unknown: false,
        service_start: Some(3),
        last_install_day: Some(TODAY - 3),
        reboot_pending: Some(false),
    }
}

fn ids(r: &RawUpdate) -> Vec<String> {
    let mut n = 0u32;
    let ev = r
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

#[test]
fn windows_update_fixtures_give_expected_findings() {
    assert!(ids(&healthy()).is_empty());
    let mut r = healthy();
    r.service_start = Some(4);
    assert_eq!(ids(&r), ["WU-001"]);
    r = healthy();
    r.last_install_day = Some(TODAY - 90);
    assert_eq!(ids(&r), ["WU-002"]);
    r = healthy();
    r.reboot_pending = Some(true);
    assert_eq!(ids(&r), ["WU-003"]);
    r = healthy();
    r.build = Some(19045);
    r.edition = Some("Professional".into());
    assert_eq!(ids(&r), ["WU-004"]);
    // Не определилось — «не проверено», а не «здоров».
    assert_eq!(ids(&RawUpdate::default()), ["CHK-004"]);
    // Политику прочитать не удалось (отказ в доступе) — «не проверено», а не пустой список.
    r = healthy();
    r.policy_unknown = true;
    assert_eq!(ids(&r), ["CHK-004"]);
    r = healthy();
    r.build = Some(19044);
    r.edition = Some("IoTEnterpriseS".into());
    assert_eq!(ids(&r), ["CHK-004"]);
    r.build = Some(19045);
    r.edition = Some("Professional".into());
    // Несколько находок сразу, от более серьёзных.
    r.service_start = Some(4);
    r.reboot_pending = Some(true);
    assert_eq!(ids(&r), ["WU-004", "WU-001", "WU-003"]);
}

#[test]
fn read_failure_is_a_finding_not_silence() {
    let ev = events_from_check::<()>(Err(()), NOW, || {
        "00000000-0000-4000-8000-000000000001".into()
    })
    .unwrap();
    let f = Engine::builtin().evaluate_events(&ev);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "CHK-004");
}
