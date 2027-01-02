//! Фикстуры состояния Defender → `defender::to_events` → встроенные правила → ожидаемые находки.
use guardian_agent::defender::{classify, events_from_check, DefenderStatus, RawDefender};
use guardian_rules_engine::Engine;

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
    // Выключенная защита — только DEF-001: проверка остаётся полной, иначе уведомления о ней не было бы
    // (packages/notify не читает «выключено» из неполной проверки Defender).
    let mut r = raw(false, "Normal", 0);
    r.running_mode = None;
    assert_eq!(ids(Some(r)), ["DEF-001"]);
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
