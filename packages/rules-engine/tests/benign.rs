//! Регрессия ложных срабатываний отчёта (T-0189): то, что видит пользователь, — статус, балл и находки
//! `build_report` на синтетических безобидных конфигурациях (`tests/benign/scenarios.json`). Ожидания записаны как
//! есть, в том числе спорные (`docs/RISK_ENGINE.md`). Реальную долю ложных срабатываний набор не показывает.
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{parse_security_event, Component, ScanReport};
use serde_json::{json, Value};

/// Сколько безобидных сценариев сейчас получают «attention». Изменение — осознанное, вместе с документом.
const ATTENTION_NOW: usize = 17;

/// Контрольные сценарии поимённо. Новый — осознанное изменение: пометкой `control` иначе можно спрятать безобидный
/// сценарий, на котором правила дают ложную тревогу.
const CONTROL: [&str; 3] = [
    "windows10_esu_licensed_without_updates",
    "smartscreen_off_for_computer",
    "smartscreen_off_by_policy",
];

fn scenarios() -> Vec<Value> {
    serde_json::from_str(include_str!("benign/scenarios.json")).unwrap()
}

fn report(s: &Value) -> ScanReport {
    let events = s["events"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .map(|(i, e)| {
            let mut ev = json!({
                "schema_version": "2.0",
                "event_id": format!("00000000-0000-4000-8000-{:012}", i + 1),
                "occurred_at": "2026-12-20T10:00:00Z",
                "kind": e["kind"],
                "component": e["component"],
                "severity": e["severity"],
                "anonymized": true
            });
            if let Some(n) = e["name"].as_str() {
                ev["subject"] = json!({ "name": n });
                if let Some(p) = e["path"].as_str() {
                    ev["subject"]["path"] = json!(p);
                }
            }
            parse_security_event(&ev.to_string()).unwrap()
        })
        .collect();
    let incomplete = s.get("incomplete").map_or(json!([]), Value::clone);
    build_report(
        &Engine::builtin(),
        &Weights::builtin(),
        ReportInput {
            report_id: "22222222-2222-4222-8222-222222222222".into(),
            generated_at: "2026-12-20T10:05:00Z".into(),
            events,
            checked: vec![
                Component::Defender,
                Component::Firewall,
                Component::WindowsUpdate,
                Component::Autostart,
            ],
            incomplete: serde_json::from_value(incomplete).unwrap(),
            defender_summary: None,
        },
    )
    .unwrap()
}

/// Контрольный сценарий (`"control": true`) — рядом с безобидным, но тревога в нём верна.
fn is_control(s: &Value) -> bool {
    s["control"] == true
}

/// Помечены ровно сценарии из [`CONTROL`]: ни лишних, ни пропавших.
fn check_control_names(all: &[Value]) -> Result<(), String> {
    let marked: Vec<&str> = all
        .iter()
        .filter(|s| is_control(s))
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    if marked == CONTROL {
        Ok(())
    } else {
        Err(format!("control: {marked:?}, в перечне: {CONTROL:?}"))
    }
}

/// Порог: на безобидном нет статуса «risk» и находок high/critical.
fn breaks_threshold(r: &ScanReport) -> bool {
    let v = serde_json::to_value(r).unwrap();
    v["status"] == "risk"
        || v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["severity"] == "high" || f["severity"] == "critical")
}

#[test]
fn benign_scenarios_give_recorded_status_score_and_rules() {
    for s in &scenarios() {
        let v = serde_json::to_value(report(s)).unwrap();
        let mut rules: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap())
            .collect();
        rules.sort_unstable();
        assert_eq!(
            json!({ "status": v["status"], "score": v["score"], "rules": rules }),
            s["expect"],
            "{}",
            s["name"]
        );
    }
}

#[test]
fn control_mark_is_allowed_only_for_listed_scenarios() {
    let mut all = scenarios();
    check_control_names(&all).unwrap();
    // Безобидный сценарий с ложной тревогой спрятали пометкой.
    let mut hidden = all.iter().find(|s| !is_control(s)).unwrap().clone();
    hidden["control"] = json!(true);
    hidden["events"] = json!([
        { "kind": "protection_state_changed", "component": "defender", "severity": "high" }
    ]);
    assert!(breaks_threshold(&report(&hidden)));
    all.push(hidden);
    assert!(check_control_names(&all).is_err());
    // Пометку сняли или сценарий удалили.
    all.retain(|s| !is_control(s));
    assert!(check_control_names(&all).is_err());
}

#[test]
fn benign_scenarios_stay_below_threshold() {
    let all = scenarios();
    check_control_names(&all).unwrap();
    let (control, all): (Vec<_>, Vec<_>) = all.into_iter().partition(is_control);
    assert!(all.len() >= 12);
    // Контрольные обязаны нарушать порог: пометкой нельзя спрятать безобидный сценарий.
    for s in &control {
        assert!(breaks_threshold(&report(s)), "{}", s["name"]);
    }
    let mut attention = 0;
    for s in &all {
        let r = report(s);
        assert!(!breaks_threshold(&r), "{}", s["name"]);
        attention += usize::from(serde_json::to_value(r.status()).unwrap() == "attention");
    }
    // Видно только с `--nocapture`; в логе CI числа нет, его держит `ATTENTION_NOW`.
    eprintln!(
        "«attention» на {} безобидных сценариях (синтетика, реальную долю не показывает): {attention}",
        all.len()
    );
    assert_eq!(attention, ATTENTION_NOW);
}

/// Сам порог не пустой: выключенный Defender его нарушает.
#[test]
fn threshold_catches_high_finding() {
    let bad = json!({ "events": [
        { "kind": "protection_state_changed", "component": "defender", "severity": "high" }
    ] });
    assert!(breaks_threshold(&report(&bad)));
}
