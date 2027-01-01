//! Сторонний антивирус / брандмауэр (T-0107): событие агента → находки правил. Сценарии общие с тестом уведомлений
//! десктопа (`apps/desktop/src/notify.test.ts`): `tests/third_party/scenarios.json`. Подтверждённый сторонний продукт
//! не даёт DEF-001/FW-001; «не подтверждён / нет / неизвестно» их даёт.
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{parse_security_event, Component, IncompleteReason};
use serde_json::{json, Value};
use std::{fs, path::PathBuf};

#[test]
fn third_party_scenarios_give_expected_findings() {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/third_party/scenarios.json");
    let scenarios: Vec<Value> = serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap();
    assert!(scenarios.len() >= 8);
    for s in &scenarios {
        let name = s["name"].as_str().unwrap();
        let mut ev = json!({
            "schema_version": "2.0",
            "event_id": "00000000-0000-4000-8000-000000000001",
            "occurred_at": "2026-12-20T10:00:00Z",
            "kind": "protection_state_changed",
            "component": s["component"],
            "severity": s["severity"],
            "anonymized": true
        });
        if let Some(n) = s["subject"].as_str() {
            ev["subject"] = json!({ "name": n });
        }
        // Проверены все компоненты: иначе непроверенные дали бы свои находки CHK-*, не относящиеся к сценарию.
        let checked: Vec<Component> = serde_json::from_value(json!([
            "defender",
            "firewall",
            "windows_update",
            "autostart"
        ]))
        .unwrap();
        let report = build_report(
            &Engine::builtin(),
            &Weights::builtin(),
            ReportInput {
                report_id: "22222222-2222-4222-8222-222222222222".into(),
                generated_at: "2026-12-20T10:05:00Z".into(),
                events: vec![parse_security_event(&ev.to_string()).unwrap()],
                checked,
                incomplete: Vec::<(Component, IncompleteReason)>::new(),
                defender_summary: None,
            },
        )
        .unwrap();
        let v = serde_json::to_value(&report).unwrap();
        let got: Vec<&str> = v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|f| f["rule_id"].as_str().unwrap())
            .collect();
        let want: Vec<&str> = s["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| r.as_str().unwrap())
            .collect();
        assert_eq!(got, want, "{name}");
    }
}
