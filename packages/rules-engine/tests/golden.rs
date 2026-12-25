//! Golden-тесты Security Score v0: фиксированные входные факты (`tests/golden/*.input.json`) → ожидаемый отчёт
//! (`*.expected.json`) по встроенным правилам и начальным весам. Изменение весов или правил обязано менять
//! ожидаемые файлы в том же PR (`GOLDEN_WRITE=1 cargo test -p guardian-rules-engine --test golden` перезапишет их;
//! результат читает человек в diff).
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{parse_scan_report, parse_security_event, Component, IncompleteReason};
use serde_json::Value;
use std::{fs, path::PathBuf};

fn dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/golden")
}

fn components(v: &Value) -> Vec<Component> {
    serde_json::from_value(v.clone()).unwrap()
}

fn run(name: &str) -> String {
    let v: Value = serde_json::from_str(
        &fs::read_to_string(dir().join(format!("{name}.input.json"))).unwrap(),
    )
    .unwrap();
    let report = build_report(
        &Engine::builtin(),
        &Weights::builtin(),
        ReportInput {
            report_id: v["report_id"].as_str().unwrap().into(),
            generated_at: v["generated_at"].as_str().unwrap().into(),
            events: v["events"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| parse_security_event(&e.to_string()).unwrap())
                .collect(),
            checked: components(&v["checked"]),
            incomplete: components(&v["incomplete"])
                .into_iter()
                .map(|c| (c, IncompleteReason::SourceUnread))
                .collect(),
            defender_summary: None,
        },
    )
    .unwrap();
    let json = serde_json::to_string_pretty(&report).unwrap() + "\n";
    // Отчёт проходит схему при разборе обратно.
    parse_scan_report(&json).unwrap();
    json
}

#[test]
fn golden_reports_match() {
    let mut n = 0;
    for e in fs::read_dir(dir()).unwrap() {
        let p = e.unwrap().path();
        let Some(name) = p
            .file_name()
            .and_then(|f| f.to_str())
            .and_then(|f| f.strip_suffix(".input.json"))
        else {
            continue;
        };
        n += 1;
        let got = run(name);
        let exp = dir().join(format!("{name}.expected.json"));
        if std::env::var_os("GOLDEN_WRITE").is_some() {
            fs::write(&exp, &got).unwrap();
        }
        assert_eq!(got, fs::read_to_string(&exp).unwrap(), "{name}");
    }
    assert!(n >= 9);
}

fn score_and_status(name: &str) -> (u64, String) {
    let v: Value = serde_json::from_str(&run(name)).unwrap();
    (
        v["score"].as_u64().unwrap(),
        v["status"].as_str().unwrap().into(),
    )
}

#[test]
fn golden_scores_are_the_expected_numbers() {
    let want = [
        ("healthy", 100, "ok"),
        ("defender_unavailable", 90, "attention"),
        ("firewall_unavailable", 90, "attention"),
        ("nothing_checked", 60, "attention"),
        ("windows_update_unavailable", 90, "attention"),
        ("autostart_unavailable", 90, "attention"),
        ("programs_incomplete", 97, "attention"),
        ("risky", 30, "risk"),
        ("threat_not_in_score", 100, "attention"),
    ];
    for (n, s, st) in want {
        assert_eq!(score_and_status(n), (s, st.into()), "{n}");
    }
}
