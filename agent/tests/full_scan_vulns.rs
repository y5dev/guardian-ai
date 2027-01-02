//! Полная проверка службы (`full_scan`) с настоящими сборщиками, согласием и заготовленным набором (T-0221). Сети нет,
//! каталог данных — временный и удаляется. Отдельный процесс: `com::init` один на процесс.
#![cfg(windows)]

use guardian_agent::anonymize::Identity;
use guardian_agent::baseline::Baseline;
use guardian_agent::owner::Owner;
use guardian_agent::report_state::LiveReport;
use guardian_agent::scan::{full_scan, new_id, Outcome, Run};
use guardian_agent::{clock, programs, threat_data};
use guardian_rules_engine::threat_set::{finish, write, End, Kind};
use std::fs;
use std::path::PathBuf;
use std::sync::Arc;

struct Dir(PathBuf);
impl Drop for Dir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn seeded_set_matches_an_installed_program_in_full_scan() {
    // Какие программы стоят на машине, заранее не известно: набор строится по ним. Берём названия из одних латинских
    // букв и пробелов с числовой версией — такие сравниваются без пояснений в скобках и номеров в названии.
    let installed = programs::collect().expect("список программ");
    let clean = programs::redacted(&installed.programs, &Identity::from_system());
    let names: Vec<&str> = clean
        .iter()
        .filter(|p| p.hidden().is_none())
        .filter(|p| {
            p.version()
                .is_some_and(|v| v.split('.').all(|n| n.parse::<u64>().is_ok()))
        })
        .map(|p| p.name())
        .filter(|n| n.chars().all(|c| c.is_ascii_alphabetic() || c == ' '))
        .collect();
    assert!(!names.is_empty(), "на машине нет подходящей программы");

    let now = clock::now_secs();
    let records: Vec<_> = names
        .iter()
        .enumerate()
        .map(|(i, name)| {
            let product = name.split_whitespace().collect::<Vec<_>>().join("_");
            let criteria = format!("cpe:2.3:a:{product}:{product}:*:*:*:*:*:*:*:*");
            serde_json::json!({"cve": {"id": format!("CVE-2026-{:04}", i + 1), "vulnStatus": "Analyzed",
                "configurations": [{"nodes": [{"operator": "OR",
                    "cpeMatch": [{"vulnerable": true, "criteria": criteria}]}]}]}})
        })
        .collect();
    let json = serde_json::json!({
        "timestamp": clock::utc(now - 3600).trim_end_matches('Z'),
        "vulnerabilities": records,
    })
    .to_string();

    let dir = Dir(std::env::temp_dir().join(format!("guardian-full-scan-{}", std::process::id())));
    fs::create_dir_all(&dir.0).unwrap();
    let sha256 = "a".repeat(64);
    let mut set = Vec::new();
    let (timestamp, count) = write(Kind::Nvd, json.as_bytes(), &mut set).unwrap();
    let end = End {
        timestamp,
        sha256: sha256.clone(),
        records: count,
    };
    finish(&mut set, end).unwrap();
    fs::write(dir.0.join(format!("modified-{sha256}.jsonl")), set).unwrap();
    let index = serde_json::json!({"files": {"modified": {"sha256": sha256, "content": now - 3600, "confirmed": now}}});
    fs::write(dir.0.join("index.json"), index.to_string()).unwrap();
    fs::write(dir.0.join(threat_data::CONSENT), threat_data::CONSENT_TEXT).unwrap();

    let com = guardian_agent::com::init().expect("COM");
    let (live, base) = (LiveReport::new(), Arc::new(Baseline::in_memory()));
    let Outcome::Done(mut parts) = full_scan(com, &live, &base, Some(&dir.0), &Run::default())
    else {
        panic!("проверка не завершилась")
    };
    // Сеанса консоли на раннере может не быть, а совпадения видит только владелец отчёта — задаём его.
    let sid = "S-1-5-21-111-222-333-1001";
    parts.owner = Owner::new(Some(sid.into()), vec![]);
    let report = live.complete(parts, &clock::now(), new_id).unwrap();
    let report = report.for_viewer(sid);
    let found = report.vulnerabilities().expect("согласие дано — поле есть");
    assert!(
        !found.items().is_empty(),
        "набор не совпал ни с одной из {} программ",
        names.len()
    );
    assert!(found.items().iter().all(|m| names.contains(&m.program())));
}
