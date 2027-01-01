use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::vulns::{check, parse_kev, parse_nvd, utc_secs, Feed, TTL_SECS};
use guardian_rules_engine::Engine;
use guardian_shared_types::{
    Confidence, DefenderSummary, InstalledProgram, ProgramSource, RealtimeState, ReportStatus,
    ThreatSourceId, ThreatSourceState, VulnerabilityCheck,
};

const AS_OF: &str = "2026-12-24T10:00:00";

fn kev(entries: &[(&str, &str, &str)]) -> Feed {
    let v: Vec<_> = entries
        .iter()
        .map(|(c, v, p)| serde_json::json!({"cveID": c, "vendorProject": v, "product": p}))
        .collect();
    let doc = serde_json::json!({"dateReleased": format!("{AS_OF}.123Z"), "vulnerabilities": v});
    parse_kev(&doc.to_string()).unwrap()
}

fn cpe(criteria: &str, end_excl: Option<&str>) -> serde_json::Value {
    let mut m = serde_json::json!({"vulnerable": true, "criteria": criteria});
    if let Some(v) = end_excl {
        m["versionEndExcluding"] = v.into();
    }
    m
}

fn nvd(cve: &str, status: &str, operator: Option<&str>, m: serde_json::Value) -> Feed {
    let mut config = serde_json::json!({"nodes": [{"operator": "OR", "cpeMatch": [m]}]});
    if let Some(o) = operator {
        config["operator"] = o.into();
    }
    let doc = serde_json::json!({"timestamp": AS_OF, "vulnerabilities": [
        {"cve": {"id": cve, "vulnStatus": status, "configurations": [config]}}
    ]});
    parse_nvd(&doc.to_string()).unwrap()
}

fn prog(name: &str, publisher: &str, version: &str) -> InstalledProgram {
    InstalledProgram::new(
        name.into(),
        Some(publisher.into()),
        ProgramSource::Machine,
        None,
        Some(version.into()),
    )
    .unwrap()
}

fn zip(version: &str) -> InstalledProgram {
    prog("7-Zip 23.01 (x64)", "Igor Pavlov", version)
}

fn zip_nvd() -> Feed {
    let m = cpe("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", Some("24.07"));
    nvd("CVE-2024-0001", "Analyzed", None, m)
}

fn now() -> u64 {
    utc_secs("2026-12-25T00:00:00Z").unwrap()
}

fn run(p: InstalledProgram, k: Option<&Feed>, n: &[Feed], now: u64) -> VulnerabilityCheck {
    check(&[p], k, n, now).unwrap()
}

#[test]
fn version_in_range_is_high_confidence_with_source_and_date() {
    let r = run(zip("23.01"), None, &[zip_nvd()], now());
    let m = &r.items()[0];
    assert_eq!(
        (m.cve(), m.source()),
        ("CVE-2024-0001", ThreatSourceId::Nvd)
    );
    assert_eq!(m.confidence(), Confidence::High);
    assert_eq!(m.as_of(), "2026-12-24T10:00:00Z");
    assert!(!m.known_exploited());
}

#[test]
fn fixed_version_is_not_reported_even_if_kev_lists_the_product() {
    let k = kev(&[("CVE-2024-0001", "7-Zip", "7-Zip")]);
    let r = run(zip("24.07"), Some(&k), &[zip_nvd()], now());
    assert!(r.items().is_empty());
}

#[test]
fn kev_marks_nvd_match_and_alone_is_low_confidence() {
    let k = kev(&[("CVE-2024-0001", "7-Zip", "7-Zip")]);
    let r = run(zip("23.01"), Some(&k), &[zip_nvd()], now());
    assert_eq!(r.items().len(), 1);
    assert!(r.items()[0].known_exploited());

    let r = run(zip("23.01"), Some(&k), &[], now());
    let m = &r.items()[0];
    assert_eq!(
        (m.source(), m.confidence()),
        (ThreatSourceId::CisaKev, Confidence::Low)
    );
    assert!(m.known_exploited());
}

#[test]
fn other_publisher_lowers_confidence_and_other_names_do_not_match() {
    let m = cpe("cpe:2.3:a:rarlab:winrar:*:*:*:*:*:*:*:*", Some("7.0"));
    let f = [nvd("CVE-2023-0002", "Analyzed", None, m)];
    let r = run(
        prog("WinRAR 6.02 (64-bit)", "win.rar GmbH", "6.02.0"),
        None,
        &f,
        now(),
    );
    assert_eq!(r.items()[0].confidence(), Confidence::Medium);
    let r = run(prog("WinRAR Password Tool", "x", "1.0"), None, &f, now());
    assert!(r.items().is_empty());
}

#[test]
fn vendor_prefixed_names_match() {
    let m = cpe("cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", Some("120.0.1"));
    let f = [nvd("CVE-2023-0003", "Analyzed", None, m)];
    let r = run(
        prog("Google Chrome", "Google LLC", "119.0.6045.160"),
        None,
        &f,
        now(),
    );
    assert_eq!(r.items()[0].confidence(), Confidence::High);
}

#[test]
fn rejected_other_platform_and_unparsed_version_are_not_reported() {
    let all = "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*";
    let android = "cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:android:*:*";
    for f in [
        nvd("CVE-2024-0004", "Rejected", None, cpe(all, None)),
        nvd("CVE-2024-0004", "Analyzed", None, cpe(android, None)),
    ] {
        assert!(run(zip("23.01"), None, &[f], now()).items().is_empty());
    }
    assert!(run(zip("23.01-beta"), None, &[zip_nvd()], now())
        .items()
        .is_empty());
}

#[test]
fn conditional_configuration_is_medium() {
    let m = cpe("cpe:2.3:a:7-zip:7-zip:*:*:*:*:*:*:*:*", None);
    let f = [nvd("CVE-2024-0005", "Analyzed", Some("AND"), m)];
    let r = run(zip("23.01"), None, &f, now());
    assert_eq!(r.items()[0].confidence(), Confidence::Medium);
}

#[test]
fn stale_and_future_data_expire() {
    let k = kev(&[("CVE-2024-0001", "7-Zip", "7-Zip")]);
    let as_of = utc_secs("2026-12-24T10:00:00Z").unwrap();
    for t in [as_of + TTL_SECS + 1, as_of - 2 * 86_400] {
        let r = run(zip("23.01"), Some(&k), &[zip_nvd()], t);
        assert!(r.items().is_empty());
        assert!(r
            .sources()
            .iter()
            .all(|s| s.state() == ThreatSourceState::Expired));
    }
    let r = run(zip("23.01"), None, &[], now());
    assert!(r
        .sources()
        .iter()
        .all(|s| s.state() == ThreatSourceState::Unavailable));
}

#[test]
fn bad_feeds_are_rejected() {
    for bad in [
        "not json",
        "{}",
        r#"{"dateReleased":"yesterday","vulnerabilities":[]}"#,
        r#"{"dateReleased":"2026-13-45T00:00:00Z","vulnerabilities":[]}"#,
    ] {
        assert!(parse_kev(bad).is_err(), "{bad}");
    }
    // Идентификатор не по формату CVE (текст из чужого файла) в отчёт не попадает.
    let k = kev(&[("<script>", "7-Zip", "7-Zip")]);
    assert!(run(zip("23.01"), Some(&k), &[], now()).items().is_empty());
}

#[test]
fn newer_nvd_file_overrides_older_one() {
    let mut newer = serde_json::json!({"timestamp": "2026-12-24T20:00:00", "vulnerabilities": [
        {"cve": {"id": "CVE-2024-0001", "vulnStatus": "Rejected"}}
    ]});
    let newer_feed = parse_nvd(&newer.take().to_string()).unwrap();
    let r = run(zip("23.01"), None, &[zip_nvd(), newer_feed], now());
    assert!(r.items().is_empty());
}

#[test]
fn matches_go_into_report_and_status_is_not_ok() {
    let report = build_report(
        &Engine::builtin(),
        &Weights::builtin(),
        ReportInput {
            report_id: "00000000-0000-4000-8000-000000000000".into(),
            generated_at: "2026-12-25T00:00:00Z".into(),
            events: vec![],
            checked: Weights::builtin().required_components.clone(),
            incomplete: vec![],
            defender_summary: Some(DefenderSummary::new(RealtimeState::On, Some(3)).unwrap()),
        },
    )
    .unwrap();
    assert_eq!(report.status(), ReportStatus::Ok);
    let c = run(zip("23.01"), None, &[zip_nvd()], now());
    let out = guardian_rules_engine::vulns::attach(&report, c).unwrap();
    assert_eq!(out.status(), ReportStatus::Attention);
    assert_eq!(out.score(), report.score());
    assert_eq!(out.defender_summary(), report.defender_summary());
    assert!(out.defender_summary().is_some());
    assert_eq!(out.vulnerabilities().unwrap().items().len(), 1);
}

#[test]
fn skipped_nvd_file_makes_source_partial() {
    let old = serde_json::json!({"timestamp": "2026-12-01T00:00:00", "vulnerabilities": []});
    for skipped in [parse_nvd(&old.to_string()).unwrap(), Feed::unreadable()] {
        let r = run(zip("23.01"), None, &[zip_nvd(), skipped], now());
        assert_eq!(r.sources()[1].state(), ThreatSourceState::Partial);
        assert_eq!(r.items().len(), 1);
    }
    let r = run(zip("23.01"), None, &[Feed::unreadable()], now());
    assert_eq!(r.sources()[1].state(), ThreatSourceState::Unavailable);
}

#[test]
fn nvd_match_of_one_program_does_not_hide_kev_match_of_another() {
    let k = kev(&[("CVE-2024-0001", "7-Zip", "7-Zip")]);
    // У второй программы версию по диапазону не оценить: остаётся совпадение KEV по названию.
    let programs = [zip("23.01"), prog("7-Zip", "Igor Pavlov", "23.01-beta")];
    let r = check(&programs, Some(&k), &[zip_nvd()], now()).unwrap();
    assert_eq!(r.items().len(), 2);
    assert!(r.items().iter().all(|m| m.known_exploited()));
}
