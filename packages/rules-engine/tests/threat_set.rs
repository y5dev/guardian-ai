//! Набор записей между процессом разбора и службой (T-0155): строгая проверка и отбор по программам.
use guardian_rules_engine::threat_set::{finish, load, merge, read, write, End, Kind, Wanted};
use guardian_rules_engine::vulns::{check, utc_secs, Feed};
use guardian_shared_types::{InstalledProgram, ProgramSource, ThreatSourceState};

const SHA: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";

fn nvd(timestamp: &str, items: &[(&str, &str, Option<&str>)]) -> String {
    let v: Vec<_> = items
        .iter()
        .map(|(cve, product, below)| {
            let mut m = serde_json::json!({"vulnerable": true, "criteria": format!("cpe:2.3:a:v:{product}:*:*:*:*:*:*:*:*")});
            if let Some(b) = below {
                m["versionEndExcluding"] = (*b).into();
            }
            serde_json::json!({"cve": {"id": cve, "vulnStatus": "Analyzed", "descriptions": [{"value": "текст"}],
                "configurations": [{"nodes": [{"operator": "OR", "cpeMatch": [m]}]}]}})
        })
        .collect();
    serde_json::json!({"format": "NVD_CVE", "vulnerabilities": v, "timestamp": timestamp})
        .to_string()
}

fn set(kind: Kind, json: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let (timestamp, records) = write(kind, json.as_bytes(), &mut out).unwrap();
    let sha256 = SHA.into();
    finish(
        &mut out,
        End {
            timestamp,
            sha256,
            records,
        },
    )
    .unwrap();
    out
}

fn prog(name: &str, version: &str) -> InstalledProgram {
    let source = ProgramSource::Machine;
    InstalledProgram::new(
        name.into(),
        Some("V".into()),
        source,
        None,
        Some(version.into()),
    )
    .unwrap()
}

fn cves(p: &[InstalledProgram], feeds: &[Feed], now: &str) -> Vec<String> {
    let c = check(p, None, feeds, utc_secs(now).unwrap()).unwrap();
    c.items().iter().map(|i| i.cve().to_owned()).collect()
}

const NOW: &str = "2027-01-01T12:00:00Z";

#[test]
fn parsed_set_round_trips_and_matches() {
    let s = set(
        Kind::Nvd,
        &nvd(
            "2027-01-01T03:00:00.123",
            &[
                ("CVE-2026-0001", "foobar", Some("2.0")),
                ("CVE-2026-0002", "other", None),
            ],
        ),
    );
    assert_eq!(read(&s[..]).unwrap().records, 2);
    let p = [prog("FooBar", "1.0")];
    let f = load(&s[..], &Wanted::new(&p), None, false).unwrap();
    assert_eq!(cves(&p, &[f], NOW), ["CVE-2026-0001"]);
}

#[test]
fn kev_set_marks_known_exploited_without_matching_name() {
    let kev = r#"{"dateReleased":"2027-01-01T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2026-0001","vendorProject":"X","product":"Renamed"}]}"#;
    let (k, n) = (
        set(Kind::Kev, kev),
        set(
            Kind::Nvd,
            &nvd("2027-01-01T03:00:00", &[("CVE-2026-0001", "foobar", None)]),
        ),
    );
    let p = [prog("FooBar", "1.0")];
    let w = Wanted::new(&p);
    let kev = load(&k[..], &w, None, true).unwrap();
    let nvd = [load(&n[..], &w, None, false).unwrap()];
    let c = check(&p, Some(&kev), &nvd, utc_secs(NOW).unwrap()).unwrap();
    assert!(c.items()[0].known_exploited());
}

#[test]
fn anything_but_a_complete_valid_set_is_rejected() {
    let good = set(
        Kind::Nvd,
        &nvd(
            "2027-01-01T03:00:00",
            &[("CVE-2026-0001", "foobar", Some("2.0"))],
        ),
    );
    let text = String::from_utf8(good.clone()).unwrap();
    assert!(read(&good[..]).is_ok());
    // Обрыв в любом месте.
    for cut in [0, 10, text.find('\n').unwrap() + 1, text.len() - 1] {
        assert!(read(&good[..cut]).is_err(), "обрыв на {cut}");
    }
    for (from, to) in [
        ("CVE-2026-0001", "CVE-x"),
        ("\"foobar\"", "\"Foo\\u0007Bar\""),
        ("\"2.0\"", "\"2\\n0\""),
        ("\"conditional\":false", "\"conditional\":false,\"extra\":1"),
        ("\"records\":1", "\"records\":2"),
        (SHA, "zz"),
        ("2027-01-01T03", "2027-13-01T03"),
    ] {
        let t = text.replacen(from, to, 1);
        assert_ne!(t, text, "{from}");
        assert!(read(t.as_bytes()).is_err(), "{from} → {to}");
    }
    assert!(
        read([&good[..], b"{}\n"].concat().as_slice()).is_err(),
        "лишнее после конца"
    );
}

#[test]
fn broken_source_gives_no_set() {
    let ok = nvd("2027-01-01T03:00:00", &[("CVE-2026-0001", "foobar", None)]);
    let deep = "[".repeat(100_000);
    for bad in [
        &ok[..ok.len() - 1],
        "",
        "{}",
        "[]",
        &format!("{ok}x"),
        &deep,
        r#"{"vulnerabilities":[]}"#,
    ] {
        assert!(
            write(Kind::Nvd, bad.as_bytes(), &mut Vec::new()).is_err(),
            "{:.40}",
            bad
        );
        assert!(
            write(Kind::Kev, bad.as_bytes(), &mut Vec::new()).is_err(),
            "{:.40}",
            bad
        );
    }
}

/// Годовой файл не менялся с октября, но источник вчера подтвердил его хеш: используется. Без подтверждения и через
/// 7 дней после него — нет.
#[test]
fn unchanged_file_is_valid_only_for_seven_days_after_confirmation() {
    let s = set(
        Kind::Nvd,
        &nvd("2026-10-21T03:00:00", &[("CVE-2005-0001", "foobar", None)]),
    );
    let p = [prog("FooBar", "1.0")];
    let state = |confirmed: Option<&str>, now: &str| {
        let f = load(&s[..], &Wanted::new(&p), confirmed, false).unwrap();
        let c = check(&p, None, &[f], utc_secs(now).unwrap()).unwrap();
        (c.sources()[1].state(), c.items().len())
    };
    let yesterday = Some("2026-12-31T12:00:00Z");
    assert_eq!(state(None, NOW), (ThreatSourceState::Expired, 0));
    assert_eq!(state(yesterday, NOW), (ThreatSourceState::Fresh, 1));
    assert_eq!(
        state(yesterday, "2027-01-07T12:00:00Z"),
        (ThreatSourceState::Fresh, 1)
    );
    assert_eq!(
        state(yesterday, "2027-01-07T12:00:01Z"),
        (ThreatSourceState::Expired, 0)
    );
}

/// Действует более новое содержимое, а не более позднее подтверждение: `modified` исправил CVE после выхода годового файла.
#[test]
fn newer_content_wins_over_later_confirmation() {
    let year = set(
        Kind::Nvd,
        &nvd("2027-01-01T03:00:00", &[("CVE-2026-0001", "foobar", None)]),
    );
    let modified = set(
        Kind::Nvd,
        &nvd("2027-01-01T08:00:00", &[("CVE-2026-0001", "other", None)]),
    );
    let p = [prog("FooBar", "1.0")];
    let w = Wanted::new(&p);
    let year = load(&year[..], &w, Some("2027-01-01T10:00:00Z"), false).unwrap();
    let modified = load(&modified[..], &w, None, true).unwrap();
    assert!(cves(&p, &[year, modified], NOW).is_empty());
}

/// Накопление: новая запись заменяет прежнюю, остальные прежние остаются; дата и SHA-256 — нового файла. Повреждённый
/// вход — ошибка, а не неполный набор.
#[test]
fn merge_prefers_new_records_and_keeps_the_rest() {
    let old = set(
        Kind::Nvd,
        &nvd(
            "2026-12-30T00:00:00",
            &[
                ("CVE-2026-0001", "editor", Some("9.0")),
                ("CVE-2026-0002", "editor", Some("9.0")),
            ],
        ),
    );
    let new = set(
        Kind::Nvd,
        &nvd(
            "2026-12-31T00:00:00",
            &[
                ("CVE-2026-0001", "editor", Some("1.0")),
                ("CVE-2026-0003", "editor", Some("9.0")),
            ],
        ),
    );
    let mut out = Vec::new();
    merge(&new[..], &old[..], &mut out).unwrap();
    let end = read(&out[..]).unwrap();
    assert_eq!(
        (end.records, end.timestamp.as_str(), end.sha256.as_str()),
        (3, "2026-12-31T00:00:00", SHA)
    );
    let p = [prog("Editor", "2.0")];
    let feed = load(&out[..], &Wanted::new(&p), None, true).unwrap();
    assert_eq!(cves(&p, &[feed], NOW), ["CVE-2026-0002", "CVE-2026-0003"]);
    for (n, o) in [(&new[..new.len() - 2], &old[..]), (&new, &old[..9])] {
        assert!(merge(n, o, &mut Vec::new()).is_err());
    }
}
