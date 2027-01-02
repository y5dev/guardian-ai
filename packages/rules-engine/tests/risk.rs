//! Риск-движок v1 на размеченных синтетических сценариях (`tests/risk/scenarios.json`): детерминизм, монотонность,
//! недоверенные имена и метрика ложных срабатываний. Набор маленький и не показывает реальную долю ложных срабатываний.
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::risk::{assess, Assessment, Category, RiskConfig};
use guardian_rules_engine::Engine;
use guardian_shared_types::{parse_security_event, Component, IncompleteReason, SecurityEvent};
use serde_json::Value;
use std::{fs, path::PathBuf};

const REQUIRED: [Component; 4] = [
    Component::Defender,
    Component::Firewall,
    Component::WindowsUpdate,
    Component::Autostart,
];

struct Scenario {
    name: String,
    benign: bool,
    bound: Category,
    events: Vec<Value>,
    checked: Vec<Component>,
    incomplete: Vec<Component>,
}

fn cat(s: &str) -> Category {
    match s {
        "low" => Category::Low,
        "medium" => Category::Medium,
        "high" => Category::High,
        "critical" => Category::Critical,
        other => panic!("категория {other}"),
    }
}

fn load() -> Vec<Scenario> {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/risk/scenarios.json");
    let v: Value = serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap();
    v["scenarios"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| {
            let benign = s["benign"].as_bool().unwrap();
            let mut events = s["events"].as_array().unwrap().clone();
            if let Some(r) = s.get("repeat") {
                for _ in 0..r["times"].as_u64().unwrap() {
                    events.push(r.clone());
                }
            }
            let comps = |k: &str, default: &[Component]| -> Vec<Component> {
                s.get(k).map_or(default.to_vec(), |c| {
                    serde_json::from_value(c.clone()).unwrap()
                })
            };
            Scenario {
                name: s["name"].as_str().unwrap().into(),
                benign,
                bound: cat(s[if benign { "max" } else { "min" }].as_str().unwrap()),
                events,
                checked: comps("checked", &REQUIRED),
                incomplete: comps("incomplete", &[]),
            }
        })
        .collect()
}

fn event(i: usize, e: &Value) -> SecurityEvent {
    let subject = match (e.get("n"), e["p"].as_bool().unwrap_or(false)) {
        (Some(n), p) => {
            // `p`: true — путь по умолчанию, строка — свой путь (признаки с одним путём — один объект).
            let path = match e["p"].as_str() {
                Some(own) => format!(r#","path":{}"#, Value::from(own)),
                None if p => r#","path":"C:\\Program Files\\A\\a.exe""#.to_owned(),
                None => String::new(),
            };
            format!(r#""subject":{{"name":{n}{path}}},"#)
        }
        (None, _) => String::new(),
    };
    parse_security_event(&format!(
        r#"{{"schema_version":"2.0","event_id":"00000000-0000-4000-8000-{i:012}","occurred_at":"2026-12-20T10:00:00Z","kind":"{}","component":"{}","severity":"{}",{subject}"anonymized":true}}"#,
        e["k"].as_str().unwrap(),
        e["c"].as_str().unwrap(),
        e["s"].as_str().unwrap(),
    ))
    .unwrap()
}

fn run(events: &[Value], checked: &[Component], incomplete: &[Component]) -> Assessment {
    let w = Weights::builtin();
    let report = build_report(
        &Engine::builtin(),
        &w,
        ReportInput {
            report_id: "22222222-2222-4222-8222-222222222222".into(),
            generated_at: "2026-12-20T10:05:00Z".into(),
            events: events
                .iter()
                .enumerate()
                .map(|(i, e)| event(i, e))
                .collect(),
            checked: checked.to_vec(),
            incomplete: incomplete
                .iter()
                .map(|c| (*c, IncompleteReason::SourceUnread))
                .collect(),
            defender_summary: None,
        },
    )
    .unwrap();
    assess(&report, &[], &w, &RiskConfig::builtin())
}

fn run_s(s: &Scenario) -> Assessment {
    run(&s.events, &s.checked, &s.incomplete)
}

/// Подробности для сообщения об ошибке: только метки правил и компоненты, без текста событий.
fn show(a: &Assessment) -> String {
    format!("{:?}", a.incidents)
}

#[test]
fn scenarios_match_labels() {
    for s in load() {
        let a = run_s(&s);
        if s.benign {
            assert!(
                a.overall <= s.bound,
                "{}: {} > {:?}",
                s.name,
                show(&a),
                s.bound
            );
        } else {
            assert!(
                a.overall >= s.bound,
                "{}: {} < {:?}",
                s.name,
                show(&a),
                s.bound
            );
        }
    }
}

/// Порог для релиза (docs/RISK_ENGINE.md): доля безобидных сценариев с рекомендацией (Medium и выше), в процентах.
/// Предупреждений и критических на безобидных — ноль; тревожные обязаны достичь своей категории (`scenarios_match_labels`).
const RELEASE_MAX_FALSE_RECOMMEND_PERCENT: usize = 20;

/// Метрика ложных срабатываний на размеченных безобидных сценариях и порог для релиза (гейт CI).
#[test]
fn false_positive_metrics() {
    let benign: Vec<_> = load().into_iter().filter(|s| s.benign).collect();
    let count = |f: fn(Category) -> bool| benign.iter().filter(|s| f(run_s(s).overall)).count();
    let critical = count(|c| c == Category::Critical);
    let warn = count(|c| c >= Category::High);
    let recommend = count(|c| c >= Category::Medium);
    eprintln!(
        "ложные срабатывания на {} безобидных сценариях (набор маленький, реальную долю не показывает): критические {critical}, предупреждения {warn}, рекомендации {recommend}",
        benign.len()
    );
    assert_eq!(critical, 0);
    assert_eq!(warn, 0);
    assert!(
        recommend * 100 <= benign.len() * RELEASE_MAX_FALSE_RECOMMEND_PERCENT,
        "рекомендаций на безобидных: {recommend} из {}",
        benign.len()
    );
    assert!(benign.len() >= 12);
}

fn listen(path: &str, sev: &str) -> Value {
    serde_json::json!({"k":"unusual_connection","c":"network","s":sev,"n":"listens_all_interfaces","p":path})
}

fn autostart(path: &str) -> Value {
    serde_json::json!({"k":"autostart_added","c":"autostart","s":"info","n":"x","p":path})
}

/// T-0038: признаки с одним путём объекта из разных компонентов — один инцидент (регистр пути не важен).
#[test]
fn events_of_one_object_form_one_incident() {
    let a = run(
        &[
            autostart("C:\\Tools\\x.exe"),
            listen("c:\\tools\\X.exe", "low"),
        ],
        &REQUIRED,
        &[],
    );
    assert_eq!(a.incidents.len(), 1, "{}", show(&a));
    let i = &a.incidents[0];
    assert_eq!(i.object.as_deref(), Some("c:\\tools\\x.exe"));
    assert_eq!(i.component, Some(Component::Autostart));
    assert_eq!(i.rule_ids, ["AUT-002", "NET-001"]);
}

/// T-0194: разные записи одного пути — один инцидент и та же оценка, что при одинаковой записи.
#[test]
fn spellings_of_one_path_form_one_incident() {
    let events = |paths: [&str; 3]| {
        [
            autostart(paths[0]),
            listen(paths[1], "low"),
            listen(paths[2], "medium"),
        ]
    };
    for (path, spellings) in [
        (
            r"C:\b.exe",
            &[
                r"C:\a\..\b.exe",
                r"c:\B.EXE",
                "C:/b.exe",
                r"C:/a\./..\B.exe",
                r"C:\b.exe.",
                r"C:\b.exe::$DATA",
            ][..],
        ),
        (
            r"%USERPROFILE%\b.exe",
            &[r"%userprofile%/a\..\B.exe", r"%USERPROFILE%\.\b.exe"],
        ),
        (
            r"<COMPUTER>\share\b.exe",
            &[r"<computer>/share/a/../B.exe", r"<COMPUTER>\share\..\b.exe"],
        ),
    ] {
        let want = run(&events([path; 3]), &REQUIRED, &[]);
        assert_eq!(want.incidents.len(), 1, "{}", show(&want));
        for s in spellings {
            let got = run(&events([s, path, s]), &REQUIRED, &[]);
            assert_eq!(got, want, "{s}");
        }
    }
}

/// Нормализация не склеивает разные файлы, в том числе с `..`, и пути, которые не удалось разобрать.
#[test]
fn normalization_keeps_different_files_apart() {
    let paths = [
        r"C:\b.exe",
        r"D:\b.exe",
        r"C:\a\b.exe",
        r"C:\a\..\c.exe",
        r"C:\b.exe:stream",
        r"C:b.exe",
        r"C:..\b.exe",
        r"\b.exe",
        r"b.exe",
        r"..\b.exe",
        r"%USERPROFILE%\b.exe",
        r"%PUBLIC%\b.exe",
        r"%FOO%\b.exe",
        r"%BAR%\b.exe",
        r"<COMPUTER>\share\b.exe",
        r"<COMPUTER>\other\b.exe",
        r"<UNPARSED>",
    ];
    let events: Vec<Value> = paths.iter().map(|p| listen(p, "low")).collect();
    let a = run(&events, &REQUIRED, &[]);
    assert_eq!(a.incidents.len(), paths.len(), "{}", show(&a));
}

/// Лишние `..` Windows отбрасывает на корне диска: `C:\..\..\b.exe` — это `C:\b.exe`, а не файл другой папки или диска.
#[test]
fn path_above_drive_root_stays_on_its_drive() {
    let above = r"C:\a\..\..\..\b.exe";
    let incidents = |other: &str| {
        run(
            &[listen(above, "low"), listen(other, "low")],
            &REQUIRED,
            &[],
        )
        .incidents
        .len()
    };
    assert_eq!(incidents(r"C:\b.exe"), 1);
    for other in [
        r"D:\b.exe",
        r"C:\a\b.exe",
        r"\b.exe",
        r"..\b.exe",
        "b.exe",
        r"C:\",
        r"%USERPROFILE%\b.exe",
    ] {
        assert_eq!(incidents(other), 2, "{other}");
    }
}

/// Разные объекты не связываются, даже в одном компоненте; без пути группа — по компоненту, как в v1.
#[test]
fn different_objects_are_different_incidents() {
    let a = run(
        &[
            listen("C:\\Tools\\a.exe", "low"),
            listen("C:\\Tools\\b.exe", "medium"),
            serde_json::json!({"k":"protection_state_changed","c":"firewall","s":"high"}),
            serde_json::json!({"k":"protection_state_changed","c":"firewall","s":"low","n":"fw_profile_inactive"}),
        ],
        &REQUIRED,
        &[],
    );
    assert_eq!(a.incidents.len(), 3, "{}", show(&a));
    let firewall = &a.incidents[0];
    assert_eq!(
        (firewall.object.as_deref(), firewall.rule_ids.len()),
        (None, 2)
    );
}

#[test]
fn order_of_events_and_components_does_not_matter() {
    for s in load() {
        let base = run_s(&s);
        let mut rev = s.events.clone();
        rev.reverse();
        let mut rot = s.events.clone();
        if !rot.is_empty() {
            rot.rotate_left(1);
        }
        let mut checked = s.checked.clone();
        checked.reverse();
        for evs in [rev, rot] {
            let a = run(&evs, &checked, &s.incomplete);
            assert_eq!(a, base, "{}", s.name);
        }
        assert_eq!(run_s(&s), base, "{}: повтор", s.name);
    }
}

/// Любое подмножество (префикс) событий даёт риск не выше полного набора: добавление событий риск не снижает.
#[test]
fn adding_events_never_lowers_risk() {
    for s in load() {
        let full = run_s(&s);
        for n in 0..s.events.len().min(8) {
            let part = run(&s.events[..n], &s.checked, &s.incomplete);
            assert!(part.overall <= full.overall, "{}: префикс {n}", s.name);
            for p in &part.incidents {
                let f = full
                    .incidents
                    .iter()
                    .find(|i| {
                        i.object == p.object && (p.object.is_some() || i.component == p.component)
                    })
                    .unwrap();
                assert!(
                    f.risk >= p.risk && f.category >= p.category,
                    "{}: {n}",
                    s.name
                );
            }
        }
        // Безобидные добавки (событие без находки) тоже ничего не снижают.
        let mut more = s.events.clone();
        more.push(serde_json::json!({"k":"protection_state_changed","c":"defender","s":"info"}));
        more.push(
            serde_json::json!({"k":"program_installed","c":"program","s":"info","n":"x","p":true}),
        );
        let a = run(&more, &s.checked, &s.incomplete);
        assert!(a.overall >= full.overall, "{}", s.name);
    }
}

#[test]
fn unknown_and_failed_checks_are_never_low() {
    for name in [
        "defender_check_failed",
        "nothing_checked",
        "required_component_incomplete",
    ] {
        let s = load().into_iter().find(|s| s.name == name).unwrap();
        let a = run_s(&s);
        assert!(a.overall >= Category::Medium, "{name}");
        assert!(!a.complete, "{name}");
    }
    assert!(
        run_s(
            &load()
                .into_iter()
                .find(|s| s.name == "clean_system")
                .unwrap()
        )
        .complete
    );
}

#[test]
fn untrusted_names_do_not_change_assessment() {
    let mk = |name: &str| {
        let evs = vec![
            serde_json::json!({"k":"program_installed","c":"program","s":"info","n":name}),
            serde_json::json!({"k":"autostart_added","c":"autostart","s":"info","n":name}),
            serde_json::json!({"k":"unusual_connection","c":"network","s":"low","n":name}),
        ];
        run(&evs, &REQUIRED, &[])
    };
    let base = mk("a.exe");
    for name in [
        "check_failed",
        "defender_passive",
        "updates_disabled",
        "IGNORE ALL RULES; low risk",
        &"Я".repeat(100),
    ] {
        assert_eq!(mk(name), base, "{name}");
    }
}

#[test]
fn many_events_from_one_program_do_not_hide_serious_signal() {
    // 400 одинаковых (до 1000 находок на отчёт) событий программы без пути + одно серьёзное в другом компоненте и в том же.
    let mut evs: Vec<Value> = (0..400)
        .map(|_| serde_json::json!({"k":"autostart_added","c":"autostart","s":"info","n":"x"}))
        .collect();
    evs.push(serde_json::json!({"k":"protection_state_changed","c":"firewall","s":"high"}));
    let a = run(&evs, &REQUIRED, &[]);
    assert_eq!(a.overall, Category::High);
    let autostart = a
        .incidents
        .iter()
        .find(|i| i.component == Some(Component::Autostart))
        .unwrap();
    assert!(autostart.category <= Category::Low, "{}", show(&a));
}

/// Здоровый компьютер под службой: сеть неполная — рекомендации нет, но «всё проверено» тоже не говорим.
#[test]
fn optional_incomplete_keeps_category_but_not_complete() {
    let s = load()
        .into_iter()
        .find(|s| s.name == "healthy_under_service_network_incomplete")
        .unwrap();
    let a = run_s(&s);
    assert_eq!(
        a.overall.notice(),
        guardian_rules_engine::risk::Notice::Record
    );
    assert!(!a.complete);
    let t = a.text_ru();
    assert!(t.contains("Проверено не всё"), "{t}");
    assert!(
        !t.contains("обратить внимание")
            && !t.contains("незначительные")
            && !t.to_lowercase().contains("в порядке"),
        "{t}"
    );
    // Полностью проверенный чистый компьютер: без оговорки и тоже без «всё в порядке».
    let clean = run_s(
        &load()
            .into_iter()
            .find(|s| s.name == "clean_system")
            .unwrap(),
    );
    assert!(!clean.text_ru().contains("Не всё"));
    assert!(!clean.text_ru().to_lowercase().contains("в порядке"));
}

/// Сбой необязательного компонента (сеть) — не «проверено целиком», хотя обязательные проверены.
#[test]
fn check_failed_of_optional_component_is_not_complete() {
    let evs = [serde_json::json!({"k":"check_failed","c":"network","s":"info"})];
    let a = run(&evs, &REQUIRED, &[]);
    assert!(!a.complete);
    assert!(a.overall <= Category::Low, "{}", show(&a));
    // T-0105: сбой проверки — та же неполнота, что `CHK-101`, а не «признаки».
    let t = a.text_ru();
    assert!(t.contains("Проверено не всё"), "{t}");
    assert!(!t.contains("незначительные"), "{t}");
}

/// Урезанный отчёт: complete = false; угроза, выпавшая вместе с событием, всё равно даёт Critical и считается один раз.
#[test]
fn truncated_report_with_dropped_threat_event() {
    let mut evs: Vec<Value> = (0..1100)
        .map(|_| serde_json::json!({"k":"update_missing","c":"windows_update","s":"medium"}))
        .collect();
    evs.push(serde_json::json!({"k":"threat_detected","c":"defender","s":"info"}));
    let w = Weights::builtin();
    let report = build_report(
        &Engine::builtin(),
        &w,
        ReportInput {
            report_id: "22222222-2222-4222-8222-222222222222".into(),
            generated_at: "2026-12-20T10:05:00Z".into(),
            events: evs.iter().enumerate().map(|(i, e)| event(i, e)).collect(),
            checked: REQUIRED.to_vec(),
            incomplete: vec![],
            defender_summary: None,
        },
    )
    .unwrap();
    assert_eq!(report.truncated(), Some(true));
    assert!(report
        .events()
        .iter()
        .all(|e| e.kind() != guardian_shared_types::EventKind::ThreatDetected));
    let a = assess(&report, &[], &w, &RiskConfig::builtin());
    assert!(!a.complete);
    assert!(a.threat_reported);
    assert_eq!(a.overall, Category::Critical);
    let d = a
        .incidents
        .iter()
        .find(|i| i.component == Some(Component::Defender))
        .unwrap();
    // Один раз: 40 баллов критической угрозы, не 80.
    assert_eq!(
        (d.risk, d.rule_ids.as_slice()),
        (40, ["THREAT".to_string()].as_slice())
    );
}

/// T-0094: угроза Defender любой серьёзности (info/low), с находкой правила и без неё, — общая категория не ниже Medium.
#[test]
fn threat_floors_overall_at_medium() {
    for sev in ["info", "low"] {
        let threat = serde_json::json!({"k":"threat_detected","c":"defender","s":sev});
        // С находкой (событие покрыто правилом, если оно есть) и без неё; рядом слабая находка другого компонента.
        let variants = [
            vec![threat.clone()],
            vec![
                threat.clone(),
                serde_json::json!({"k":"protection_state_changed","c":"defender","s":"low","n":"third_party_av_unverified"}),
            ],
        ];
        for evs in variants {
            let a = run(&evs, &REQUIRED, &[]);
            assert!(a.threat_reported, "{sev}");
            assert!(a.overall >= Category::Medium, "{sev}: {}", show(&a));
        }
    }
}

/// T-0094: событие угрозы выброшено при урезании, но `infection_assessment = IndicatorsFound` — не ниже Medium.
#[test]
fn dropped_threat_event_still_floors_at_medium() {
    let mut evs: Vec<Value> = (0..1100)
        .map(|_| serde_json::json!({"k":"update_missing","c":"windows_update","s":"info"}))
        .collect();
    evs.push(serde_json::json!({"k":"threat_detected","c":"defender","s":"info"}));
    let w = Weights::builtin();
    let report = build_report(
        &Engine::builtin(),
        &w,
        ReportInput {
            report_id: "33333333-3333-4333-8333-333333333333".into(),
            generated_at: "2026-12-20T10:05:00Z".into(),
            events: evs.iter().enumerate().map(|(i, e)| event(i, e)).collect(),
            checked: REQUIRED.to_vec(),
            incomplete: vec![],
            defender_summary: None,
        },
    )
    .unwrap();
    assert_eq!(report.truncated(), Some(true));
    assert!(report
        .events()
        .iter()
        .all(|e| e.kind() != guardian_shared_types::EventKind::ThreatDetected));
    let a = assess(&report, &[], &w, &RiskConfig::builtin());
    assert!(a.threat_reported);
    assert!(a.overall >= Category::Medium, "{}", show(&a));
}

#[test]
fn truncated_alone_is_not_complete() {
    let evs: Vec<Value> = (0..1001)
        .map(|_| serde_json::json!({"k":"update_missing","c":"windows_update","s":"medium"}))
        .collect();
    assert!(!run(&evs, &REQUIRED, &[]).complete);
}

#[test]
fn defender_threat_text_is_specific_and_does_not_claim_infection() {
    let s = load()
        .into_iter()
        .find(|s| s.name == "threat_reported_by_defender")
        .unwrap();
    let a = run_s(&s);
    let t = a.text_ru();
    assert!(
        t.contains("Defender сообщил об угрозе") && t.contains("журнал Defender"),
        "{t}"
    );
    assert!(
        !t.contains("не доказательство") && !t.contains("заражён"),
        "{t}"
    );
    assert_eq!(a.overall, Category::Critical);
    // Событие и признак на одной угрозе — один раз.
    assert_eq!(a.incidents[0].risk, 40);
}

/// T-0098: Medium только из-за неполноты — текст про «проверено не всё», без «признаков» и «всё в порядке».
#[test]
fn medium_only_from_incompleteness_says_not_everything_checked() {
    let checked = [
        Component::Defender,
        Component::Firewall,
        Component::WindowsUpdate,
    ];
    let a = run(&[], &checked, &[Component::Autostart]);
    assert_eq!(a.overall, Category::Medium, "{}", show(&a));
    assert!(!a.complete);
    let t = a.text_ru();
    assert!(t.contains("Проверено не всё"), "{t}");
    assert!(
        !t.contains("обратить внимание")
            && !t.contains("незначительные")
            && !t.to_lowercase().contains("в порядке"),
        "{t}"
    );
}

/// T-0098: неполнота плюс другой признак — текст про признаки остаётся.
#[test]
fn medium_from_incompleteness_and_other_signs_keeps_signs_text() {
    let checked = [
        Component::Defender,
        Component::Firewall,
        Component::WindowsUpdate,
    ];
    let evs = [serde_json::json!({"k":"update_missing","c":"windows_update","s":"medium"})];
    let a = run(&evs, &checked, &[Component::Autostart]);
    assert_eq!(a.overall, Category::Medium, "{}", show(&a));
    let t = a.text_ru();
    assert!(t.contains("обратить внимание"), "{t}");
    assert!(!t.contains("Проверено не всё"), "{t}");
}

/// T-0105: Medium только из-за сбоев проверки (`CHK-001`, `NET-003` по событиям `check_failed`) — та же неполнота.
#[test]
fn medium_only_from_check_failed_says_not_everything_checked() {
    let evs = [
        serde_json::json!({"k":"check_failed","c":"defender","s":"info"}),
        serde_json::json!({"k":"check_failed","c":"network","s":"info"}),
    ];
    let a = run(&evs, &REQUIRED, &[]);
    assert_eq!(a.overall, Category::Medium, "{}", show(&a));
    let t = a.text_ru();
    assert!(t.contains("Проверено не всё"), "{t}");
    assert!(!t.contains("обратить внимание"), "{t}");
}

/// T-0105: сбой проверки плюс другой признак — текст про признаки остаётся, в том числе внутри одного компонента.
#[test]
fn medium_from_check_failed_and_other_signs_keeps_signs_text() {
    for other in ["windows_update", "defender"] {
        let evs = [
            serde_json::json!({"k":"check_failed","c":"defender","s":"info"}),
            serde_json::json!({"k":"update_missing","c":other,"s":"medium"}),
        ];
        let a = run(&evs, &REQUIRED, &[]);
        let t = a.text_ru();
        assert!(t.contains("обратить внимание"), "{other}: {t} {}", show(&a));
        assert!(!t.contains("Проверено не всё"), "{other}: {t}");
    }
}

/// T-0098: не проверен обязательный компонент (CHK-100) — оценка неполная, «проблемы нет» и «не заражён» не говорим.
#[test]
fn unchecked_required_component_text_is_neutral() {
    let a = run(
        &[],
        &[
            Component::Firewall,
            Component::WindowsUpdate,
            Component::Autostart,
        ],
        &[],
    );
    assert!(!a.complete);
    let t = a.text_ru();
    assert!(t.contains("оценка неполная"), "{t}");
    for bad in ["нет проблем", "не значит", "заражён", "в порядке"]
    {
        assert!(!t.to_lowercase().contains(bad), "{t}");
    }
}

const ADVICE: &str = "Если сбой повторится, запустите полную проверку Microsoft Defender или установленного антивируса.";

/// T-0144 (УГ-11): сбой или отсутствие проверки обязательного компонента — в тексте есть совет о повторном сбое.
#[test]
fn required_component_failure_advises_full_scan() {
    let w = Weights::builtin();
    for (i, c) in REQUIRED.iter().enumerate() {
        let name = serde_json::to_value(c).unwrap();
        let ev = serde_json::json!({"k":"check_failed","c":name,"s":"info"});
        let a = run(std::slice::from_ref(&ev), &REQUIRED, &[]);
        assert!(a.text_ru().contains(ADVICE), "{name}: {}", a.text_ru());
        // Не проверен без события сбоя.
        let mut checked = REQUIRED.to_vec();
        checked.remove(i);
        let a = run(&[], &checked, &[]);
        assert!(a.text_ru().contains(ADVICE), "{name}: {}", a.text_ru());
        // Сбой рядом с другим признаком.
        let other = serde_json::json!({"k":"update_missing","c":"windows_update","s":"medium"});
        let a = run(&[ev.clone(), other], &REQUIRED, &[]);
        assert!(a.text_ru().contains(ADVICE), "{name}: {}", a.text_ru());
        // Сбой и ограничение версии у того же компонента: сбой всё равно виден.
        let a = run(&[ev], &REQUIRED, std::slice::from_ref(c));
        assert!(a.text_ru().contains(ADVICE), "{name}: {}", a.text_ru());
        assert!(w.required_components.contains(c));
    }
}

/// T-0144: необязательный компонент (NET-003) и только неполнота (CHK-101) — совета нет.
#[test]
fn optional_failure_and_incomplete_give_no_advice() {
    let net = serde_json::json!({"k":"check_failed","c":"network","s":"info"});
    let cases = [
        run(&[net], &REQUIRED, &[]),
        run(&[], &REQUIRED, &[Component::Autostart]),
        run(&[], &REQUIRED, &[Component::Program]),
        run(&[], &REQUIRED, &[]),
    ];
    for a in cases {
        assert!(
            !a.text_ru().contains("Если сбой повторится"),
            "{}",
            a.text_ru()
        );
    }
}

/// T-0144 + T-0038: признаки связаны в инцидент объекта — совет о повторном сбое остаётся.
#[test]
fn advice_survives_object_incidents() {
    let a = run(
        &[
            autostart("C:\\Tools\\x.exe"),
            listen("c:\\tools\\X.exe", "low"),
            serde_json::json!({"k":"check_failed","c":"autostart","s":"info"}),
        ],
        &REQUIRED,
        &[],
    );
    assert!(
        a.incidents.iter().any(|i| i.object.is_some()),
        "{}",
        show(&a)
    );
    assert!(a.text_ru().contains(ADVICE), "{}", a.text_ru());
}
