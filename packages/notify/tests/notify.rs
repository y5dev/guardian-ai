//! Решение «состояние сменилось» и доставка уведомлений. Перенесено из `apps/desktop/src/notify.test.ts` и
//! `src-tauri/tests/notify.rs` (T-0040): то же поведение, теперь в ядре.
use guardian_notify::{protection, Prefs, State, Toast, CATEGORIES, MIN_GAP};
use serde_json::{json, Value};

const NOON: Option<u16> = Some(12 * 60);
const NIGHT: Option<u16> = Some(23 * 60);
const T0: u64 = 1_800_000_000;
const DAY: u64 = 86_400;

fn report(findings: &[(&str, &str)], events: &[&str], checked: &[&str]) -> Value {
    json!({
        "report_id": "22222222-2222-4222-8222-222222222222",
        "checked_components": checked,
        "findings": findings.iter().map(|(r, s)| json!({ "rule_id": r, "severity": s, "points": 10 })).collect::<Vec<_>>(),
        "events": events.iter().map(|id| json!({
            "event_id": id, "kind": "autostart_added", "component": "autostart", "severity": "info"
        })).collect::<Vec<_>>(),
    })
}
const ALL: [&str; 4] = ["defender", "firewall", "windows_update", "autostart"];
fn ok() -> Value {
    report(&[], &[], &ALL)
}
fn bad(rule: &str) -> Value {
    report(&[(rule, "high")], &[], &ALL)
}
fn added(ids: &[&str]) -> Value {
    report(&[], ids, &ALL)
}

/// Учесть отчёт и сразу доставить всё готовое; вернуть, о чём сказано.
fn step(s: &mut State, r: &Value, now: u64) -> Vec<&'static str> {
    s.observe(r);
    deliver(s, now, NOON)
}
fn deliver(s: &mut State, now: u64, minute: Option<u16>) -> Vec<&'static str> {
    match s.due(now, minute) {
        Some(t) => {
            s.shown(&t, now);
            t.notices
        }
        None => vec![],
    }
}
/// Отчёты подряд с интервалом больше предела частоты.
fn run_with(prefs: Prefs, reports: &[Value]) -> Vec<Vec<&'static str>> {
    let mut s = State::default();
    s.set_prefs(prefs);
    reports
        .iter()
        .enumerate()
        .map(|(i, r)| step(&mut s, r, T0 + i as u64 * MIN_GAP))
        .collect()
}
/// То же, когда служба назвала категории `off` выключенными.
fn run_off(off: &[&str], reports: &[Value]) -> Vec<Vec<&'static str>> {
    let mut s = State::default();
    s.set_off(off.iter().copied());
    reports
        .iter()
        .enumerate()
        .map(|(i, r)| step(&mut s, r, T0 + i as u64 * MIN_GAP))
        .collect()
}
fn run(reports: &[Value]) -> Vec<Vec<&'static str>> {
    run_with(Prefs::default(), reports)
}
const NONE: Vec<&str> = vec![];

#[test]
fn first_report_is_the_baseline_for_protection() {
    assert_eq!(run(&[bad("DEF-001")]), [NONE]);
}

#[test]
fn ok_to_off_notifies_once() {
    let b = bad("DEF-001");
    assert_eq!(
        run(&[ok(), b.clone(), b.clone(), b]),
        [NONE, vec!["defender"], NONE, NONE]
    );
}

#[test]
fn off_on_off_notifies_again() {
    let b = bad("FW-001");
    assert_eq!(
        run(&[ok(), b.clone(), ok(), b]),
        [NONE, vec!["firewall"], NONE, vec!["firewall"]]
    );
}

#[test]
fn unknown_keeps_what_was_remembered() {
    let b = bad("WU-001");
    let unknown = report(&[], &[], &["defender", "firewall", "autostart"]);
    assert_eq!(
        run(&[ok(), b.clone(), unknown.clone(), b]),
        [NONE, vec!["windows_update"], NONE, NONE]
    );
    let unknown = report(&[], &[], &["firewall"]);
    assert_eq!(
        run(&[ok(), unknown, bad("DEF-001")]),
        [NONE, NONE, vec!["defender"]]
    );
    // T-0205: правило общее для всех категорий — находка high предупреждает и при неполной проверке Defender (раньше
    // здесь ждали молчания); без high неполная проверка по-прежнему ничего не меняет.
    let unchecked = report(&[("DEF-001", "high")], &[], &[]);
    assert_eq!(run(&[ok(), unchecked]), [NONE, vec!["defender"]]);
}

#[test]
fn autostart_is_announced_by_new_event_id_including_the_first_report() {
    let a = added(&["a"]);
    let ab = added(&["a", "b"]);
    assert_eq!(
        run(&[a.clone(), a, ab.clone(), ab]),
        [vec!["autostart"], NONE, vec!["autostart"], NONE]
    );
}

#[test]
fn disabled_category_is_silent_but_state_is_remembered() {
    let mut s = State::default();
    s.set_off(["defender"]);
    assert_eq!(step(&mut s, &ok(), T0), NONE);
    assert_eq!(step(&mut s, &bad("DEF-001"), T0), NONE);
    s.set_off([""; 0]);
    assert_eq!(step(&mut s, &bad("DEF-001"), T0), NONE);
    assert_eq!(
        run_off(&["defender", "autostart"], &[ok(), added(&["a"])]),
        [NONE, NONE]
    );
}

#[test]
fn disabling_drops_what_was_waiting() {
    let mut s = State::default();
    s.observe(&ok());
    s.observe(&bad("FW-001"));
    s.set_off(["firewall"]);
    s.set_off([""; 0]);
    assert_eq!(deliver(&mut s, T0, NOON), NONE);
}

#[test]
fn partially_confirmed_third_party_antivirus() {
    let partial = bad("DEF-007");
    let confirmed = bad("DEF-006");
    let p = vec!["third_party_av"];
    assert_eq!(
        run(&[ok(), partial.clone(), partial.clone()]),
        [NONE, p.clone(), NONE]
    );
    assert_eq!(
        run(&[ok(), confirmed.clone(), confirmed]),
        [NONE, NONE, NONE]
    );
    assert_eq!(run(&[partial.clone(), partial.clone()]), [NONE, NONE]);
    let unknown = report(&[], &[], &["firewall"]);
    assert_eq!(
        run(&[ok(), partial.clone(), unknown, partial.clone()]),
        [NONE, p, NONE, NONE]
    );
    assert_eq!(
        run_off(&["defender"], &[ok(), partial.clone()]),
        [NONE, NONE]
    );
    // выключено → частично → снова выключено: новое событие
    assert_eq!(
        run(&[ok(), bad("DEF-001"), partial, bad("DEF-001")])[3],
        ["defender"]
    );
}

// T-0154: частичное подтверждение можно подделать — «тревога снята» молча не проходит.
#[test]
fn off_to_partially_confirmed_antivirus_notifies_once() {
    let off = bad("DEF-001");
    let partial = bad("DEF-007");
    let p = vec!["third_party_av"];
    assert_eq!(
        run(&[ok(), off.clone(), partial.clone(), partial.clone()]),
        [NONE, vec!["defender"], p.clone(), NONE]
    );
    // «Defender выключен» ещё не показан: остаётся только новое.
    let mut s = State::default();
    s.observe(&ok());
    s.observe(&off);
    s.observe(&partial);
    assert_eq!(deliver(&mut s, T0, NOON), p);
    assert_eq!(deliver(&mut s, T0 + DAY, NOON), NONE);
    assert_eq!(
        run(&[ok(), off.clone(), bad("DEF-006"), bad("DEF-006")])[2..],
        [NONE, NONE]
    );
    // Без прежнего состояния первый отчёт — точка отсчёта.
    assert_eq!(run(&[partial]), [NONE]);
}

#[test]
fn third_party_products_raise_no_false_alarms() {
    // Сценарии общие с тестом правил (packages/rules-engine/tests/third_party.rs).
    let all: Value = serde_json::from_str(include_str!(
        "../../rules-engine/tests/third_party/scenarios.json"
    ))
    .unwrap();
    for s in all.as_array().unwrap() {
        let findings: Vec<(&str, &str)> = s["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r.as_str().unwrap(), s["severity"].as_str().unwrap()))
            .collect();
        let now = report(&findings, &[], &ALL);
        let want: Vec<&str> = match (s["notify"].as_str(), s["notify"].as_bool()) {
            (Some(n), _) => vec![n],
            (_, Some(true)) => vec![s["component"].as_str().unwrap()],
            _ => vec![],
        };
        let got = run(&[ok(), now.clone(), now.clone(), ok()]);
        assert_eq!(got[1], want, "{}", s["name"]);
        if want.is_empty() {
            assert_eq!(run(&[ok(), now.clone(), ok(), now]).concat(), NONE);
        }
    }
}

#[test]
fn entry_marked_normal_is_not_announced() {
    let mut r = added(&["a"]);
    r["findings"] = json!([{ "rule_id": "AUT-002", "severity": "info", "points": 0, "event_id": "a", "component": "autostart" }]);
    r["events"][0]["subject"] = json!({ "name": "Updater", "path": "C:\\Apps\\Up.exe" });
    // Та же строка, что строит normalKey в apps/desktop/src/normal.ts (см. normal.test.tsx).
    let key = r#"["autostart","AUT-002","info","Updater","c:\\apps\\up.exe","a"]"#;
    let marked = Prefs {
        normal: vec![key.into()],
        ..Prefs::default()
    };
    assert_eq!(run_with(marked.clone(), &[r.clone()]), [NONE]);
    // Пустой ключ не прячет ничего.
    let empty = Prefs {
        normal: vec![String::new()],
        ..Prefs::default()
    };
    assert_eq!(run_with(empty, &[r.clone()]), [["autostart"]]);
    // Отметили, пока уведомление ждало конца тихих часов, — не показываем.
    let mut s = State::default();
    s.observe(&r);
    s.set_prefs(marked);
    assert_eq!(deliver(&mut s, T0, NOON), NONE);
    // Выключение защиты отметки не глушат.
    let mut off = bad("FW-001");
    off["events"] = r["events"].clone();
    s.observe(&ok());
    s.observe(&off);
    assert_eq!(deliver(&mut s, T0, NOON), ["firewall"]);
}

#[test]
fn unmarkable_keys_do_not_mute() {
    // Те же отказы, что у parseKey в apps/desktop/src/normal.ts: чужое в localStorage не глушит уведомление.
    for (rule, severity, component) in [
        ("AUT-002", "high", "autostart"),
        ("AUT-002", "critical", "autostart"),
        ("CHK-003", "medium", "autostart"),
        ("FW-002", "medium", "autostart"),
        // Правило, а не только серьёзность: medium тоже не глушит.
        ("SS-001", "medium", "smartscreen"),
        ("SS-002", "medium", "smartscreen"),
        ("CHK-005", "medium", "smartscreen"),
        ("AUT-002", "info", "nonsense"),
    ] {
        let mut r = added(&["a"]);
        r["findings"] = json!([{ "rule_id": rule, "severity": severity, "points": 0, "event_id": "a", "component": component }]);
        let prefs = Prefs {
            normal: vec![json!([component, rule, severity, "", "", "a"]).to_string()],
            ..Prefs::default()
        };
        assert_eq!(
            run_with(prefs, &[r]),
            [["autostart"]],
            "{rule} {severity} {component}"
        );
    }
}

#[test]
fn priority_follows_finding_severity() {
    let toast = |rule: &str, sev: &str| -> Toast {
        let mut s = State::default();
        s.observe(&ok());
        s.observe(&report(&[(rule, sev)], &[], &ALL));
        s.due(T0, NOON).unwrap()
    };
    assert!(toast("FW-001", "high").warning);
    assert!(toast("FW-001", "high").title.contains("предупреждение"));
    assert!(!toast("FW-002", "medium").warning);
    assert!(toast("DEF-001", "critical").warning);
}

#[test]
fn several_changes_are_grouped_into_one_toast_without_system_names() {
    let mut s = State::default();
    s.observe(&ok());
    let mut r = report(&[("DEF-001", "high"), ("FW-002", "medium")], &["a"], &ALL);
    r["events"][0]["subject"] = json!({ "name": "evil.exe", "path": "C:\\Users\\bob\\evil.exe" });
    s.observe(&r);
    let t = s.due(T0, NOON).unwrap();
    assert_eq!(t.notices.len(), 3);
    assert!(t.warning);
    for part in ["Defender", "брандмауэр", "автозагрузк", "Откройте Guardian"]
    {
        assert!(t.body.contains(part), "{part}: {}", t.body);
    }
    assert!(!format!("{} {}", t.title, t.body).contains("evil"));
    asks_nothing(t.title, &t.body);
    s.shown(&t, T0);
    assert_eq!(s.due(T0 + DAY, NOON), None);
}

#[test]
fn not_shown_stays_waiting() {
    let mut s = State::default();
    s.observe(&ok());
    s.observe(&bad("DEF-001"));
    let t = s.due(T0, NOON).unwrap(); // система не показала: `shown` не вызываем
    assert_eq!(s.due(T0 + 1, NOON), Some(t));
}

#[test]
fn recovered_before_delivery_is_not_announced() {
    let mut s = State::default();
    s.observe(&ok());
    s.observe(&bad("FW-001"));
    s.observe(&ok());
    assert_eq!(deliver(&mut s, T0, NOON), NONE);
}

#[test]
fn rate_limit_per_category() {
    let mut s = State::default();
    step(&mut s, &ok(), T0);
    assert_eq!(step(&mut s, &bad("DEF-001"), T0), ["defender"]);
    step(&mut s, &ok(), T0 + 1);
    assert_eq!(step(&mut s, &bad("DEF-001"), T0 + 2), NONE);
    // Другая категория считается отдельно.
    assert_eq!(
        step(
            &mut s,
            &report(&[("DEF-001", "high"), ("FW-001", "high")], &[], &ALL),
            T0 + 3
        ),
        ["firewall"]
    );
    // Отложенное приходит после окна; «время назад» окно не открывает.
    assert_eq!(deliver(&mut s, T0 - 5, NOON), NONE);
    assert_eq!(deliver(&mut s, T0 + MIN_GAP - 1, NOON), NONE);
    assert_eq!(deliver(&mut s, T0 + MIN_GAP, NOON), ["defender"]);
}

#[test]
fn frequency_setting_limits_recommendations_only() {
    let day = Prefs {
        gap_minutes: 1440,
        ..Prefs::default()
    };
    let mut s = State::default();
    s.set_prefs(day);
    assert_eq!(step(&mut s, &added(&["a"]), T0), ["autostart"]);
    assert_eq!(step(&mut s, &added(&["a", "b"]), T0 + MIN_GAP), NONE);
    assert_eq!(deliver(&mut s, T0 + DAY, NOON), ["autostart"]);
    step(&mut s, &ok(), T0);
    assert_eq!(step(&mut s, &bad("FW-001"), T0 + DAY), ["firewall"]);
    step(&mut s, &ok(), T0 + DAY + 1);
    assert_eq!(
        step(&mut s, &bad("FW-001"), T0 + DAY + MIN_GAP),
        ["firewall"]
    );
}

#[test]
fn quiet_hours_defer_recommendations_and_let_warnings_through() {
    let quiet = Prefs {
        quiet: true,
        quiet_from: 22,
        quiet_to: 8,
        ..Prefs::default()
    };
    let mut s = State::default();
    s.set_prefs(quiet);
    s.observe(&ok());
    s.observe(&added(&["a"]));
    assert_eq!(deliver(&mut s, T0, NIGHT), NONE);
    assert_eq!(deliver(&mut s, T0, Some(7 * 60 + 59)), NONE);
    s.observe(&bad("DEF-001"));
    assert_eq!(deliver(&mut s, T0, NIGHT), ["defender"]);
    assert_eq!(deliver(&mut s, T0, Some(8 * 60)), ["autostart"]);
}

#[test]
fn quiet_hours_off_by_default_and_unknown_time_is_not_quiet() {
    let mut s = State::default();
    s.observe(&added(&["a"]));
    assert_eq!(deliver(&mut s, T0, NIGHT), ["autostart"]);
    let mut s = State::default();
    s.set_prefs(Prefs {
        quiet: true,
        quiet_from: 0,
        quiet_to: 23,
        ..Prefs::default()
    });
    s.observe(&added(&["a"]));
    assert_eq!(deliver(&mut s, T0, None), ["autostart"]);
}

#[test]
fn counts_shown_toasts_for_thirty_days() {
    let mut s = State::default();
    step(&mut s, &added(&["a"]), T0);
    step(&mut s, &added(&["a", "b"]), T0 + DAY);
    assert_eq!(s.shown_30d(T0 + DAY), 2);
    assert_eq!(s.shown_30d(T0 + 30 * DAY), 1);
    assert_eq!(s.shown_30d(T0 + 60 * DAY), 0);
}

#[test]
fn state_survives_restart_and_corrupt_file_is_ignored() {
    let path = std::env::temp_dir().join(format!("guardian-notify-{}.json", std::process::id()));
    let mut s = State::default();
    assert_eq!(step(&mut s, &added(&["a"]), T0), ["autostart"]);
    s.save(&path).unwrap();
    let mut again = State::load(&path);
    assert_eq!(step(&mut again, &added(&["a"]), T0 + DAY), NONE);
    std::fs::write(&path, "{not json").unwrap();
    assert_eq!(State::load(&path), State::default());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn prefs_from_the_window_are_strict() {
    let p: Prefs = serde_json::from_value(json!({ "quiet_from": 20 })).unwrap();
    assert!(!p.quiet && p.quiet_from == 20 && p.quiet_to == 8);
    // T-0196: категории окно не присылает — выключить уведомления этим путём нельзя.
    for key in ["title", "defender", "firewall", "programs", "all", "off"] {
        assert!(
            serde_json::from_value::<Prefs>(json!({ key: false })).is_err(),
            "{key}"
        );
    }
}

/// T-0196: в файле профиля (`notify.json`) категории выключены, служба говорит «включены» — предупреждения приходят.
#[test]
fn the_profile_file_cannot_silence_what_the_service_keeps_on() {
    let path =
        std::env::temp_dir().join(format!("guardian-notify-off-{}.json", std::process::id()));
    let keys = [
        "defender",
        "firewall",
        "smartscreen",
        "windows_update",
        "autostart",
        "programs",
    ];
    let mut prefs = json!({ "quiet": true, "quiet_from": 21 });
    for k in keys {
        prefs[k] = json!(false);
    }
    let file = json!({ "prefs": prefs, "off": keys, "started": true });
    std::fs::write(&path, file.to_string()).unwrap();
    let mut s = State::load(&path);
    // Остальные настройки прежнего файла сохранены.
    assert!(s.prefs().quiet && s.prefs().quiet_from == 21);
    s.set_off([""; 0]);
    assert_eq!(step(&mut s, &ok(), T0), NONE);
    s.observe(&bad("DEF-001"));
    assert_eq!(deliver(&mut s, T0, NIGHT), ["defender"]);
    assert_eq!(step(&mut s, &added(&["a"]), T0), ["autostart"]);
    // Выключенное службой в файл не попадает: после перезапуска до ответа службы категория включена.
    s.set_off(["defender"]);
    s.save(&path).unwrap();
    let saved: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert!(saved.get("off").is_none() && saved["prefs"].get("defender").is_none());
    std::fs::remove_file(&path).unwrap();
}

/// T-0196: категория выключена — молчит и предупреждение о выключенной защите; остальные приходят.
#[test]
fn service_off_silences_warnings_of_that_category_only() {
    for (c, rule) in [
        ("defender", "DEF-001"),
        ("firewall", "FW-001"),
        ("windows_update", "WU-001"),
    ] {
        assert_eq!(run_off(&[c], &[ok(), bad(rule)]), [NONE, NONE], "{c}");
        let others: Vec<&str> = CATEGORIES.into_iter().filter(|o| *o != c).collect();
        assert_eq!(run_off(&others, &[ok(), bad(rule)]), [NONE, vec![c]], "{c}");
    }
}

// УГ-17: настоящее уведомление не даёт ссылок и не просит ничего скачать или запустить — это признак подделки.
fn asks_nothing(title: &str, body: &str) {
    let all = format!("{title} {body}").to_lowercase();
    for bad in [
        "://",
        "www.",
        "http",
        ".exe",
        "ссылк",
        "скача",
        "загрузи",
        "запусти",
        "установи",
    ] {
        assert!(!all.contains(bad), "{bad}: {all}");
    }
}

#[test]
fn texts_have_no_links_and_ask_to_download_or_run_nothing() {
    for c in CATEGORIES {
        for warning in [false, true] {
            let (title, body) = guardian_notify::text(c, warning).expect(c);
            asks_nothing(title, body);
        }
        // Названия из сгруппированного уведомления («Несколько изменений: …»).
        asks_nothing("", guardian_notify::short(c));
    }
}

#[test]
fn texts_are_calm_and_fixed() {
    for c in &CATEGORIES[..6] {
        for warning in [false, true] {
            let (title, body) = guardian_notify::text(c, warning).expect(c);
            assert!(!title.is_empty());
            assert!(body.contains("Откройте Guardian"));
            assert!(body.contains("не доказательство"));
            let all = format!("{title} {body}").to_lowercase();
            for scary in ["взлом", "вирус", "заражен", "срочно", "угроз", "!"]
            {
                assert!(!all.contains(scary), "{c}: {scary}");
            }
        }
    }
    for c in ["", "Defender", "defender ", "C:\\evil.exe", "program"] {
        assert!(guardian_notify::text(c, false).is_none(), "{c}");
    }
    // Текст утверждён владельцем (T-0110) — дословно, без общей приписки.
    assert_eq!(
        guardian_notify::text("third_party_av", false).unwrap().1,
        "Защиту теперь обеспечивает другой антивирус. Если вы его не устанавливали, откройте Guardian."
    );
}

// T-0157: сброс базы мониторинга и новые программы.
fn reset() -> Value {
    let mut r = ok();
    r["incomplete_reasons"] = json!([
        { "component": "autostart", "reason": "baseline_reset" },
        { "component": "program", "reason": "baseline_reset" }
    ]);
    r
}
fn installed(ids: &[&str]) -> Value {
    let mut r = added(ids);
    for e in r["events"].as_array_mut().unwrap() {
        e["kind"] = json!("program_installed");
        e["component"] = json!("program");
        e["subject"] = json!({
            "name": "SecretTool", "publisher": "Acme", "path": "C:\\Users\\vymysel\\SecretTool\\tool.exe"
        });
    }
    r
}

#[test]
fn baseline_reset_notifies_once_per_reset() {
    let r = reset();
    assert_eq!(
        run(&[r.clone(), r.clone(), r.clone(), ok(), r]),
        [
            vec!["baseline_reset"],
            NONE,
            NONE,
            NONE,
            vec!["baseline_reset"]
        ]
    );
}

#[test]
fn baseline_reset_is_silent_only_when_both_settings_are_off() {
    for (autostart, programs, want) in [
        (true, false, vec!["baseline_reset"]),
        (false, true, vec!["baseline_reset"]),
        (false, false, NONE),
    ] {
        let off: Vec<&str> = [("autostart", autostart), ("programs", programs)]
            .into_iter()
            .filter_map(|(c, on)| (!on).then_some(c))
            .collect();
        assert_eq!(run_off(&off, &[reset()]), [want]);
    }
}

#[test]
fn new_program_is_announced_once_including_the_first_report() {
    assert_eq!(
        run(&[installed(&["a"]), installed(&["a"]), installed(&["a", "b"])]),
        [vec!["programs"], NONE, vec!["programs"]]
    );
    let mut s = State::default();
    s.observe(&installed(&["a", "b", "c"]));
    let t = s.due(T0, NOON).unwrap();
    assert_eq!(t.notices, ["programs"]);
    assert!(!t.warning);
    for text in [t.title, t.body.as_str()] {
        for private in ["SecretTool", "Acme", "vymysel", "C:\\", "Users"] {
            assert!(!text.contains(private), "{private}: {text}");
        }
    }
}

#[test]
fn programs_and_reset_wait_out_restart() {
    let path =
        std::env::temp_dir().join(format!("guardian-notify-157-{}.json", std::process::id()));
    let mut s = State::default();
    s.observe(&installed(&["a"]));
    s.observe(&reset());
    s.save(&path).unwrap();
    let mut again = State::load(&path);
    assert_eq!(
        deliver(&mut again, T0, NOON),
        ["programs", "baseline_reset"]
    );
    // Тот же сброс в следующем отчёте после перезапуска — не новый.
    again.save(&path).unwrap();
    let mut third = State::load(&path);
    assert_eq!(step(&mut third, &reset(), T0 + DAY), NONE);
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn programs_setting_and_normal_mark_mute() {
    assert_eq!(run_off(&["programs"], &[installed(&["a"])]), [NONE]);
    // Выключили, пока ждало, — пропадает и не возвращается.
    let mut s = State::default();
    s.observe(&installed(&["a"]));
    s.set_off(["programs"]);
    s.set_off([""; 0]);
    assert_eq!(step(&mut s, &installed(&["a"]), T0), NONE);
    let mut r = installed(&["a"]);
    r["findings"] = json!([{ "rule_id": "PRG-001", "severity": "info", "points": 0, "event_id": "a", "component": "program" }]);
    let marked = Prefs {
        normal: vec![r#"["program","PRG-001","info","SecretTool","c:\\users\\vymysel\\secrettool\\tool.exe","a"]"#.into()],
        ..Prefs::default()
    };
    assert_eq!(run_with(marked.clone(), &[r.clone()]), [NONE]);
    let mut s = State::default();
    s.observe(&r);
    s.set_prefs(marked);
    assert_eq!(deliver(&mut s, T0, NOON), NONE);
}

#[test]
fn programs_and_reset_obey_quiet_hours_and_frequency() {
    let mut s = State::default();
    s.set_prefs(Prefs {
        quiet: true,
        gap_minutes: 1440,
        ..Prefs::default()
    });
    s.observe(&installed(&["a"]));
    s.observe(&reset());
    assert_eq!(deliver(&mut s, T0, NIGHT), NONE);
    assert_eq!(deliver(&mut s, T0, NOON), ["programs", "baseline_reset"]);
    s.observe(&installed(&["a", "b"]));
    assert_eq!(deliver(&mut s, T0 + MIN_GAP, NOON), NONE);
    assert_eq!(deliver(&mut s, T0 + DAY, NOON), ["programs"]);
}

#[test]
fn old_files_without_the_new_setting_count_it_as_on() {
    let old: State =
        serde_json::from_value(json!({ "prefs": { "autostart": true }, "started": true })).unwrap();
    let mut s = old;
    assert_eq!(step(&mut s, &installed(&["a"]), T0), ["programs"]);
}

// T-0187: обновления остановлены не выключением, а службой, политикой без адреса или блокировкой серверов.
fn found(rule: &str, severity: &str) -> Value {
    report(&[(rule, severity)], &[], &ALL)
}
fn quiet_prefs() -> Prefs {
    Prefs {
        quiet: true,
        ..Prefs::default()
    }
}

#[test]
fn disabled_update_service_warns_once_even_in_quiet_hours() {
    let mut s = State::default();
    s.set_prefs(quiet_prefs());
    s.observe(&ok());
    s.observe(&bad("WU-007"));
    let t = s.due(T0, NIGHT).unwrap();
    assert!(t.warning);
    assert_eq!(t.notices, ["windows_update"]);
    s.shown(&t, T0);
    s.observe(&bad("WU-007"));
    assert_eq!(deliver(&mut s, T0 + DAY, NOON), NONE);
}

#[test]
fn missing_server_and_blocked_servers_are_recommendations() {
    for rule in ["WU-010", "WU-011"] {
        let mut s = State::default();
        s.set_prefs(quiet_prefs());
        s.observe(&ok());
        s.observe(&found(rule, "medium"));
        assert_eq!(deliver(&mut s, T0, NIGHT), NONE, "{rule}");
        let t = s.due(T0, NOON).unwrap();
        assert!(!t.warning, "{rule}");
        assert_eq!(t.notices, ["windows_update"]);
        s.shown(&t, T0);
        s.observe(&found(rule, "medium"));
        assert_eq!(deliver(&mut s, T0 + DAY, NOON), NONE, "{rule}");
    }
}

#[test]
fn warning_follows_a_shown_recommendation_once() {
    let rec = found("WU-011", "medium");
    let both = report(&[("WU-011", "medium"), ("WU-007", "high")], &[], &ALL);
    let mut s = State::default();
    step(&mut s, &ok(), T0);
    assert_eq!(step(&mut s, &rec, T0), ["windows_update"]);
    s.observe(&both);
    let t = s.due(T0 + MIN_GAP, NOON).unwrap();
    assert!(t.warning);
    s.shown(&t, T0 + MIN_GAP);
    // Повтор, уход high и его возвращение без восстановления — то же самое «остановлено».
    for (i, r) in [&both, &both, &rec, &both].into_iter().enumerate() {
        assert_eq!(step(&mut s, r, T0 + (i as u64 + 1) * DAY), NONE, "{i}");
    }
    // Предупреждение, не успевшее показаться и сменившееся рекомендацией, не считается присланным.
    let mut s = State::default();
    s.observe(&ok());
    s.observe(&both);
    s.observe(&rec);
    assert!(!s.due(T0, NOON).unwrap().warning);
    s.observe(&both);
    assert!(s.due(T0, NOON).unwrap().warning);
}

#[test]
fn incomplete_update_check_keeps_the_state() {
    let partial = report(&[], &[], &["defender", "firewall", "autostart"]);
    let off = found("WU-010", "medium");
    assert_eq!(
        run(&[ok(), off.clone(), partial, off]),
        [NONE, vec!["windows_update"], NONE, NONE]
    );
}

#[test]
fn disabled_update_category_is_silent_for_stopped_updates() {
    for (rule, severity) in [
        ("WU-007", "high"),
        ("WU-010", "medium"),
        ("WU-011", "medium"),
    ] {
        assert_eq!(
            run_off(&["windows_update"], &[ok(), found(rule, severity)]),
            [NONE, NONE]
        );
    }
}

#[test]
fn stopped_updates_marked_normal_are_not_announced() {
    let mut r = found("WU-011", "medium");
    r["findings"][0]["component"] = json!("windows_update");
    r["findings"][0]["event_id"] = json!("w");
    r["events"] = json!([{
        "event_id": "w", "kind": "protection_state_changed", "component": "windows_update",
        "severity": "medium", "subject": { "name": "updates_blocked_hosts" }
    }]);
    let marked = Prefs {
        normal: vec![
            r#"["windows_update","WU-011","medium","updates_blocked_hosts","",""]"#.into(),
        ],
        ..Prefs::default()
    };
    assert_eq!(run_with(marked.clone(), &[ok(), r.clone()]), [NONE, NONE]);
    // Отметили, пока рекомендация ждала, — не показываем.
    let mut s = State::default();
    s.observe(&ok());
    s.observe(&r);
    s.set_prefs(marked.clone());
    assert_eq!(deliver(&mut s, T0, NOON), NONE);
    // Неотмеченное рядом отметка не глушит.
    let mut two = r;
    two["findings"]
        .as_array_mut()
        .unwrap()
        .push(json!({ "rule_id": "WU-007", "severity": "high", "points": 10 }));
    assert_eq!(
        run_with(marked, &[ok(), two]),
        [NONE, vec!["windows_update"]]
    );
}

// Отмеченное «это нормально» не держит категорию «выключенной»: новое после него не проходит молча.
#[test]
fn marked_stopped_updates_do_not_hide_later_ones() {
    let marked = Prefs {
        normal: vec![mark("updates_server_missing").2],
        ..Prefs::default()
    };
    let only = stopped(&["updates_server_missing"]);
    let with = |rule: &str, severity: &str| {
        let mut r = only.clone();
        r["findings"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "rule_id": rule, "severity": severity, "points": 10 }));
        r
    };
    let w = vec!["windows_update"];
    assert_eq!(
        run_with(
            marked.clone(),
            &[ok(), only.clone(), with("WU-011", "medium")]
        ),
        [NONE, NONE, w.clone()]
    );
    // Предупреждение, исправление (отмеченное осталось), снова отключили — снова предупреждение.
    let high = with("WU-007", "high");
    assert_eq!(
        run_with(marked, &[ok(), high.clone(), only.clone(), high]),
        [NONE, w.clone(), NONE, w]
    );
}

// T-0195: ключи отметок общие с окном — те же пары проверяет apps/desktop/src/normal.test.tsx.
fn marks() -> Vec<(Value, Value, String)> {
    let all: Vec<Value> = serde_json::from_str(include_str!("mark_keys.json")).unwrap();
    all.into_iter()
        .map(|m| {
            let key = m["key"].as_str().unwrap().to_owned();
            (m["finding"].clone(), m["event"].clone(), key)
        })
        .collect()
}
fn mark(subject: &str) -> (Value, Value, String) {
    marks()
        .into_iter()
        .find(|m| m.1["subject"]["name"] == subject)
        .unwrap()
}
/// Полный отчёт с находками из mark_keys.json по меткам subject.
fn stopped(subjects: &[&str]) -> Value {
    let mut r = ok();
    for s in subjects {
        let (finding, event, _) = mark(s);
        r["findings"].as_array_mut().unwrap().push(finding);
        r["events"].as_array_mut().unwrap().push(event);
    }
    r
}

#[test]
fn window_mark_keys_mute_exactly_their_finding() {
    let all = marks();
    for (i, (finding, event, _)) in all.iter().enumerate() {
        // База — с прочитанными настройками SmartScreen: без этого SS-003 не учитывается вовсе.
        let mut r = smartscreen(&[]);
        r["findings"] = json!([finding]);
        r["events"] = json!([event]);
        for (j, (_, _, key)) in all.iter().enumerate() {
            let prefs = Prefs {
                normal: vec![key.clone()],
                ..Prefs::default()
            };
            let said = run_with(prefs, &[smartscreen(&[]), r.clone()])
                .pop()
                .unwrap();
            assert_eq!(said.is_empty(), i == j, "находка {i}, ключ {key}");
        }
    }
}

#[test]
fn marking_one_way_of_blocking_does_not_hide_the_other() {
    let w = vec!["windows_update"];
    for (marked, other) in [
        ("updates_blocked_hosts", "updates_blocked_firewall"),
        ("updates_blocked_firewall", "updates_blocked_hosts"),
    ] {
        let prefs = Prefs {
            normal: vec![mark(marked).2],
            ..Prefs::default()
        };
        // Второй способ добавился к отмеченному или сменил его.
        for next in [stopped(&[marked, other]), stopped(&[other])] {
            assert_eq!(
                run_with(
                    prefs.clone(),
                    &[ok(), stopped(&[marked]), next.clone(), next]
                ),
                [NONE, NONE, w.clone(), NONE],
                "{marked}"
            );
        }
    }
}

#[test]
fn firewall_off_warns_after_a_weakened_recommendation() {
    let weak = found("FW-002", "medium");
    let off = bad("FW-001");
    let mut s = State::default();
    s.set_prefs(quiet_prefs());
    step(&mut s, &ok(), T0);
    assert_eq!(step(&mut s, &weak, T0), ["firewall"]);
    // Предупреждение приходит и в тихие часы.
    s.observe(&off);
    let t = s.due(T0 + MIN_GAP, NIGHT).unwrap();
    assert!(t.warning);
    assert_eq!(t.notices, ["firewall"]);
    s.shown(&t, T0 + MIN_GAP);
    for (i, r) in [&off, &off, &weak, &off].into_iter().enumerate() {
        assert_eq!(step(&mut s, r, T0 + (i as u64 + 1) * DAY), NONE, "{i}");
    }
    assert_eq!(step(&mut s, &ok(), T0 + 5 * DAY), NONE);
    s.observe(&off);
    let t = s.due(T0 + 6 * DAY, NOON).unwrap();
    assert!(t.warning);
    assert_eq!(t.notices, ["firewall"]);
}

/// Отчёт, где обновления проверены не полностью.
fn partly(findings: &[(&str, &str)]) -> Value {
    report(findings, &[], &["defender", "firewall", "autostart"])
}

#[test]
fn incomplete_update_check_only_moves_up() {
    let w = vec!["windows_update"];
    let high = partly(&[("WU-007", "high")]);
    let rec = found("WU-011", "medium");
    // Из «в порядке» и после рекомендации — одно предупреждение; полная проверка с тем же его не повторяет.
    assert_eq!(
        run(&[ok(), high.clone(), high.clone(), bad("WU-007")]),
        [NONE, w.clone(), NONE, NONE]
    );
    assert_eq!(
        run(&[ok(), rec, high.clone(), high.clone()]),
        [NONE, w.clone(), w.clone(), NONE]
    );
    // Без high — молчание; «в порядке» по неполной проверке не выставляется: возврат high не новость.
    for quiet in [partly(&[]), partly(&[("WU-011", "medium")])] {
        assert_eq!(
            run(&[ok(), quiet.clone(), high.clone(), quiet, high.clone()]),
            [NONE, NONE, w.clone(), NONE, NONE]
        );
    }
    // Восстановление подтверждает только полная проверка.
    assert_eq!(
        run(&[ok(), high.clone(), ok(), high.clone()]),
        [NONE, w.clone(), NONE, w.clone()]
    );
    // Первый отчёт — точка отсчёта и при неполной проверке.
    assert_eq!(run(&[high.clone(), high]), [NONE, NONE]);
}

#[test]
fn incomplete_check_warning_is_not_muted_by_a_mark() {
    let prefs = Prefs {
        normal: vec![mark("updates_server_missing").2],
        ..Prefs::default()
    };
    let mut high = partly(&[("WU-007", "high")]);
    let (finding, event, _) = mark("updates_server_missing");
    for both in [false, true] {
        if both {
            high["findings"]
                .as_array_mut()
                .unwrap()
                .push(finding.clone());
            high["events"] = json!([event]);
        }
        assert_eq!(
            run_with(
                prefs.clone(),
                &[
                    ok(),
                    stopped(&["updates_server_missing"]),
                    high.clone(),
                    partly(&[]),
                    high.clone()
                ]
            ),
            [NONE, NONE, vec!["windows_update"], NONE, NONE]
        );
    }
}

/// Отчёт службы о SmartScreen: настройки компьютера прочитаны, личные — нет, поэтому «проверен» он не бывает.
fn smartscreen(findings: &[(&str, &str)]) -> Value {
    let mut r = report(findings, &[], &ALL);
    r["incomplete_components"] = json!(["smartscreen"]);
    r["incomplete_reasons"] =
        json!([{ "component": "smartscreen", "reason": "user_profile_unread" }]);
    r
}

#[test]
fn smartscreen_off_warns_once_and_again_after_recovery() {
    let w = vec!["smartscreen"];
    for rule in ["SS-001", "SS-002"] {
        let off = smartscreen(&[(rule, "high")]);
        let on = smartscreen(&[]);
        assert_eq!(
            run(&[on.clone(), off.clone(), off.clone(), on, off]),
            [NONE, w.clone(), NONE, NONE, w.clone()],
            "{rule}"
        );
    }
    let mut s = State::default();
    s.set_prefs(quiet_prefs());
    s.observe(&smartscreen(&[]));
    s.observe(&smartscreen(&[("SS-003", "medium")]));
    assert_eq!(deliver(&mut s, T0, NIGHT), NONE);
    assert!(!s.due(T0, NOON).unwrap().warning);
    s.observe(&smartscreen(&[("SS-001", "high")]));
    assert!(s.due(T0, NIGHT).unwrap().warning);
}

/// После предупреждения настройки компьютера прочитаны целиком и SmartScreen в них включён — это «в порядке», хотя
/// компонент не «проверен»: новое выключение снова предупреждает.
#[test]
fn smartscreen_read_as_on_is_a_recovery() {
    let w = vec!["smartscreen"];
    let partly = report(&[("SS-001", "high"), ("CHK-005", "medium")], &[], &ALL);
    for off in [partly, smartscreen(&[("SS-002", "high")])] {
        let mut s = State::default();
        s.set_prefs(quiet_prefs());
        let seen = [smartscreen(&[]), off.clone(), smartscreen(&[])];
        let said: Vec<_> = (0..)
            .zip(&seen)
            .map(|(i, r)| step(&mut s, r, T0 + i * DAY))
            .collect();
        assert_eq!(said, [NONE, w.clone(), NONE]);
        let state = serde_json::to_value(&s).unwrap();
        assert_eq!(state["known"]["smartscreen"], "ok");
        s.observe(&off);
        let t = s.due(T0 + 3 * DAY, NIGHT).unwrap();
        assert!(t.warning);
        assert_eq!(t.notices, w);

        // Кроме личных настроек не прочитано что-то ещё — это «неизвестно», а не «снова включён».
        for reasons in [
            json!([]),
            json!([{ "component": "smartscreen", "reason": "source_unread" }]),
            json!([
                { "component": "smartscreen", "reason": "user_profile_unread" },
                { "component": "smartscreen", "reason": "source_unread" }
            ]),
            json!([{ "component": "autostart", "reason": "user_profile_unread" }]),
        ] {
            let mut unknown = smartscreen(&[]);
            unknown["incomplete_reasons"] = reasons;
            assert_eq!(
                run(&[smartscreen(&[]), off.clone(), unknown, off.clone()]),
                [NONE, w.clone(), NONE, NONE]
            );
        }
    }
}

#[test]
fn marked_edge_smartscreen_is_quiet_and_does_not_hide_the_others() {
    let w = vec!["smartscreen"];
    let (finding, event, key) = mark("smartscreen_edge_off_policy");
    let with = |other: Option<&str>| {
        let mut r = smartscreen(&[]);
        r["findings"] = json!([finding]);
        r["events"] = json!([event]);
        if let Some(rule) = other {
            r["findings"]
                .as_array_mut()
                .unwrap()
                .push(json!({ "rule_id": rule, "severity": "high", "points": 25 }));
        }
        r
    };
    let prefs = Prefs {
        normal: vec![key],
        ..Prefs::default()
    };
    for rule in ["SS-001", "SS-002"] {
        let both = with(Some(rule));
        assert_eq!(
            run_with(
                prefs.clone(),
                &[smartscreen(&[]), with(None), both.clone(), with(None), both]
            ),
            [NONE, NONE, w.clone(), NONE, w.clone()],
            "{rule}"
        );
    }
    // Отметку поставили, пока рекомендация ждала: она больше не придёт.
    let mut s = State::default();
    s.observe(&smartscreen(&[]));
    s.observe(&with(None));
    s.set_prefs(prefs);
    assert_eq!(deliver(&mut s, T0, NOON), NONE);
}

#[test]
fn failed_smartscreen_check_keeps_the_state() {
    // Сбой чтения: причины `user_profile_unread` нет — это «неизвестно», а не «снова включён».
    let failed = report(&[("CHK-005", "medium")], &[], &ALL);
    let off = smartscreen(&[("SS-001", "high")]);
    assert_eq!(
        run(&[smartscreen(&[]), off.clone(), failed, off.clone()]),
        [NONE, vec!["smartscreen"], NONE, NONE]
    );
    // Политика выключена, а настройка Edge не прочиталась: предупреждение приходит, рекомендация ждёт полного чтения.
    let partly = |rule, sev| report(&[(rule, sev), ("CHK-005", "medium")], &[], &ALL);
    for (rule, sev, want) in [
        ("SS-001", "high", vec!["smartscreen"]),
        ("SS-003", "medium", NONE),
    ] {
        assert_eq!(
            run(&[smartscreen(&[]), partly(rule, sev)]),
            [NONE, want],
            "{rule}"
        );
    }
    assert_eq!(
        run_off(&["smartscreen"], &[smartscreen(&[]), off]),
        [NONE, NONE]
    );
}

/// Отчёт, где брандмауэр проверен не полностью.
fn fw_partly(findings: &[(&str, &str)]) -> Value {
    report(findings, &[], &["defender", "windows_update", "autostart"])
}

#[test]
fn incomplete_firewall_check_with_high_warns_once_even_in_quiet_hours() {
    let off = fw_partly(&[("FW-001", "high")]);
    let mut s = State::default();
    s.set_prefs(quiet_prefs());
    step(&mut s, &ok(), T0);
    s.observe(&off);
    let t = s.due(T0, NIGHT).unwrap();
    assert!(t.warning);
    assert_eq!(t.notices, ["firewall"]);
    s.shown(&t, T0);
    // Повторы и полная проверка с тем же его не повторяют.
    for (i, r) in [&off, &off, &bad("FW-001")].into_iter().enumerate() {
        assert_eq!(step(&mut s, r, T0 + (i as u64 + 1) * DAY), NONE, "{i}");
    }
}

#[test]
fn incomplete_firewall_check_warns_after_a_weakened_recommendation() {
    let off = fw_partly(&[("FW-001", "high")]);
    assert_eq!(
        run(&[ok(), found("FW-002", "medium"), off.clone(), off.clone()]),
        [NONE, vec!["firewall"], vec!["firewall"], NONE]
    );
    // Сразу после показанной рекомендации предупреждение ждёт предела частоты.
    let mut s = State::default();
    step(&mut s, &ok(), T0);
    assert_eq!(step(&mut s, &found("FW-002", "medium"), T0), ["firewall"]);
    s.observe(&off);
    assert_eq!(s.due(T0 + 1, NOON), None);
    assert!(s.due(T0 + MIN_GAP, NOON).unwrap().warning);
}

#[test]
fn incomplete_firewall_check_without_high_keeps_the_state() {
    let off = bad("FW-001");
    for quiet in [fw_partly(&[]), fw_partly(&[("FW-002", "medium")])] {
        // «В порядке» не забывается, рекомендации по неполной проверке нет.
        assert_eq!(
            run(&[ok(), quiet.clone(), off.clone()]),
            [NONE, NONE, vec!["firewall"]]
        );
        // «Выключен» не забывается.
        assert_eq!(
            run(&[ok(), off.clone(), quiet, off.clone()]),
            [NONE, vec!["firewall"], NONE, NONE]
        );
    }
}

#[test]
fn only_a_full_check_confirms_firewall_recovery() {
    let off = fw_partly(&[("FW-001", "high")]);
    let w = vec!["firewall"];
    assert_eq!(
        run(&[ok(), off.clone(), fw_partly(&[]), off.clone()]),
        [NONE, w.clone(), NONE, NONE]
    );
    assert_eq!(
        run(&[ok(), off.clone(), ok(), off]),
        [NONE, w.clone(), NONE, w]
    );
}

#[test]
fn disabled_firewall_category_is_silent_for_an_incomplete_check() {
    assert_eq!(
        run_off(&["firewall"], &[ok(), fw_partly(&[("FW-001", "high")])]),
        [NONE, NONE]
    );
}

// T-0205: одно правило неполной проверки для всех категорий защиты.
/// Категория и её находка high; новая категория с состоянием «выключено» добавляется и сюда.
const PROTECTION: [(&str, &str); 4] = [
    ("defender", "DEF-001"),
    ("firewall", "FW-001"),
    ("smartscreen", "SS-001"),
    ("windows_update", "WU-007"),
];
/// Новая категория защиты без проверок общего правила роняет сборку.
#[test]
fn every_protection_category_is_covered() {
    assert!(protection().eq(PROTECTION.map(|(category, _)| category)));
}

/// Отчёт, где `category` проверена не полностью.
fn incomplete(category: &str, findings: &[(&str, &str)]) -> Value {
    let checked: Vec<&str> = ALL.into_iter().filter(|c| *c != category).collect();
    report(findings, &[], &checked)
}
/// Отчёт, по которому о `category` известно всё, что служба умеет читать.
fn complete(category: &str, findings: &[(&str, &str)]) -> Value {
    if category == "smartscreen" {
        smartscreen(findings)
    } else {
        report(findings, &[], &ALL)
    }
}
/// Как [`incomplete`] для Defender, с прочитанным состоянием защиты в реальном времени (`defender_summary`).
fn defender_read(realtime: &str, findings: &[(&str, &str)]) -> Value {
    let mut r = incomplete("defender", findings);
    r["defender_summary"] = json!({ "realtime": realtime });
    r
}

#[test]
fn incomplete_check_only_raises_in_every_category() {
    for (c, rule) in PROTECTION {
        let w = vec![c];
        let high = incomplete(c, &[(rule, "high")]);
        let (ok, bad) = (complete(c, &[]), complete(c, &[(rule, "high")]));
        // Одно предупреждение, и в тихие часы; повтор и полная проверка с тем же молчат.
        let mut s = State::default();
        s.set_prefs(quiet_prefs());
        step(&mut s, &ok, T0);
        s.observe(&high);
        let t = s.due(T0, NIGHT).expect(c);
        assert!(t.warning, "{c}");
        assert_eq!(t.notices, w);
        s.shown(&t, T0);
        for (i, r) in [&high, &high, &bad].into_iter().enumerate() {
            assert_eq!(step(&mut s, r, T0 + (i as u64 + 1) * DAY), NONE, "{c} {i}");
        }
        // Без high — молчание и прежнее состояние: и «в порядке», и «выключено».
        for quiet in [incomplete(c, &[]), incomplete(c, &[(rule, "medium")])] {
            assert_eq!(
                run(&[ok.clone(), quiet.clone(), high.clone(), quiet, high.clone()]),
                [NONE, NONE, w.clone(), NONE, NONE],
                "{c}"
            );
        }
        // Восстановление подтверждает только полная проверка.
        assert_eq!(
            run(&[ok.clone(), high.clone(), ok.clone(), high.clone()]),
            [NONE, w.clone(), NONE, w],
            "{c}"
        );
        // Первый отчёт — точка отсчёта.
        assert_eq!(run(&[high.clone(), high.clone()]), [NONE, NONE], "{c}");
        // Выключенная категория молчит.
        assert_eq!(run_off(&[c], &[ok, high]), [NONE, NONE], "{c}");
    }
}

#[test]
fn third_party_products_raise_no_false_alarms_when_incomplete() {
    let all: Value = serde_json::from_str(include_str!(
        "../../rules-engine/tests/third_party/scenarios.json"
    ))
    .unwrap();
    for s in all.as_array().unwrap() {
        let (c, severity) = (
            s["component"].as_str().unwrap(),
            s["severity"].as_str().unwrap(),
        );
        let findings: Vec<(&str, &str)> = s["rules"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (r.as_str().unwrap(), severity))
            .collect();
        let want = if s["notify"] == json!(true) {
            vec![c]
        } else {
            NONE
        };
        let mut now = incomplete(c, &findings);
        now["defender_summary"] = json!({ "realtime": "not_applicable" });
        assert_eq!(
            run(&[ok(), now.clone(), now]),
            [NONE, want, NONE],
            "{}",
            s["name"]
        );
    }
}

#[test]
fn defender_read_as_on_allows_the_next_warning() {
    let w = vec!["defender"];
    let off = defender_read("off", &[("DEF-001", "high")]);
    let on = defender_read("on", &[]);
    assert_eq!(
        run(&[
            ok(),
            off.clone(),
            off.clone(),
            on.clone(),
            on.clone(),
            off.clone(),
            off.clone()
        ]),
        [NONE, w.clone(), NONE, NONE, NONE, w.clone(), NONE]
    );
    // После полной проверки — так же.
    assert_eq!(
        run(&[ok(), bad("DEF-001"), on.clone(), bad("DEF-001")]),
        [NONE, w.clone(), NONE, w.clone()]
    );
    // Это не «в порядке»: состояние отличается от подтверждённого полной проверкой.
    let known = |reports: &[Value]| {
        let mut s = State::default();
        reports.iter().for_each(|r| s.observe(r));
        serde_json::to_value(&s).unwrap()["known"]["defender"].clone()
    };
    assert_ne!(known(&[ok(), off.clone(), on.clone()]), "ok");
    assert_eq!(known(&[ok(), off.clone(), on.clone(), ok()]), "ok");
    // Без предупреждения до этого ничего не меняется.
    assert_eq!(known(&[ok(), on.clone()]), "ok");
    assert_eq!(known(&[incomplete("defender", &[]), on]), Value::Null);
}

#[test]
fn only_defender_read_as_on_allows_the_next_warning() {
    let w = vec!["defender"];
    let off = defender_read("off", &[("DEF-001", "high")]);
    for other in [
        defender_read("unknown", &[]),
        defender_read("off", &[]),
        defender_read("not_applicable", &[]),
        defender_read("on", &[("DEF-001", "medium")]),
        incomplete("defender", &[]),
    ] {
        assert_eq!(
            run(&[ok(), off.clone(), other, off.clone()]),
            [NONE, w.clone(), NONE, NONE]
        );
    }
    // Сводка Defender не говорит о других категориях.
    for (c, rule) in &PROTECTION[1..] {
        let high = incomplete(c, &[(rule, "high")]);
        let mut on = incomplete(c, &[]);
        on["defender_summary"] = json!({ "realtime": "on" });
        assert_eq!(
            run(&[ok(), high.clone(), on, high]),
            [NONE, vec![*c], NONE, NONE]
        );
    }
}

#[test]
fn repeated_defender_warning_obeys_the_limit_and_is_not_lost() {
    let off = defender_read("off", &[("DEF-001", "high")]);
    let on = defender_read("on", &[]);
    let mut s = State::default();
    s.set_prefs(quiet_prefs());
    step(&mut s, &ok(), T0);
    assert_eq!(step(&mut s, &off, T0), ["defender"]);
    assert_eq!(step(&mut s, &on, T0 + 1), NONE);
    assert_eq!(step(&mut s, &off, T0 + 2), NONE);
    // Неполная проверка отложенное предупреждение не снимает.
    assert_eq!(step(&mut s, &on, T0 + 3), NONE);
    assert_eq!(deliver(&mut s, T0 + MIN_GAP - 1, NIGHT), NONE);
    let t = s.due(T0 + MIN_GAP, NIGHT).unwrap();
    assert!(t.warning);
    assert_eq!(t.notices, ["defender"]);
    assert_eq!(
        Some((t.title, t.body.as_str())),
        guardian_notify::text("defender", true)
    );
    s.shown(&t, T0 + MIN_GAP);
    assert_eq!(s.due(T0 + DAY, NOON), None);
}

#[test]
fn defender_warning_cannot_be_marked_normal() {
    let off = defender_read("off", &[("DEF-001", "high")]);
    let normal = ["high", "medium"]
        .map(|severity| json!(["defender", "DEF-001", severity, "", "", ""]).to_string())
        .to_vec();
    let prefs = Prefs {
        normal,
        ..Prefs::default()
    };
    assert_eq!(
        run_with(
            prefs,
            &[ok(), off, defender_read("on", &[]), bad("DEF-001")]
        ),
        [NONE, vec!["defender"], NONE, vec!["defender"]]
    );
}
