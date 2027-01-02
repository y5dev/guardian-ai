//! Тексты объяснений (`explanations/ru.json`): у каждого правила из `rules/v0.json` есть текст из трёх частей,
//! лишних ключей нет, тексты короткие и «чистые». Новое правило без текста роняет этот тест.
use guardian_rules_engine::report::{RULE_INCOMPLETE, RULE_NOT_CHECKED};
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::PathBuf};

const MAX_LEN: usize = 400;
const PARTS: [&str; 3] = ["what", "why", "todo"];

fn load(rel: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join(rel);
    serde_json::from_str(&fs::read_to_string(p).unwrap()).unwrap()
}

#[test]
fn every_rule_has_text_and_no_extra_keys() {
    let rules: BTreeSet<String> = load("rules/v0.json")
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["id"].as_str().unwrap().to_string())
        .chain([RULE_NOT_CHECKED.to_string(), RULE_INCOMPLETE.to_string()]) // синтетические находки отчёта
        .collect();
    let texts = load("explanations/ru.json");
    let keys: BTreeSet<String> = texts.as_object().unwrap().keys().cloned().collect();
    assert_eq!(
        rules.difference(&keys).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "правила без текста в explanations/ru.json"
    );
    assert_eq!(
        keys.difference(&rules).collect::<Vec<_>>(),
        Vec::<&String>::new(),
        "тексты для несуществующих правил"
    );
}

#[test]
fn texts_are_three_short_clean_parts() {
    let texts = load("explanations/ru.json");
    for (id, t) in texts.as_object().unwrap() {
        let obj = t.as_object().unwrap();
        let mut got: Vec<&str> = obj.keys().map(String::as_str).collect();
        got.sort();
        let mut want = PARTS.to_vec();
        want.sort();
        assert_eq!(got, want, "{id}: ровно три части {PARTS:?}");
        for part in PARTS {
            let s = obj[part]
                .as_str()
                .unwrap_or_else(|| panic!("{id}.{part}: не строка"));
            let n = s.chars().count();
            assert!((10..=MAX_LEN).contains(&n), "{id}.{part}: длина {n}");
            assert_eq!(s.trim(), s, "{id}.{part}: пробелы по краям");
            for c in s.chars() {
                assert!(
                    !c.is_control(),
                    "{id}.{part}: управляющий символ U+{:04X}",
                    c as u32
                );
                // bidi-метки и изоляты, нулевая ширина, BOM
                assert!(
                    !matches!(c as u32, 0x061C | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x2069 | 0xFEFF),
                    "{id}.{part}: невидимый или bidi-символ U+{:04X}",
                    c as u32
                );
                // тексты — константы: без шаблонных подстановок и команд оболочки
                assert!(
                    !"`{}<>|\\$%".contains(c),
                    "{id}.{part}: недопустимый символ {c:?}"
                );
            }
            let low = s.to_lowercase();
            for bad in [
                "http",
                "powershell",
                "cmd.exe",
                "100%",
                "гарантир",
                "абсолютн",
            ] {
                assert!(!low.contains(bad), "{id}.{part}: запрещённое слово {bad:?}");
            }
        }
        // «что сделать» не разрешает оставить всё как есть
        let todo = obj["todo"].as_str().unwrap().to_lowercase();
        for bad in ["ничего менять не нужно", "ничего делать не нужно"]
        {
            assert!(!todo.contains(bad), "{id}.todo: {bad:?}");
        }
        // для check_failed и неполных проверок честно говорим, что проверка не выполнена
        if id.starts_with("CHK-") {
            let all = PARTS
                .iter()
                .map(|p| obj[*p].as_str().unwrap())
                .collect::<String>();
            assert!(
                all.contains("проверк") && all.contains("не значит, что всё в порядке"),
                "{id}: честность про непроведённую проверку"
            );
        }
    }
}

#[test]
fn engine_todo_is_ru_json_todo_for_rules_only() {
    let e = guardian_rules_engine::Engine::builtin();
    let texts = load("explanations/ru.json");
    for r in load("rules/v0.json").as_array().unwrap() {
        let id = r["id"].as_str().unwrap();
        assert_eq!(e.todo(id).as_deref(), texts[id]["todo"].as_str(), "{id}");
    }
    // служебные находки отчёта — тоже из ru.json; неизвестный код: общий ответ даёт вызывающий
    for id in [RULE_NOT_CHECKED, RULE_INCOMPLETE] {
        assert_eq!(e.todo(id).as_deref(), texts[id]["todo"].as_str(), "{id}");
    }
    for id in ["CHK-999", "NOPE-1"] {
        assert_eq!(e.todo(id), None, "{id}");
    }
}

/// T-0144 (УГ-11): совет о повторном сбое — только у сбоев обязательных компонентов.
#[test]
fn required_check_failures_advise_full_scan_on_repeat() {
    let texts: Value = serde_json::from_str(include_str!("../explanations/ru.json")).unwrap();
    let advice = "Если сбой повторится, запустите полную проверку Microsoft Defender или установленного антивируса.";
    for id in ["CHK-001", "CHK-002", "CHK-003", "CHK-004"] {
        assert!(
            texts[id]["todo"].as_str().unwrap().ends_with(advice),
            "{id}"
        );
    }
    for id in ["NET-003", "CHK-100", "CHK-101"] {
        assert!(
            !texts[id]["todo"].as_str().unwrap().contains(advice),
            "{id}"
        );
    }
}

/// Решение владельца: про ESU сообщаем, до какого дня она действует, но не предлагаем купить, продлить или подключить.
#[test]
fn esu_texts_are_neutral_and_name_the_end_date() {
    let ru: serde_json::Value =
        serde_json::from_str(include_str!("../explanations/ru.json")).unwrap();
    let rules: serde_json::Value = serde_json::from_str(include_str!("../rules/v0.json")).unwrap();
    for (id, until) in [
        ("WU-004", None),
        ("WU-012", Some("12 октября 2027 года")),
        ("WU-013", Some("10 октября 2028 года")),
        ("WU-014", None),
        ("WU-015", Some("11 января 2028 года")),
        ("WU-016", Some("9 января 2029 года")),
        ("WU-017", Some("9 октября 2029 года")),
        ("WU-018", Some("8 января 2030 года")),
        ("WU-019", Some("12 октября 2027 года")),
        ("WU-020", Some("10 октября 2028 года")),
    ] {
        let rule = rules
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["id"] == id)
            .unwrap();
        let (todo, reason) = (
            ru[id]["todo"].as_str().unwrap(),
            rule["reason"].as_str().unwrap(),
        );
        if let Some(d) = until {
            let want = format!("Поддержка ESU действует до {d}.");
            assert!(todo.contains(&want) && reason.contains(&want), "{id}");
        }
        let all = format!("{} {rule}", ru[id]).to_lowercase();
        // Год LTSB/LTSC не последний: торопить с переходом «к этому дню» нельзя.
        if ["WU-015", "WU-016", "WU-019", "WU-020"].contains(&id) {
            assert!(!all.contains("к этому дню"), "{id}");
        }
        for bad in [
            "подключите",
            "подключить",
            "продл",
            "куп",
            "приобр",
            "следующий год",
        ] {
            assert!(!all.contains(bad), "{id}: {bad:?}");
        }
    }
}
