//! Контракты данных Guardian (SecurityEvent, ScanReport, ModelAdvice).
//! Типы генерируются из `../schema/guardian.schema.json` — руками `generated.rs` не править.
//!
//! Serde ловит структуру: обязательные поля, версию, неизвестные поля, перечисления. Длины, шаблоны и диапазоны
//! (pattern/maxLength/min/max из схемы) проверяет граница приёма (служба) — по той же схеме; тест ниже фиксирует,
//! какие невалидные примеры serde отсекает сам (без префикса `sem-`).
#[rustfmt::skip]
mod generated;
pub use generated::*;

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    fn examples(dir: &str) -> Vec<(String, String)> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../examples")
            .join(dir);
        let mut v: Vec<_> = fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| {
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    fs::read_to_string(&p).unwrap(),
                )
            })
            .collect();
        v.sort();
        assert!(!v.is_empty());
        v
    }

    fn parses(name: &str, json: &str) -> bool {
        match name.trim_start_matches("sem-").split('-').next().unwrap() {
            "event" => serde_json::from_str::<SecurityEvent>(json).is_ok(),
            "report" => serde_json::from_str::<ScanReport>(json).is_ok(),
            "advice" => serde_json::from_str::<ModelAdvice>(json).is_ok(),
            other => panic!("неизвестный префикс примера: {other}"),
        }
    }

    #[test]
    fn valid_examples_parse() {
        for (n, j) in examples("valid") {
            assert!(parses(&n, &j), "{n} должен разбираться");
        }
    }

    #[test]
    fn structurally_invalid_examples_rejected() {
        for (n, j) in examples("invalid")
            .into_iter()
            .filter(|(n, _)| !n.starts_with("sem-"))
        {
            assert!(!parses(&n, &j), "{n} должен отклоняться");
        }
    }

    #[test]
    fn roundtrip_keeps_document() {
        for (n, j) in examples("valid")
            .into_iter()
            .filter(|(n, _)| n.starts_with("event"))
        {
            let e: SecurityEvent = serde_json::from_str(&j).unwrap();
            let back: serde_json::Value = serde_json::to_value(&e).unwrap();
            assert_eq!(
                back,
                serde_json::from_str::<serde_json::Value>(&j).unwrap(),
                "{n}"
            );
        }
    }
}
