//! Разбор `SOURCE_DATE_EPOCH` для `build.rs`: он подключает этот файл через `#[path]`, а в крейте модуль есть только ради
//! тестов. Правила те же, что в `installer/build.ps1`: менять вместе.

/// Нижняя граница времени сборки: 2026-12-24T00:00:00Z.
pub const FLOOR: u64 = 1_798_070_400;
const DAY: u64 = 86_400;

/// Время сборки из `SOURCE_DATE_EPOCH`; `now` — часы машины сборки.
pub fn from_epoch(value: &str, now: u64) -> Result<u64, String> {
    let s = value.trim();
    // Цифры проверяются отдельно: `parse` принимает и знак «+».
    let digits = (1..=10).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit());
    match s.parse::<u64>() {
        Ok(t) if digits && t <= now.saturating_add(DAY) => Ok(t.max(FLOOR)),
        _ => Err(format!(
            "SOURCE_DATE_EPOCH — секунды Unix (1–10 цифр) не позже чем через сутки от текущего времени, а задано {value:?}"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: u64 = FLOOR + 1_000_000;

    #[test]
    fn valid_epoch_is_accepted() {
        let ok = |s: &str| from_epoch(s, NOW).unwrap();
        assert_eq!(ok(&NOW.to_string()), NOW);
        assert_eq!(ok(&format!(" {NOW}\r\n")), NOW); // пробелы обрезаются
        assert_eq!(ok(&(NOW + DAY).to_string()), NOW + DAY); // ровно сутки вперёд — ещё можно
        assert_eq!(ok("0"), FLOOR); // раннее время поднимается до границы
        assert_eq!(ok(&format!("0{FLOOR}")[..10]), FLOOR);
    }

    #[test]
    fn invalid_epoch_is_rejected() {
        let late = (NOW + DAY + 1).to_string();
        let plus = format!("+{NOW}");
        let long = format!("0{NOW}"); // 11 цифр, хотя само число допустимое
        for s in [
            "", " ", "abc", "-1", "1.5", "0x10", "1 2", "١٢٣", &plus, &long, &late,
        ] {
            let e = from_epoch(s, NOW).expect_err(s);
            assert!(e.contains("SOURCE_DATE_EPOCH"), "{s:?}: {e}");
        }
    }
}
