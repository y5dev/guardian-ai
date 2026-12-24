#[path = "../src/notify.rs"]
mod notify;

#[test]
fn known_categories_have_calm_fixed_text() {
    for c in ["defender", "firewall", "windows_update", "autostart"] {
        let (title, body) = notify::text(c).expect(c);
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

#[test]
fn unknown_category_has_no_text() {
    for c in ["", "Defender", "defender ", "C:\\evil.exe", "program"] {
        assert!(notify::text(c).is_none(), "{c}");
    }
}

#[test]
fn at_most_one_notification_per_category_per_gap() {
    use std::time::{Duration, Instant};
    let t0 = Instant::now();
    let mut l = notify::Limiter::new();
    assert!(l.allow("defender", t0));
    assert!(!l.allow("defender", t0));
    assert!(!l.allow("defender", t0 + notify::MIN_GAP - Duration::from_secs(1)));
    // Другая категория считается отдельно.
    assert!(l.allow("firewall", t0 + Duration::from_secs(1)));
    // Отказ не продлевает окно: через MIN_GAP от показа можно снова.
    assert!(l.allow("defender", t0 + notify::MIN_GAP));
    assert!(!l.allow("defender", t0 + notify::MIN_GAP + Duration::from_secs(1)));
    // Неизвестная категория и «время назад» не проходят.
    assert!(!l.allow("program", t0 + notify::MIN_GAP * 9));
    assert!(!l.allow("firewall", t0));
}
