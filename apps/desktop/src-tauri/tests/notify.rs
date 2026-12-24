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

#[test]
fn third_party_av_has_the_approved_text_and_own_limit() {
    let (title, body) = notify::text("third_party_av").expect("third_party_av");
    assert!(!title.is_empty());
    assert_eq!(
        body,
        "Защиту теперь обеспечивает другой антивирус. Если вы его не устанавливали, откройте Guardian."
    );
    let t0 = std::time::Instant::now();
    let mut l = notify::Limiter::new();
    assert!(l.allow("defender", t0));
    assert!(l.allow("third_party_av", t0));
    assert!(!l.allow("third_party_av", t0));
}
