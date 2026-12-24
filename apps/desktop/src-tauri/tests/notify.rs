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
