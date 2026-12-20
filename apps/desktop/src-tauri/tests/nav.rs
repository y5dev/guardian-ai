#[path = "../src/nav.rs"]
mod nav;

#[test]
fn navigation_is_local_only() {
    assert!(nav::is_local("http", Some("tauri.localhost"), false));
    assert!(nav::is_local("tauri", None, false));
    assert!(!nav::is_local("http", Some("localhost"), false));
    assert!(nav::is_local("http", Some("localhost"), true));
    assert!(!nav::is_local("https", Some("evil.example"), true));
    assert!(!nav::is_local("file", None, true));
}
