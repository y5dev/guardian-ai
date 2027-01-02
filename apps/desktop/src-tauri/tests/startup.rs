// УГ-21: окно открывается только с обычными правами. Что всё остальное (Tauri, служба) лежит за этой проверкой,
// смотрит tests/wiring.rs.
#![cfg(windows)]
#[path = "../src/startup.rs"]
mod startup;

use guardian_ipc::elevation::Rights;

/// Текст отказа, если он показан, и открывалось ли окно.
fn run(rights: Rights) -> (Option<String>, bool) {
    let (mut shown, mut opened) = (None, false);
    startup::start(rights, |t| shown = Some(t.to_owned()), || opened = true);
    (shown, opened)
}

#[test]
fn ordinary_token_opens_window() {
    assert_eq!(run(Rights::Standard), (None, true));
}

#[test]
fn other_tokens_are_refused_with_own_text() {
    for (rights, part) in [
        (Rights::Elevated, "запущен с правами администратора"),
        (Rights::ElevatedWithoutUac, "контроль учётных записей (UAC)"),
        (Rights::Service, "только с обычными правами"),
        (Rights::Unknown, "только с обычными правами"),
    ] {
        let (shown, opened) = run(rights);
        assert!(!opened, "{rights:?}");
        let shown = shown.unwrap();
        assert!(shown.contains(part), "{rights:?}");
        // Совет про UAC — только там, где он поможет.
        let uac = rights == Rights::ElevatedWithoutUac;
        assert_eq!(shown.contains("UAC"), uac, "{rights:?}");
    }
}
