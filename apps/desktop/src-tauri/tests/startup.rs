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
        (Rights::Unknown, "не смог определить"),
    ] {
        let (shown, opened) = run(rights);
        assert!(!opened, "{rights:?}");
        assert!(shown.unwrap().contains(part), "{rights:?}");
    }
}
