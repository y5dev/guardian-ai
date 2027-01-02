// T-0196: окно подтверждения выключения уведомлений — текст и правила кнопок. Само окно тест не открывает.
#![cfg(windows)]
#![allow(dead_code)]

#[path = "../src/confirm.rs"]
mod confirm;

use guardian_ipc::NotificationChoice::{self, *};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    IDCANCEL, IDCLOSE, IDOK, IDYES, MB_DEFBUTTON2, MB_OKCANCEL, MB_TYPEMASK,
};

const PROTECTION: [NotificationChoice; 5] = [All, Defender, Firewall, Smartscreen, WindowsUpdate];

#[test]
fn only_ok_turns_notifications_off_and_cancel_is_the_default() {
    assert!(confirm::accepted(IDOK));
    // Esc и закрытие окна MessageBoxW возвращает как IDCANCEL, ошибку — как 0.
    for button in [IDCANCEL, IDCLOSE, IDYES, 0] {
        assert!(!confirm::accepted(button), "{button}");
    }
    assert_eq!(confirm::STYLE & MB_TYPEMASK, MB_OKCANCEL);
    assert_eq!(confirm::STYLE & MB_DEFBUTTON2, MB_DEFBUTTON2);
}

#[test]
fn text_says_that_protection_warnings_stop_too() {
    for c in PROTECTION {
        let t = confirm::text(c);
        assert!(t.contains("Предупреждения о выключенн"), "{t}");
        assert!(t.contains("тоже перестанут приходить"), "{t}");
        // Смена антивируса молчит вместе с Defender (guardian-notify, `enabled`) — окно говорит и об этом.
        assert_eq!(
            t.contains("другой антивирус"),
            matches!(c, All | Defender),
            "{t}"
        );
    }
    for c in [Autostart, Programs] {
        let t = confirm::text(c);
        assert!(
            t.contains("На предупреждения о выключенной защите это не влияет"),
            "{t}"
        );
    }
    for c in PROTECTION.into_iter().chain([Autostart, Programs]) {
        let t = confirm::text(c);
        assert!(
            t.ends_with("ОК — выключить. Отмена или Esc — не выключать."),
            "{t}"
        );
        assert!(t.contains("журнале действий"), "{t}");
        // УГ-17: ни ссылок, ни подстановок, ни просьб что-то скачать.
        for bad in ["http", "www", "://", "{", "}", "скача", "  "] {
            assert!(!t.contains(bad), "{bad}: {t}");
        }
    }
}
