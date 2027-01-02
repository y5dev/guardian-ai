//! Подтверждение выключения уведомлений (T-0196, УГ-11): системное окно Windows, которое показывает ядро, а не WebView.
//! Текст постоянный, без подстановок и ссылок (УГ-17). Подтверждает только кнопка «ОК»; кнопка по умолчанию — «Отмена»,
//! Esc и закрытие окна — тоже отказ.

use guardian_ipc::NotificationChoice;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    MessageBoxW, IDOK, MB_DEFBUTTON2, MB_ICONWARNING, MB_OKCANCEL, MESSAGEBOX_RESULT,
    MESSAGEBOX_STYLE,
};

pub const TITLE: &str = "Guardian AI: выключить уведомления?";
/// Вторая кнопка («Отмена») — по умолчанию.
pub const STYLE: MESSAGEBOX_STYLE = MB_OKCANCEL | MB_DEFBUTTON2 | MB_ICONWARNING;

macro_rules! message {
    ($what:literal, $effect:literal) => {
        concat!(
            "Выключить ",
            $what,
            "?\n\n",
            $effect,
            "\n\nВыключение останется в журнале действий, а на главном экране будет напоминание.\n\n",
            "ОК — выключить. Отмена или Esc — не выключать."
        )
    };
}

/// Текст окна: одно постоянное сообщение на категорию.
pub fn text(category: NotificationChoice) -> &'static str {
    match category {
        NotificationChoice::All => message!(
            "все уведомления Guardian",
            "Предупреждения о выключенной защите тоже перестанут приходить: если выключатся Defender, брандмауэр, \
             SmartScreen или обновления Windows либо защиту возьмёт на себя другой антивирус, вы узнаете об этом, только \
             когда откроете Guardian."
        ),
        NotificationChoice::Defender => message!(
            "уведомления о защите Defender",
            "Предупреждения о выключенной защите Defender тоже перестанут приходить, как и сообщения о том, что защиту взял \
             на себя другой антивирус: вы узнаете об этом, только когда откроете Guardian."
        ),
        NotificationChoice::Firewall => message!(
            "уведомления о брандмауэре",
            "Предупреждения о выключенном или ослабленном брандмауэре тоже перестанут приходить: вы узнаете об этом, \
             только когда откроете Guardian."
        ),
        NotificationChoice::Smartscreen => message!(
            "уведомления о SmartScreen",
            "Предупреждения о выключенном SmartScreen тоже перестанут приходить: вы узнаете об этом, только когда \
             откроете Guardian."
        ),
        NotificationChoice::WindowsUpdate => message!(
            "уведомления об обновлениях Windows",
            "Предупреждения о выключенных или неработающих обновлениях Windows тоже перестанут приходить: вы узнаете \
             об этом, только когда откроете Guardian."
        ),
        NotificationChoice::Autostart => message!(
            "уведомления о новых записях в автозагрузке",
            "О новых записях вы узнаете, только когда откроете Guardian. На предупреждения о выключенной защите это не \
             влияет."
        ),
        NotificationChoice::Programs => message!(
            "уведомления о новых программах",
            "О новых программах вы узнаете, только когда откроете Guardian. На предупреждения о выключенной защите это \
             не влияет."
        ),
    }
}

/// Согласие — только «ОК»; «Отмена», Esc, закрытие и ошибка показа (0) — нет.
pub fn accepted(button: MESSAGEBOX_RESULT) -> bool {
    button == IDOK
}

/// Показать окно поверх `owner` и дождаться ответа.
pub fn ask(owner: HWND, category: NotificationChoice) -> bool {
    let wide = |s: &str| s.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let (text, title) = (wide(text(category)), wide(TITLE));
    // Безопасность: обе строки завершены нулём и живут до возврата функции.
    accepted(unsafe { MessageBoxW(owner, text.as_ptr(), title.as_ptr(), STYLE) })
}
