/// Тексты уведомлений: фиксированные, по коду категории. Из отчёта сюда не попадает ничего (имена файлов, пути и
/// программы там недоверенные и личные); тон — «повод посмотреть», не «доказательство». Без зависимости от tauri —
/// тестируется отдельно (tests/notify.rs).
macro_rules! body {
    ($what:literal) => {
        concat!($what, " Это повод посмотреть, а не доказательство проблемы. Откройте Guardian.")
    };
}

pub fn text(category: &str) -> Option<(&'static str, &'static str)> {
    const TITLE: &str = "Guardian: есть что посмотреть";
    let body = match category {
        "defender" => body!("Похоже, защита Defender выключена."),
        "firewall" => body!("Похоже, брандмауэр выключен или ослаблен."),
        "windows_update" => body!("Похоже, автоматические обновления Windows выключены."),
        "autostart" => body!("В автозагрузке появилась новая запись."),
        // Текст утверждён владельцем (T-0110) — дословно, без общей приписки.
        "third_party_av" => "Защиту теперь обеспечивает другой антивирус. Если вы его не устанавливали, откройте Guardian.",
        _ => return None,
    };
    Some((TITLE, body))
}

use std::time::{Duration, Instant};

/// Не чаще одного уведомления на категорию за это время: ошибка или скомпрометированное окно не завалят пользователя.
pub const MIN_GAP: Duration = Duration::from_secs(600);

const CATEGORIES: [&str; 5] = [
    "defender",
    "firewall",
    "windows_update",
    "autostart",
    "third_party_av",
];

/// Предел частоты по категориям. Время передаётся снаружи, чтобы тест не зависел от часов.
pub struct Limiter {
    last: [Option<Instant>; 5],
}

impl Limiter {
    pub const fn new() -> Self {
        Self { last: [None; 5] }
    }

    /// `true` — показывать (и запомнить момент); `false` — рано или неизвестная категория.
    pub fn allow(&mut self, category: &str, now: Instant) -> bool {
        let Some(i) = CATEGORIES.iter().position(|c| *c == category) else {
            return false;
        };
        if let Some(t) = self.last[i] {
            if now.saturating_duration_since(t) < MIN_GAP {
                return false;
            }
        }
        self.last[i] = Some(now);
        true
    }
}

impl Default for Limiter {
    fn default() -> Self {
        Self::new()
    }
}
