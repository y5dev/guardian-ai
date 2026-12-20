//! Локальное ядро Guardian AI (Windows-служба). Сейчас — только каркас: логики сбора состояния нет.

/// Имя компонента для логов и диагностики.
pub fn name() -> &'static str {
    "guardian-agent"
}

#[cfg(test)]
mod tests {
    #[test]
    fn name_is_stable() {
        assert_eq!(super::name(), "guardian-agent");
    }
}
