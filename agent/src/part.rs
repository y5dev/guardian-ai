//! Вклад одного сборщика в отчёт: события + отметки «проверен» / «неполный». Общий для службы и CLI, чтобы
//! правило «Err ≠ проверен» жило в одном месте (T-0087).

use crate::anonymize::{self, Identity};
use guardian_shared_types::{
    Component, Error, EventKind, IncompleteReason, SecurityEvent, Severity,
};

#[derive(Debug, Clone, Default)]
pub struct ReportPart {
    pub events: Vec<SecurityEvent>,
    /// Компонент, чей сборщик отработал до конца. При `Err` пусто.
    pub checked: Option<Component>,
    /// Сборщик вернул неполный результат; причин у компонента может быть несколько (каждая — своя пара).
    pub incomplete: Vec<(Component, IncompleteReason)>,
    /// id событий о записях другой учётной записи или неизвестно чьих (УГ-13): владельцу сеанса не показываются.
    pub foreign: Vec<String>,
}

/// `Err` сборщика → одно событие `check_failed` (текст ошибки в событие не попадает) и без отметки «проверен».
pub fn failed(component: Component, now: &str, id: String) -> Result<ReportPart, Error> {
    let ev = anonymize::event(
        id,
        now.to_owned(),
        EventKind::CheckFailed,
        component,
        Severity::Info,
        None,
        &Identity::default(),
    )?;
    Ok(ReportPart {
        events: vec![ev],
        ..ReportPart::default()
    })
}

impl ReportPart {
    /// Дописывает вклад во входные списки отчёта.
    pub fn merge_into(
        self,
        events: &mut Vec<SecurityEvent>,
        checked: &mut Vec<Component>,
        incomplete: &mut Vec<(Component, IncompleteReason)>,
    ) {
        events.extend(self.events);
        checked.extend(self.checked);
        incomplete.extend(self.incomplete);
    }
}
