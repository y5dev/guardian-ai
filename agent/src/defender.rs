//! Проверка состояния Microsoft Defender. Только чтение: WMI-класс `MSFT_MpComputerStatus` (пространство имён
//! `ROOT\Microsoft\Windows\Defender`, документированный интерфейс Defender) через COM — без запуска PowerShell и
//! сторонних процессов. Модуль не меняет настройки, не добавляет исключений, не запускает сканирование и обновление.
//! Результат ложится в схему отчёта (T-0004) как `SecurityEvent` с компонентом `defender`.
// data-inventory: DI-001 (docs/DATA_INVENTORY.md)

use guardian_shared_types::{
    Component, Error, EventKind, SchemaVersion, SecurityEvent, Severity, Subject,
};

/// Метки `subject.name`, которые ставит только наш код (не данные из системы). Правила движка сверяют их по
/// точному совпадению; сочетание с компонентом `defender` и видом `protection_state_changed` программы не создают.
pub const SUBJECT_PASSIVE: &str = "defender_passive";
pub const SUBJECT_ABSENT: &str = "defender_absent";
/// «Не удалось проверить»: состояние получить не вышло — это не «всё в порядке».
pub const SUBJECT_CHECK_FAILED: &str = "check_failed";

/// Сигнатурам столько дней и больше — считаем устаревшими (Defender обновляет их обычно ежедневно).
const STALE_SIGNATURE_DAYS: u32 = 7;

/// Сырые поля `MSFT_MpComputerStatus` (недоверенные: любое может отсутствовать).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawDefender {
    pub service_enabled: Option<bool>,
    pub antivirus_enabled: Option<bool>,
    pub realtime_enabled: Option<bool>,
    /// `AMRunningMode`: `Normal`, `Passive`, `SxS Passive mode`, `EDR Block Mode`; в старых версиях — пусто.
    pub running_mode: Option<String>,
    pub signature_age_days: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Defender не установлен или его WMI-провайдера нет (например, вместо него сторонний антивирус).
    Absent,
    /// Пассивный режим: основной антивирус — сторонний, Defender не блокирует сам.
    Passive,
    Active,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DefenderStatus {
    pub mode: Mode,
    /// `None` — состояние неизвестно (поле не вернулось); неизвестное не считаем проблемой.
    pub antivirus_enabled: Option<bool>,
    pub realtime_enabled: Option<bool>,
    pub signature_age_days: Option<u32>,
}

/// Чистая классификация сырого ответа; `None` — класс/пространство имён отсутствуют.
pub fn classify(raw: Option<RawDefender>) -> DefenderStatus {
    let Some(r) = raw else {
        return DefenderStatus {
            mode: Mode::Absent,
            antivirus_enabled: None,
            realtime_enabled: None,
            signature_age_days: None,
        };
    };
    let m = r.running_mode.as_deref().unwrap_or("").to_ascii_lowercase();
    let mode = if m.contains("passive") || m.contains("edr block") {
        Mode::Passive
    } else {
        Mode::Active
    };
    DefenderStatus {
        mode,
        // Выключенная служба антивируса равна выключенному антивирусу.
        antivirus_enabled: if r.service_enabled == Some(false) {
            Some(false)
        } else {
            r.antivirus_enabled
        },
        realtime_enabled: r.realtime_enabled,
        signature_age_days: r.signature_age_days,
    }
}

impl DefenderStatus {
    /// Находки в формате схемы. Исправное состояние — пустой список. `now` — метка `…Z`; `new_id` даёт UUID события
    /// (оба — от вызывающего: модуль не ходит за временем и случайностью сам, так проще тестировать).
    pub fn to_events(
        &self,
        now: &str,
        mut new_id: impl FnMut() -> String,
    ) -> Result<Vec<SecurityEvent>, Error> {
        let mut found = Vec::new();
        match self.mode {
            Mode::Absent => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Medium,
                Some(SUBJECT_ABSENT),
            )),
            // Пассивный режим — не норма, пока нет проверки стороннего антивируса.
            Mode::Passive => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Medium,
                Some(SUBJECT_PASSIVE),
            )),
            Mode::Active => {
                // Ни антивирус, ни защита в реальном времени не определены — это не «здоров», а «не проверено».
                if self.antivirus_enabled.is_none() && self.realtime_enabled.is_none() {
                    found.push((
                        EventKind::ProtectionStateChanged,
                        Severity::Info,
                        Some(SUBJECT_CHECK_FAILED),
                    ));
                }
                if self.antivirus_enabled == Some(false) || self.realtime_enabled == Some(false) {
                    found.push((EventKind::ProtectionStateChanged, Severity::High, None));
                }
                if self
                    .signature_age_days
                    .is_some_and(|d| d >= STALE_SIGNATURE_DAYS)
                {
                    found.push((EventKind::UpdateMissing, Severity::Medium, None));
                }
            }
        }
        found
            .into_iter()
            .map(|(kind, sev, subject)| event(kind, sev, subject, now, new_id()))
            .collect()
    }
}

fn event(
    kind: EventKind,
    sev: Severity,
    subject: Option<&str>,
    now: &str,
    id: String,
) -> Result<SecurityEvent, Error> {
    let subject = subject
        .map(|n| Subject::new(n.to_owned(), None, None))
        .transpose()?;
    SecurityEvent::new(
        SchemaVersion::V10,
        id,
        now.to_owned(),
        kind,
        Component::Defender,
        sev,
        subject,
        true, // в событии нет путей и имён — обезличивать нечего
    )
}

/// Результат проверки → события. Сбой чтения не теряется: вместо пустого списка — событие «не удалось проверить»
/// (текст ошибки в событие не попадает).
pub fn events_from_check<E>(
    result: Result<DefenderStatus, E>,
    now: &str,
    mut new_id: impl FnMut() -> String,
) -> Result<Vec<SecurityEvent>, Error> {
    match result {
        Ok(s) => s.to_events(now, new_id),
        Err(_) => Ok(vec![event(
            EventKind::ProtectionStateChanged,
            Severity::Info,
            Some(SUBJECT_CHECK_FAILED),
            now,
            new_id(),
        )?]),
    }
}

#[cfg(windows)]
pub use win::collect;

#[cfg(windows)]
mod win {
    use super::*;
    use serde::Deserialize;
    use wmi::{WMIConnection, WMIError};

    /// HRESULT «нет пространства имён» / «нет класса»: Defender не установлен или заменён сторонним антивирусом.
    const WBEM_E_INVALID_NAMESPACE: i32 = 0x8004100Eu32 as i32;
    const WBEM_E_INVALID_CLASS: i32 = 0x80041010u32 as i32;

    #[derive(Deserialize)]
    #[serde(rename = "MSFT_MpComputerStatus")]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        #[serde(rename = "AMServiceEnabled")]
        am_service_enabled: Option<bool>,
        antivirus_enabled: Option<bool>,
        real_time_protection_enabled: Option<bool>,
        #[serde(rename = "AMRunningMode")]
        am_running_mode: Option<String>,
        antivirus_signature_age: Option<u32>,
    }

    /// Читает состояние Defender. Ошибка — только если состояние получить не удалось (нет прав, сбой WMI);
    /// отсутствие Defender — штатный результат `Mode::Absent`.
    pub fn collect() -> Result<DefenderStatus, WMIError> {
        let con = match WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender") {
            Ok(c) => c,
            Err(WMIError::HResultError { hres }) if hres == WBEM_E_INVALID_NAMESPACE => {
                return Ok(classify(None))
            }
            Err(e) => return Err(e),
        };
        let rows: Vec<Row> = match con.raw_query(
            "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AMRunningMode, \
             AntivirusSignatureAge FROM MSFT_MpComputerStatus",
        ) {
            Ok(r) => r,
            Err(WMIError::HResultError { hres }) if hres == WBEM_E_INVALID_CLASS => Vec::new(),
            Err(e) => return Err(e),
        };
        Ok(classify(rows.into_iter().next().map(|r| RawDefender {
            service_enabled: r.am_service_enabled,
            antivirus_enabled: r.antivirus_enabled,
            realtime_enabled: r.real_time_protection_enabled,
            running_mode: r.am_running_mode,
            signature_age_days: r.antivirus_signature_age,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-20T10:00:00Z";

    fn raw(rt: bool, mode: &str, age: u32) -> RawDefender {
        RawDefender {
            service_enabled: Some(true),
            antivirus_enabled: Some(true),
            realtime_enabled: Some(rt),
            running_mode: Some(mode.into()),
            signature_age_days: Some(age),
        }
    }

    fn events(raw: Option<RawDefender>) -> Vec<(EventKind, Severity)> {
        let mut n = 0u32;
        classify(raw)
            .to_events(NOW, || {
                n += 1;
                format!("00000000-0000-4000-8000-{n:012}")
            })
            .expect("события проходят схему")
            .iter()
            .map(|e| (e.kind(), e.severity()))
            .collect()
    }

    #[test]
    fn healthy_has_no_findings() {
        assert!(events(Some(raw(true, "Normal", 0))).is_empty());
        assert!(events(Some(raw(true, "Normal", 6))).is_empty());
    }

    #[test]
    fn realtime_off_is_high() {
        assert_eq!(
            events(Some(raw(false, "Normal", 0))),
            [(EventKind::ProtectionStateChanged, Severity::High)]
        );
    }

    #[test]
    fn service_off_is_high_once() {
        let mut r = raw(false, "Normal", 0);
        r.service_enabled = Some(false);
        assert_eq!(events(Some(r)).len(), 1);
    }

    #[test]
    fn stale_signatures_reported() {
        assert_eq!(
            events(Some(raw(true, "Normal", 7))),
            [(EventKind::UpdateMissing, Severity::Medium)]
        );
    }

    #[test]
    fn passive_mode_is_medium_not_normal() {
        for m in ["Passive", "SxS Passive mode", "EDR Block Mode", "passive"] {
            // Защита реального времени у пассивного Defender выключена штатно — отдельной находки «выключен» нет.
            assert_eq!(
                events(Some(raw(false, m, 30))),
                [(EventKind::ProtectionStateChanged, Severity::Medium)],
                "{m}"
            );
        }
    }

    #[test]
    fn absent_defender_is_reported_not_an_error() {
        assert_eq!(classify(None).mode, Mode::Absent);
        assert_eq!(
            events(None),
            [(EventKind::ProtectionStateChanged, Severity::Medium)]
        );
    }

    #[test]
    fn passive_and_absent_are_distinguished_by_our_subject() {
        let sub = |r| {
            classify(r)
                .to_events(NOW, || "00000000-0000-4000-8000-000000000001".into())
                .unwrap()[0]
                .subject()
                .map(|s| s.name().to_owned())
        };
        assert_eq!(
            sub(Some(raw(true, "Passive", 0))).as_deref(),
            Some(SUBJECT_PASSIVE)
        );
        assert_eq!(sub(None).as_deref(), Some(SUBJECT_ABSENT));
    }

    #[test]
    fn read_failure_becomes_check_failed_event() {
        let ev = events_from_check::<()>(Err(()), NOW, || {
            "00000000-0000-4000-8000-000000000001".into()
        })
        .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].subject().unwrap().name(), SUBJECT_CHECK_FAILED);
        assert_eq!(ev[0].component(), Component::Defender);
    }

    #[test]
    fn unknown_state_is_check_failed_not_healthy() {
        let mut n = 0u32;
        let ev = classify(Some(RawDefender::default()))
            .to_events(NOW, || {
                n += 1;
                format!("00000000-0000-4000-8000-{n:012}")
            })
            .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].subject().unwrap().name(), SUBJECT_CHECK_FAILED);
        // Известна хотя бы одна из двух величин — это уже проверенное состояние.
        let r = RawDefender {
            realtime_enabled: Some(true),
            ..Default::default()
        };
        assert!(events(Some(r)).is_empty());
    }

    #[test]
    fn bad_timestamp_is_rejected_by_schema() {
        assert!(classify(None).to_events("вчера", || "x".into()).is_err());
    }

    /// Живой запрос только на чтение; ничего не меняет. Окружение без Defender (Absent) — тоже допустимый результат.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        let s = super::collect().expect("чтение состояния Defender");
        if s.mode == Mode::Active {
            assert!(s.realtime_enabled.is_some() || s.antivirus_enabled.is_some());
        }
    }
}
