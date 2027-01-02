//! Проверка состояния Microsoft Defender. Только чтение: WMI-класс `MSFT_MpComputerStatus` (пространство имён
//! `ROOT\Microsoft\Windows\Defender`, документированный интерфейс Defender) через COM — без запуска PowerShell и
//! сторонних процессов. Модуль не меняет настройки, не добавляет исключений, не запускает сканирование и обновление.
//! Результат ложится в схему отчёта (T-0004) как `SecurityEvent` с компонентом `defender`.
// data-inventory: DI-001 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, Identity, RawSubject};
use crate::security_center::{Host, ThirdParty};
use guardian_shared_types::{
    Component, DefenderSummary, Error, EventKind, RealtimeState, SecurityEvent, Severity,
    SUBJECT_DEFENDER_ABSENT, SUBJECT_DEFENDER_PASSIVE, SUBJECT_DEFENDER_TAMPER_OFF,
    SUBJECT_THIRD_PARTY_AV_ACTIVE, SUBJECT_THIRD_PARTY_AV_UNVERIFIED,
};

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
    /// `IsTamperProtected`: защита от подделки (запрет менять настройки Defender в обход его интерфейса).
    pub tamper_protected: Option<bool>,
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
    /// `AMRunningMode` не вернулся: `Active` только предположен, проверка неполная (T-0222).
    pub mode_assumed: bool,
    /// `None` — состояние неизвестно (поле не вернулось); неизвестное не считаем проблемой.
    pub antivirus_enabled: Option<bool>,
    pub realtime_enabled: Option<bool>,
    pub signature_age_days: Option<u32>,
    pub tamper_protected: Option<bool>,
}

/// Чистая классификация сырого ответа; `None` — класс/пространство имён отсутствуют.
pub fn classify(raw: Option<RawDefender>) -> DefenderStatus {
    let Some(r) = raw else {
        return DefenderStatus {
            mode: Mode::Absent,
            mode_assumed: false,
            antivirus_enabled: None,
            realtime_enabled: None,
            signature_age_days: None,
            tamper_protected: None,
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
        mode_assumed: m.is_empty(),
        // Выключенная служба антивируса равна выключенному антивирусу.
        antivirus_enabled: if r.service_enabled == Some(false) {
            Some(false)
        } else {
            r.antivirus_enabled
        },
        realtime_enabled: r.realtime_enabled,
        signature_age_days: r.signature_age_days,
        tamper_protected: r.tamper_protected,
    }
}

impl DefenderStatus {
    /// Находки в формате схемы. Исправное состояние — пустой список. `now` — метка `…Z`; `new_id` даёт UUID события
    /// (оба — от вызывающего: модуль не ходит за временем и случайностью сам, так проще тестировать).
    pub fn to_events(
        &self,
        now: &str,
        new_id: impl FnMut() -> String,
    ) -> Result<Vec<SecurityEvent>, Error> {
        self.to_events_with(ThirdParty::Unknown, Host::Client, now, new_id)
    }

    /// То же с учётом стороннего антивируса из Центра безопасности (`security_center`) и типа Windows (`host`).
    /// Пассивный или отсутствующий Defender при подтверждённом стороннем антивирусе — отдельное состояние (info,
    /// subject `third_party_av_active`). Иначе — как выключенная защита (high), в том числе когда Центр безопасности
    /// не прочитан (`Unknown`): иначе вредонос с правами администратора, запретив службе доступ к Центру, смягчил бы
    /// оценку. Исключение — серверная Windows без Центра безопасности (`Host::Server` + `Unknown`): там пассивный
    /// Defender при стороннем антивирусе — норма, оценка medium («не норма, пока не подтверждено»).
    /// `to_events` — это `Unknown` на клиентской Windows (строже).
    pub fn to_events_with(
        &self,
        av: ThirdParty,
        host: Host,
        now: &str,
        mut new_id: impl FnMut() -> String,
    ) -> Result<Vec<SecurityEvent>, Error> {
        let lenient = host == Host::Server && av == ThirdParty::Unknown;
        let not_confirmed = if lenient {
            Severity::Medium
        } else {
            Severity::High
        };
        let mut found = Vec::new();
        match self.mode {
            Mode::Absent | Mode::Passive if av == ThirdParty::Confirmed => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Info,
                Some(SUBJECT_THIRD_PARTY_AV_ACTIVE),
            )),
            // Подтверждён всем, кроме защищённого процесса: пометка low — не тревога и не полная защита.
            Mode::Absent | Mode::Passive if av == ThirdParty::Partial => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Low,
                Some(SUBJECT_THIRD_PARTY_AV_UNVERIFIED),
            )),
            // Отсутствующий Defender не мягче пассивного: оба — не норма, пока сторонний антивирус не подтверждён.
            Mode::Absent => found.push((
                EventKind::ProtectionStateChanged,
                not_confirmed,
                Some(SUBJECT_DEFENDER_ABSENT),
            )),
            Mode::Passive => found.push((
                EventKind::ProtectionStateChanged,
                not_confirmed,
                Some(SUBJECT_DEFENDER_PASSIVE),
            )),
            Mode::Active => {
                let off =
                    self.antivirus_enabled == Some(false) || self.realtime_enabled == Some(false);
                // Ни антивирус, ни защита в реальном времени не определены, неизвестна защита от подделки или режим
                // только предположен — это не «здоров», а «не проверено» (одно событие на модуль).
                // Предположенный режим не делает неполной проверку с выключенной защитой: уведомление о ней не должно
                // пропасть.
                if (self.mode_assumed && !off)
                    || (self.antivirus_enabled.is_none() && self.realtime_enabled.is_none())
                    || self.tamper_protected.is_none()
                {
                    found.push((EventKind::CheckFailed, Severity::Info, None));
                }
                if off {
                    found.push((EventKind::ProtectionStateChanged, Severity::High, None));
                }
                // Без защиты от подделки вредонос с правами администратора может тихо выключить Defender.
                if self.tamper_protected == Some(false) {
                    found.push((
                        EventKind::ProtectionStateChanged,
                        Severity::Medium,
                        Some(SUBJECT_DEFENDER_TAMPER_OFF),
                    ));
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
    let subject = subject.map(|n| RawSubject {
        name: n.to_owned(),
        publisher: None,
        path: None,
    });
    // `anonymized: true` ставит только `anonymize::event`; subject — наша константа, путей и имён нет.
    anonymize::event(
        id,
        now.to_owned(),
        kind,
        Component::Defender,
        sev,
        subject,
        &Identity::default(),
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
            EventKind::CheckFailed,
            Severity::Info,
            None,
            now,
            new_id(),
        )?]),
    }
}

/// Сводка Defender для отчёта (T-0137) из того же чтения, что и события; `av` — сторонний антивирус из Центра
/// безопасности. Сбой чтения — `unknown`, а не `off`. Пассивный или отсутствующий Defender: сторонний антивирус
/// подтверждён (полностью или частично) — `not_applicable`; Центр безопасности не прочитан — `unknown` (не знаем, есть
/// ли замена); иначе — `off`. Возраст баз — только у активного Defender; вне диапазона схемы — «неизвестен».
pub fn summary_from_check<E>(
    result: &Result<DefenderStatus, E>,
    av: ThirdParty,
) -> Result<DefenderSummary, Error> {
    use RealtimeState::{NotApplicable, Off, On, Unknown};
    let (realtime, age) = match result {
        Err(_) => (Unknown, None),
        Ok(s) => match s.mode {
            Mode::Absent | Mode::Passive => match av {
                ThirdParty::Confirmed | ThirdParty::Partial => (NotApplicable, None),
                ThirdParty::Unknown => (Unknown, None),
                ThirdParty::Unconfirmed | ThirdParty::None => (Off, None),
            },
            Mode::Active => {
                let rt = if s.antivirus_enabled == Some(false) || s.realtime_enabled == Some(false)
                {
                    Off
                } else if s.realtime_enabled == Some(true) {
                    On
                } else {
                    Unknown
                };
                (rt, s.signature_age_days)
            }
        },
    };
    DefenderSummary::new(realtime, age).or_else(|_| DefenderSummary::new(realtime, None))
}

/// Сводка, когда этап Defender не дал результата (превышение времени, сбой): «неизвестно».
pub fn unknown_summary() -> Result<DefenderSummary, Error> {
    summary_from_check::<()>(&Err(()), ThirdParty::Unknown)
}

#[cfg(windows)]
pub use win::collect;

#[cfg(windows)]
mod win {
    use super::*;
    use serde::Deserialize;
    use wmi::{AuthLevel, WMIConnection, WMIError};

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
        is_tamper_protected: Option<bool>,
    }

    /// Читает состояние Defender. Ошибка — только если состояние получить не удалось (нет прав, сбой WMI);
    /// отсутствие Defender — штатный результат `Mode::Absent`. `ComSecurity` — безопасность COM уже задана.
    pub fn collect(_com: &crate::com::ComSecurity) -> Result<DefenderStatus, WMIError> {
        let con = match WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender")
            .and_then(|c| c.set_proxy_blanket(AuthLevel::PktPrivacy).map(|()| c))
        {
            Ok(c) => c,
            Err(WMIError::HResultError { hres }) if hres == WBEM_E_INVALID_NAMESPACE => {
                return Ok(classify(None))
            }
            Err(e) => return Err(e),
        };
        let rows: Vec<Row> = match con.raw_query(
            "SELECT AMServiceEnabled, AntivirusEnabled, RealTimeProtectionEnabled, AMRunningMode, \
             AntivirusSignatureAge, IsTamperProtected FROM MSFT_MpComputerStatus",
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
            tamper_protected: r.is_tamper_protected,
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
            tamper_protected: Some(true),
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
    fn passive_mode_is_not_normal() {
        for m in ["Passive", "SxS Passive mode", "EDR Block Mode", "passive"] {
            // Защита реального времени у пассивного Defender выключена штатно — отдельной находки «выключен» нет.
            // Без подтверждённого стороннего антивируса на клиентской Windows — high (ветки — в `…_matrix`).
            assert_eq!(
                events(Some(raw(false, m, 30))),
                [(EventKind::ProtectionStateChanged, Severity::High)],
                "{m}"
            );
        }
    }

    #[test]
    fn absent_defender_is_reported_not_an_error() {
        assert_eq!(classify(None).mode, Mode::Absent);
        assert_eq!(
            events(None),
            [(EventKind::ProtectionStateChanged, Severity::High)]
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
            Some(SUBJECT_DEFENDER_PASSIVE)
        );
        assert_eq!(sub(None).as_deref(), Some(SUBJECT_DEFENDER_ABSENT));
    }

    #[test]
    fn read_failure_becomes_check_failed_event() {
        let ev = events_from_check::<()>(Err(()), NOW, || {
            "00000000-0000-4000-8000-000000000001".into()
        })
        .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind(), EventKind::CheckFailed);
        assert!(ev[0].subject().is_none());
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
        assert_eq!(ev[0].kind(), EventKind::CheckFailed);
        assert!(ev[0].subject().is_none());
        // Известны режим, хотя бы одна из двух величин и защита от подделки — это уже проверенное состояние.
        let r = RawDefender {
            running_mode: Some("Normal".into()),
            realtime_enabled: Some(true),
            tamper_protected: Some(true),
            ..Default::default()
        };
        assert!(events(Some(r)).is_empty());
    }

    #[test]
    fn tamper_protection_off_is_medium_with_own_subject() {
        let mut r = raw(true, "Normal", 0);
        r.tamper_protected = Some(false);
        let ev = classify(Some(r))
            .to_events(NOW, || "00000000-0000-4000-8000-000000000001".into())
            .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind(), EventKind::ProtectionStateChanged);
        assert_eq!(ev[0].severity(), Severity::Medium);
        assert_eq!(ev[0].subject().unwrap().name(), SUBJECT_DEFENDER_TAMPER_OFF);
    }

    #[test]
    fn unknown_tamper_protection_is_check_failed_once() {
        let mut r = raw(true, "Normal", 0);
        r.tamper_protected = None;
        let ev = classify(Some(r.clone()))
            .to_events(NOW, || "00000000-0000-4000-8000-000000000001".into())
            .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind(), EventKind::CheckFailed);
        assert!(ev[0].subject().is_none());
        // Всё неизвестно — по-прежнему одно событие «не удалось проверить», а не два.
        assert_eq!(events(Some(RawDefender::default())).len(), 1);
        // Пассивному Defender защита от подделки не оценивается: находка одна — пассивный режим.
        r.running_mode = Some("Passive".into());
        assert_eq!(events(Some(r)).len(), 1);
    }

    #[test]
    fn bad_timestamp_is_rejected_by_schema() {
        assert!(classify(None).to_events("вчера", || "x".into()).is_err());
    }

    /// Все ветки: режим (пассивный / отсутствует) × сторонний антивирус × тип Windows.
    #[test]
    fn third_party_av_and_host_matrix() {
        let ev = |r: Option<RawDefender>, av, host| {
            classify(r)
                .to_events_with(av, host, NOW, || {
                    "00000000-0000-4000-8000-000000000001".into()
                })
                .unwrap()
                .iter()
                .map(|e| (e.severity(), e.subject().map(|s| s.name().to_owned())))
                .collect::<Vec<_>>()
        };
        let passive = Some(raw(false, "Passive", 0));
        let ok = vec![(
            Severity::Info,
            Some(SUBJECT_THIRD_PARTY_AV_ACTIVE.to_owned()),
        )];
        for (r, subject) in [
            (passive.clone(), SUBJECT_DEFENDER_PASSIVE),
            (None, SUBJECT_DEFENDER_ABSENT),
        ] {
            let sev = |s| vec![(s, Some(subject.to_owned()))];
            for host in [Host::Client, Host::Server] {
                assert_eq!(
                    ev(r.clone(), ThirdParty::Confirmed, host),
                    ok,
                    "{subject} {host:?}"
                );
                // Подтверждён без защищённого процесса — пометка low, а не info и не high.
                assert_eq!(
                    ev(r.clone(), ThirdParty::Partial, host),
                    vec![(
                        Severity::Low,
                        Some(SUBJECT_THIRD_PARTY_AV_UNVERIFIED.to_owned())
                    )],
                    "{subject} {host:?}"
                );
                // Не подтверждён или не зарегистрирован — как выключенная защита на любой Windows.
                for av in [ThirdParty::Unconfirmed, ThirdParty::None] {
                    assert_eq!(
                        ev(r.clone(), av, host),
                        sev(Severity::High),
                        "{subject} {av:?} {host:?}"
                    );
                }
            }
            // Центр не прочитан: на клиенте не мягче, чем «не подтверждён»; на сервере без WSC — medium.
            assert_eq!(
                ev(r.clone(), ThirdParty::Unknown, Host::Client),
                sev(Severity::High),
                "{subject}"
            );
            assert_eq!(
                ev(r.clone(), ThirdParty::Unknown, Host::Server),
                sev(Severity::Medium),
                "{subject}"
            );
        }
        // `to_events` — Центр не прочитан на клиентской Windows (строже).
        let def = |r: Option<RawDefender>| {
            classify(r)
                .to_events(NOW, || "00000000-0000-4000-8000-000000000001".into())
                .unwrap()[0]
                .severity()
        };
        assert_eq!(def(passive), Severity::High);
        assert_eq!(def(None), Severity::High);
        // Активный Defender от стороннего антивируса и типа Windows не зависит.
        for host in [Host::Client, Host::Server] {
            assert!(ev(Some(raw(true, "Normal", 0)), ThirdParty::Confirmed, host).is_empty());
            assert!(ev(Some(raw(true, "Normal", 0)), ThirdParty::Unknown, host).is_empty());
        }
    }

    fn rt(r: Result<Option<RawDefender>, ()>, av: ThirdParty) -> (RealtimeState, Option<u32>) {
        let s = summary_from_check(&r.map(classify), av).expect("сводка проходит схему");
        (s.realtime(), s.signature_age_days())
    }

    /// Критерии T-0137: включено / выключено / сторонний антивирус / ошибка чтения.
    #[test]
    fn summary_on_off_third_party_and_read_error() {
        use RealtimeState::*;
        let any = ThirdParty::Unknown;
        assert_eq!(rt(Ok(Some(raw(true, "Normal", 2))), any), (On, Some(2)));
        assert_eq!(rt(Ok(Some(raw(false, "Normal", 9))), any), (Off, Some(9)));
        // Выключенный антивирус или его служба — тоже «выключено», даже если флаг реального времени true.
        let mut r = raw(true, "Normal", 0);
        r.service_enabled = Some(false);
        assert_eq!(rt(Ok(Some(r)), any).0, Off);
        // Сторонний антивирус подтверждён — «не применимо», возраста баз нет.
        for av in [ThirdParty::Confirmed, ThirdParty::Partial] {
            assert_eq!(
                rt(Ok(Some(raw(false, "Passive", 0))), av),
                (NotApplicable, None)
            );
            assert_eq!(rt(Ok(None), av), (NotApplicable, None), "{av:?}");
        }
        // Пассивен или отсутствует без подтверждённой замены — «выключено»; Центр не прочитан — «неизвестно».
        for av in [ThirdParty::Unconfirmed, ThirdParty::None] {
            assert_eq!(rt(Ok(Some(raw(false, "Passive", 0))), av), (Off, None));
            assert_eq!(rt(Ok(None), av), (Off, None));
        }
        assert_eq!(rt(Ok(None), ThirdParty::Unknown), (Unknown, None));
        // Ошибка чтения — «неизвестно», а не «выключено»; как и этап без результата.
        for av in [ThirdParty::Confirmed, ThirdParty::None, ThirdParty::Unknown] {
            assert_eq!(rt(Err(()), av), (Unknown, None));
        }
        let u = unknown_summary().unwrap();
        assert_eq!((u.realtime(), u.signature_age_days()), (Unknown, None));
        // Поле не вернулось — «неизвестно»; активный Defender от стороннего антивируса не зависит.
        assert_eq!(rt(Ok(Some(RawDefender::default())), any), (Unknown, None));
        assert_eq!(
            rt(Ok(Some(raw(true, "Normal", 0))), ThirdParty::Confirmed),
            (On, Some(0))
        );
    }

    #[test]
    fn summary_age_out_of_schema_range_is_unknown_not_an_error() {
        assert_eq!(
            rt(Ok(Some(raw(true, "Normal", u32::MAX))), ThirdParty::Unknown),
            (RealtimeState::On, None)
        );
        assert_eq!(
            rt(Ok(Some(raw(true, "Normal", 36500))), ThirdParty::Unknown).1,
            Some(36500)
        );
    }

    /// Живой запрос только на чтение; ничего не меняет. Окружение без Defender (Absent) — тоже допустимый результат.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        let com = crate::com::init().expect("безопасность COM");
        let s = super::collect(com).expect("чтение состояния Defender");
        let sum = summary_from_check::<()>(&Ok(s), ThirdParty::Unknown).unwrap();
        eprintln!("сводка Defender: {sum:?}");
        if s.mode == Mode::Active {
            assert!(s.realtime_enabled.is_some() || s.antivirus_enabled.is_some());
            assert!(s.tamper_protected.is_some(), "IsTamperProtected читается");
        }
    }
}
