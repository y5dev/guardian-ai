//! Проверка SmartScreen. Только чтение: групповые политики и параметр для всего компьютера в HKLM — без COM, сети и
//! сторонних процессов; настройки не меняются. Результат — `SecurityEvent` с компонентом `smartscreen`.
//!
//! Личные настройки (HKCU) служба не читает (#120), поэтому компонент никогда не «проверен»: всё прочитано — «проверено
//! не полностью» (`user_profile_unread`), что-то в HKLM прочитать или понять не удалось — `check_failed`.
//!
//! Источники, сверено 2027-01-02:
//! - [CSP] learn.microsoft.com/windows/client-management/mdm/policy-csp-smartscreen и `SmartScreen.admx`: политика
//!   `EnableSmartScreen` (1 — включён, 0 — выключен для всех); не задана — включён, но пользователь может изменить;
//! - [EDGE] learn.microsoft.com/deployedge/microsoft-edge-policies/smartscreenenabled: политика `SmartScreenEnabled`.
//!   Вариант `Recommended` не читаем: это значение по умолчанию, пользователь его меняет;
//! - `Explorer\SmartScreenEnabled` (его пишет «Безопасность Windows») в справочнике Microsoft не описан: незнакомое
//!   значение — «неизвестно»;
//! - Microsoft Store: описан только параметр в HKCU, поэтому Store здесь не проверяется.
// data-inventory: DI-003 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, Identity, RawSubject};
use crate::part::{self, ReportPart};
use crate::windows_update::Val;
use guardian_shared_types::{
    Component, Error, EventKind, IncompleteReason, Severity, SUBJECT_SMARTSCREEN_EDGE_OFF_POLICY,
    SUBJECT_SMARTSCREEN_OFF_MACHINE, SUBJECT_SMARTSCREEN_OFF_POLICY,
};

/// Сырые данные (недоверенные); по умолчанию — «неизвестно».
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawSmartScreen {
    /// Политика для приложений и файлов (`EnableSmartScreen`).
    pub apps_policy: Val<u32>,
    /// Параметр для всего компьютера: включён ли ([`machine_value`]).
    pub apps_machine: Val<bool>,
    /// Обязательная политика Microsoft Edge (`SmartScreenEnabled`).
    pub edge_policy: Val<u32>,
}

/// Значение `Explorer\SmartScreenEnabled`.
pub fn machine_value(s: &str) -> Val<bool> {
    let is = |v: &&str| s.eq_ignore_ascii_case(v);
    if is(&"Off") {
        Val::Set(false)
    } else if ["On", "Warn", "Prompt", "Block", "RequireAdmin"]
        .iter()
        .any(is)
    {
        Val::Set(true)
    } else {
        Val::Unknown
    }
}

/// Результат чтения → вклад в отчёт. Сбой одного источника не скрывает находку по другому.
pub fn report_part(
    raw: &RawSmartScreen,
    now: &str,
    mut new_id: impl FnMut() -> String,
) -> Result<ReportPart, Error> {
    let mut off = Vec::new();
    let mut unknown = false;
    // Политика сильнее параметра компьютера. 2 — «с разрешения администратора» из Windows 8.
    match (raw.apps_policy, raw.apps_machine) {
        (Val::Set(0), _) => off.push((SUBJECT_SMARTSCREEN_OFF_POLICY, Severity::High)),
        (Val::Set(1 | 2), _) | (Val::Unset, Val::Set(true) | Val::Unset) => {}
        (Val::Unset, Val::Set(false)) => {
            off.push((SUBJECT_SMARTSCREEN_OFF_MACHINE, Severity::High));
        }
        _ => unknown = true,
    }
    match raw.edge_policy {
        Val::Set(0) => off.push((SUBJECT_SMARTSCREEN_EDGE_OFF_POLICY, Severity::Medium)),
        Val::Set(1) | Val::Unset => {}
        _ => unknown = true,
    }
    let mut out = if unknown {
        part::failed(Component::Smartscreen, now, new_id())?
    } else {
        ReportPart {
            incomplete: vec![(Component::Smartscreen, IncompleteReason::UserProfileUnread)],
            ..ReportPart::default()
        }
    };
    for (label, severity) in off {
        out.events.push(anonymize::event(
            new_id(),
            now.to_owned(),
            EventKind::ProtectionStateChanged,
            Component::Smartscreen,
            severity,
            Some(RawSubject {
                name: label.to_owned(),
                publisher: None,
                path: None,
            }),
            &Identity::default(),
        )?);
    }
    Ok(out)
}

/// Строки для журнала службы: вид каждого поля (`Unset`, `Set`, `Unknown`) без значения.
pub fn journal_lines(raw: &RawSmartScreen) -> [&'static str; 3] {
    macro_rules! line {
        ($field:ident) => {
            match raw.$field {
                Val::Unknown => concat!("smartscreen: ", stringify!($field), " Unknown"),
                Val::Unset => concat!("smartscreen: ", stringify!($field), " Unset"),
                Val::Set(_) => concat!("smartscreen: ", stringify!($field), " Set"),
            }
        };
    }
    [line!(apps_policy), line!(apps_machine), line!(edge_policy)]
}

/// Читает политики и параметр компьютера. Любой сбой (нет доступа, другой тип) — `Unknown` в своём поле.
#[cfg(windows)]
pub fn collect() -> RawSmartScreen {
    use crate::windows_update::{read_dword, read_short_string};
    RawSmartScreen {
        apps_policy: read_dword(
            r"SOFTWARE\Policies\Microsoft\Windows\System",
            "EnableSmartScreen",
        ),
        apps_machine: match read_short_string(
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer",
            "SmartScreenEnabled",
        ) {
            Val::Set(s) => machine_value(&s),
            Val::Unset => Val::Unset,
            Val::Unknown => Val::Unknown,
        },
        edge_policy: read_dword(r"SOFTWARE\Policies\Microsoft\Edge", "SmartScreenEnabled"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_rules_engine::report::{build_report, ReportInput, Weights};
    use guardian_rules_engine::Engine;
    use guardian_shared_types::ScanReport;

    const NOW: &str = "2026-12-20T10:00:00Z";

    fn raw(policy: Val<u32>, machine: Val<bool>, edge: Val<u32>) -> RawSmartScreen {
        RawSmartScreen {
            apps_policy: policy,
            apps_machine: machine,
            edge_policy: edge,
        }
    }

    fn report(r: &RawSmartScreen) -> ScanReport {
        let mut n = 0u32;
        let p = report_part(r, NOW, || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .unwrap();
        build_report(
            &Engine::builtin(),
            &Weights::builtin(),
            ReportInput {
                report_id: "22222222-2222-4222-8222-222222222222".into(),
                generated_at: NOW.into(),
                events: p.events,
                checked: p.checked.into_iter().collect(),
                incomplete: p.incomplete,
                defender_summary: None,
            },
        )
        .unwrap()
    }

    /// Правила SmartScreen (`SS-*`, `CHK-005`) в отчёте.
    fn rules(r: &RawSmartScreen) -> Vec<String> {
        report(r)
            .findings()
            .iter()
            .map(|f| f.rule_id().to_owned())
            .filter(|id| id.starts_with("SS-") || id == "CHK-005")
            .collect()
    }

    const ON: [(Val<u32>, Val<bool>); 5] = [
        (Val::Unset, Val::Unset),
        (Val::Unset, Val::Set(true)),
        (Val::Set(1), Val::Unset),
        (Val::Set(2), Val::Unset),
        // Политика «включён» сильнее параметра компьютера, что бы в нём ни было.
        (Val::Set(1), Val::Set(false)),
    ];

    #[test]
    fn enabled_has_no_findings() {
        for (p, m) in ON {
            for edge in [Val::Unset, Val::Set(1)] {
                assert!(rules(&raw(p, m, edge)).is_empty(), "{p:?} {m:?} {edge:?}");
            }
        }
    }

    #[test]
    fn without_user_settings_it_is_never_checked() {
        for (p, m) in ON {
            let r = report(&raw(p, m, Val::Set(1)));
            assert!(!r.checked_components().contains(&Component::Smartscreen));
            assert!(r.incomplete_components().contains(&Component::Smartscreen));
            assert!(r.incomplete_reasons().iter().any(|g| {
                g.component() == Component::Smartscreen
                    && g.reason() == IncompleteReason::UserProfileUnread
            }));
        }
    }

    #[test]
    fn disabled_by_policy() {
        for m in [Val::Unset, Val::Set(true), Val::Set(false), Val::Unknown] {
            assert_eq!(rules(&raw(Val::Set(0), m, Val::Unset)), ["SS-001"]);
        }
        assert_eq!(rules(&raw(Val::Unset, Val::Unset, Val::Set(0))), ["SS-003"]);
    }

    #[test]
    fn disabled_for_the_computer() {
        assert_eq!(
            rules(&raw(Val::Unset, Val::Set(false), Val::Unset)),
            ["SS-002"]
        );
    }

    #[test]
    fn unknown_value_is_check_failed() {
        for r in [
            raw(Val::Set(7), Val::Unset, Val::Unset),
            raw(Val::Unset, machine_value("Maybe"), Val::Unset),
            raw(Val::Unset, Val::Unset, Val::Set(7)),
        ] {
            assert_eq!(rules(&r), ["CHK-005"], "{r:?}");
            let rep = report(&r);
            assert!(!rep.checked_components().contains(&Component::Smartscreen));
        }
    }

    /// Нет доступа — все поля `Unknown`; недоступный источник не скрывает находку по прочитанному.
    #[test]
    fn no_access_is_check_failed_and_does_not_hide_findings() {
        assert_eq!(rules(&RawSmartScreen::default()), ["CHK-005"]);
        assert_eq!(
            rules(&raw(Val::Set(0), Val::Unknown, Val::Unknown)),
            ["SS-001", "CHK-005"]
        );
        // Политика не прочиталась: она могла перекрыть «выключен», поэтому это «неизвестно», а не находка.
        assert_eq!(
            rules(&raw(Val::Unknown, Val::Set(false), Val::Unset)),
            ["CHK-005"]
        );
    }

    /// T-0205: инвариант для уведомлений по всем сочетаниям полей: при неполном чтении HKLM находка high — только из прямо
    /// прочитанного «выключен», а `user_profile_unread` — только если HKLM прочитан целиком.
    #[test]
    fn incomplete_check_gives_high_only_from_read_values() {
        let policies = [
            Val::Unknown,
            Val::Unset,
            Val::Set(0),
            Val::Set(1),
            Val::Set(2),
            Val::Set(7),
        ];
        let machines = [Val::Unknown, Val::Unset, Val::Set(false), Val::Set(true)];
        let (mut incomplete, mut high_seen) = (0, 0);
        for apps_policy in policies {
            for apps_machine in machines {
                for edge_policy in policies {
                    // Все поля по именам: новое поле не скомпилируется, пока его не учтут здесь.
                    let raw = RawSmartScreen {
                        apps_policy,
                        apps_machine,
                        edge_policy,
                    };
                    let r = report(&raw);
                    let high = r
                        .findings()
                        .iter()
                        .any(|f| matches!(f.severity(), Severity::High | Severity::Critical));
                    let failed = r.findings().iter().any(|f| f.rule_id() == "CHK-005");
                    let only_user_settings_unread = r.incomplete_reasons().iter().any(|g| {
                        g.component() == Component::Smartscreen
                            && g.reason() == IncompleteReason::UserProfileUnread
                    });
                    assert_eq!(failed, !only_user_settings_unread, "{raw:?}");
                    if !failed {
                        continue;
                    }
                    incomplete += 1;
                    if high {
                        high_seen += 1;
                        assert!(
                            apps_policy == Val::Set(0)
                                || (apps_policy == Val::Unset && apps_machine == Val::Set(false)),
                            "{raw:?}"
                        );
                    }
                }
            }
        }
        assert!(incomplete > 0 && high_seen > 0);
    }

    #[test]
    fn machine_values_are_matched_exactly() {
        assert_eq!(machine_value("off"), Val::Set(false));
        for v in ["On", "warn", "Prompt", "Block", "RequireAdmin"] {
            assert_eq!(machine_value(v), Val::Set(true), "{v}");
        }
        for v in ["", "Off ", "0", "disabled"] {
            assert_eq!(machine_value(v), Val::Unknown, "{v}");
        }
    }

    #[test]
    fn journal_names_the_kind_but_not_the_value() {
        assert_eq!(
            journal_lines(&raw(Val::Set(0), Val::Unset, Val::Unknown)),
            [
                "smartscreen: apps_policy Set",
                "smartscreen: apps_machine Unset",
                "smartscreen: edge_policy Unknown"
            ]
        );
    }

    /// Личные настройки не читаются (#120): модуль не открывает реестр сам, а только через чтение HKLM из `windows_update`.
    #[test]
    fn user_registry_is_never_read() {
        let src = include_str!("smartscreen.rs");
        let code = src.split("\nmod tests {").next().unwrap();
        for bad in [
            "HKEY_CURRENT_USER",
            "HKEY_USERS",
            "HKEY_CLASSES_ROOT",
            "RegOpenCurrentUser",
            "RegOpenKeyExW",
            "RegGetValueW",
        ] {
            assert!(!code.contains(bad), "{bad}");
        }
    }

    /// Живое чтение; ничего не меняет.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        eprintln!("{:?}", collect());
    }
}
