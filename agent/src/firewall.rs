//! Проверка Windows Firewall по сетевым профилям (домен / частная / публичная). Только чтение: WMI-класс
//! `MSFT_NetFirewallProfile` (`ROOT\StandardCimv2`) через COM — без PowerShell и сторонних процессов. Правила и
//! профили не создаются и не меняются. Результат ложится в схему отчёта (T-0004) как `SecurityEvent` с компонентом
//! `firewall`. Читается действующее состояние (контекст WMI `PolicyStore = ActiveStore`, т. е. с учётом групповой
//! политики), а не `PersistentStore`. «Неизвестно» не равно «исправно»: оно даёт событие kind `check_failed`.
//! Активные профили (T-0075) берутся из `MSFT_NetConnectionProfile.NetworkCategory` (категория каждого подключённого
//! сетевого подключения; та же WMI-ветка и та же `ComSecurity`, без отдельного COM-интерфейса `INetFwPolicy2`).
//! «Не удалось определить активность» — это «неизвестно», а не «неактивен»: оценка остаётся строгой, как у активного.
//! Строки из WMI недоверенные: используются только для выбора профиля, в события не попадают.

// data-inventory: DI-002 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, Identity, RawSubject};
use guardian_shared_types::{
    Component, Error, EventKind, SecurityEvent, Severity, SUBJECT_FW_PROFILE_INACTIVE,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    Domain,
    Private,
    Public,
}

impl Profile {
    const ALL: [Profile; 3] = [Profile::Domain, Profile::Private, Profile::Public];

    /// Профиль по имени из WMI; незнакомое имя игнорируется.
    fn parse(name: &str) -> Option<Profile> {
        Self::ALL
            .into_iter()
            .find(|p| p.label().eq_ignore_ascii_case(name.trim()))
    }

    fn label(self) -> &'static str {
        match self {
            Profile::Domain => "Domain",
            Profile::Private => "Private",
            Profile::Public => "Public",
        }
    }
}

/// Сырая строка `MSFT_NetFirewallProfile` (недоверенная: любое поле может отсутствовать).
/// `enabled`: 0 — выкл., 1 — вкл., 2 — не задано. `default_inbound`: 0 — не задано, 2 — разрешать, 4 — блокировать.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawProfile {
    pub name: String,
    pub enabled: Option<u32>,
    pub default_inbound: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Inbound {
    Block,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProfileState {
    pub profile: Profile,
    /// `None` — неизвестно (профиль или поле не вернулись, значение «не задано»); неизвестное не считаем проблемой.
    pub enabled: Option<bool>,
    pub default_inbound: Option<Inbound>,
    /// Профиль сейчас действует на сетевом подключении. `None` — не удалось определить (это не «неактивен»).
    pub active: Option<bool>,
}

/// Почему состояние не получено (без текста ошибки ОС: он недоверенный и может содержать лишнее).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unavailable {
    AccessDenied,
    Failed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirewallStatus {
    Checked(Vec<ProfileState>),
    /// «Не удалось проверить» — штатный статус, не падение.
    Unavailable(Unavailable),
}

/// Классификация без сведений об активности: все профили «неизвестно» (строгая оценка).
pub fn classify(rows: &[RawProfile]) -> FirewallStatus {
    classify_with_active(rows, None)
}

/// Чистая классификация сырого ответа: по записи на каждый из трёх профилей. `active` — профили действующих
/// подключений; `None` — определить не удалось (пустой список «нет подключений» тоже сюда: Windows в этом случае
/// не обязана держать профиль неактивным, поэтому не смягчаем).
pub fn classify_with_active(rows: &[RawProfile], active: Option<&[Profile]>) -> FirewallStatus {
    let active = active.filter(|a| !a.is_empty());
    let states = Profile::ALL
        .into_iter()
        .map(|profile| {
            let row = rows
                .iter()
                .find(|r| Profile::parse(&r.name) == Some(profile));
            ProfileState {
                profile,
                enabled: match row.and_then(|r| r.enabled) {
                    Some(0) => Some(false),
                    Some(1) => Some(true),
                    _ => None,
                },
                default_inbound: match row.and_then(|r| r.default_inbound) {
                    Some(2) => Some(Inbound::Allow),
                    Some(4) => Some(Inbound::Block),
                    _ => None,
                },
                active: active.map(|a| a.contains(&profile)),
            }
        })
        .collect();
    FirewallStatus::Checked(states)
}

impl FirewallStatus {
    /// Находки в формате схемы; исправное состояние — пустой список. `now` и `new_id` — от вызывающего.
    pub fn to_events(
        &self,
        now: &str,
        mut new_id: impl FnMut() -> String,
    ) -> Result<Vec<SecurityEvent>, Error> {
        // (профиль, серьёзность, профиль подтверждённо неактивен)
        let mut found: Vec<(Option<Profile>, Severity, bool)> = Vec::new();
        match self {
            FirewallStatus::Unavailable(_) => found.push((None, Severity::Info, false)),
            FirewallStatus::Checked(states) => {
                // Одно событие на модуль, если хоть что-то определить не удалось (профиль не вернулся,
                // «не задано», неизвестная политика у включённого профиля).
                let unknown = states.iter().any(|s| {
                    s.enabled.is_none() || (s.enabled == Some(true) && s.default_inbound.is_none())
                });
                if unknown {
                    found.push((None, Severity::Info, false));
                }
                for s in states {
                    // Только подтверждённая неактивность смягчает; `None` оценивается как активный профиль.
                    let inactive = s.active == Some(false);
                    if s.enabled == Some(false) {
                        let sev = match (inactive, s.profile) {
                            (true, _) => Severity::Low,
                            (false, Profile::Public) => Severity::High,
                            (false, _) => Severity::Medium,
                        };
                        found.push((Some(s.profile), sev, inactive));
                    } else if s.enabled == Some(true) && s.default_inbound == Some(Inbound::Allow) {
                        let sev = if inactive {
                            Severity::Low
                        } else {
                            Severity::Medium
                        };
                        found.push((Some(s.profile), sev, inactive));
                    }
                }
            }
        }
        found
            .into_iter()
            .map(|(profile, sev, inactive)| {
                // Профиль не определён — сбой проверки (kind `check_failed`, без subject), а не «исправно».
                // Признак активности — в метке: подтверждённо неактивный профиль несёт `SUBJECT_FW_PROFILE_INACTIVE`,
                // активный или неопределённый — своё имя (строгое правило).
                let (kind, subject) = match profile {
                    Some(p) => (
                        EventKind::ProtectionStateChanged,
                        Some(RawSubject {
                            name: if inactive {
                                SUBJECT_FW_PROFILE_INACTIVE
                            } else {
                                p.label()
                            }
                            .to_owned(),
                            publisher: None,
                            path: None,
                        }),
                    ),
                    None => (EventKind::CheckFailed, None),
                };
                // `anonymized: true` ставит только `anonymize::event`; имя профиля — наша константа.
                anonymize::event(
                    new_id(),
                    now.to_owned(),
                    kind,
                    Component::Firewall,
                    sev,
                    subject,
                    &Identity::default(),
                )
            })
            .collect()
    }
}

#[cfg(windows)]
pub use win::collect;

#[cfg(windows)]
mod win {
    use super::*;
    use serde::Deserialize;
    use wmi::{ContextValueType, WMIConnection, WMIError};

    /// E_ACCESSDENIED и WBEM_E_ACCESS_DENIED.
    const ACCESS_DENIED: [i32; 2] = [0x8007_0005u32 as i32, 0x8004_1003u32 as i32];

    #[derive(Deserialize)]
    #[serde(rename = "MSFT_NetConnectionProfile")]
    #[serde(rename_all = "PascalCase")]
    struct Conn {
        network_category: Option<u32>,
    }

    /// `NetworkCategory`: 0 — общедоступная, 1 — частная, 2 — доменная. Любое иное значение — «неизвестно».
    fn category(c: Option<u32>) -> Option<Profile> {
        match c? {
            0 => Some(Profile::Public),
            1 => Some(Profile::Private),
            2 => Some(Profile::Domain),
            _ => None,
        }
    }

    /// Профили действующих подключений; `None` — запрос не удался или категория хоть одного подключения неизвестна.
    fn active_profiles() -> Option<Vec<Profile>> {
        let conns: Vec<Conn> = WMIConnection::with_namespace_path("ROOT\\StandardCimv2")
            .and_then(|con| con.raw_query("SELECT NetworkCategory FROM MSFT_NetConnectionProfile"))
            .ok()?;
        conns.iter().map(|c| category(c.network_category)).collect()
    }

    #[derive(Deserialize)]
    #[serde(rename = "MSFT_NetFirewallProfile")]
    #[serde(rename_all = "PascalCase")]
    struct Row {
        name: Option<String>,
        enabled: Option<u32>,
        default_inbound_action: Option<u32>,
    }

    fn reason(e: &WMIError) -> Unavailable {
        match e {
            WMIError::HResultError { hres } if ACCESS_DENIED.contains(hres) => {
                Unavailable::AccessDenied
            }
            _ => Unavailable::Failed,
        }
    }

    /// Читает состояние брандмауэра. Никогда не падает: любой сбой даёт `FirewallStatus::Unavailable`.
    /// `ComSecurity` — безопасность COM процесса уже задана (`com::init`).
    pub fn collect(_com: &crate::com::ComSecurity) -> FirewallStatus {
        let rows: Result<Vec<Row>, WMIError> =
            WMIConnection::with_namespace_path("ROOT\\StandardCimv2").and_then(|mut con| {
                // Без контекста класс отдаёт PersistentStore (без групповой политики). Если контекст задать не
                // удалось — это сбой, а не повод молча читать не то хранилище.
                con.ctx().set_value(
                    "PolicyStore",
                    ContextValueType::String("ActiveStore".to_owned()),
                )?;
                con.raw_query(
                    "SELECT Name, Enabled, DefaultInboundAction FROM MSFT_NetFirewallProfile",
                )
            });
        match rows {
            Ok(rows) => classify_with_active(
                &rows
                    .into_iter()
                    .map(|r| RawProfile {
                        name: r.name.unwrap_or_default(),
                        enabled: r.enabled,
                        default_inbound: r.default_inbound_action,
                    })
                    .collect::<Vec<_>>(),
                active_profiles().as_deref(),
            ),
            Err(e) => FirewallStatus::Unavailable(reason(&e)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-20T10:00:00Z";

    fn row(name: &str, enabled: u32, inbound: u32) -> RawProfile {
        RawProfile {
            name: name.into(),
            enabled: Some(enabled),
            default_inbound: Some(inbound),
        }
    }

    fn healthy() -> Vec<RawProfile> {
        vec![
            row("Domain", 1, 4),
            row("Private", 1, 4),
            row("Public", 1, 4),
        ]
    }

    /// Условная метка сбоя проверки в тестах (у такого события kind `check_failed` и нет subject).
    const CHECK_FAILED: &str = "<check_failed>";

    fn events(s: &FirewallStatus) -> Vec<(Severity, Option<String>)> {
        let mut n = 0u32;
        s.to_events(NOW, || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .expect("события проходят схему")
        .iter()
        .map(|e| {
            let label = if e.kind() == EventKind::CheckFailed {
                Some(CHECK_FAILED.to_owned())
            } else {
                e.subject().map(|s| s.name().to_owned())
            };
            (e.severity(), label)
        })
        .collect()
    }

    #[test]
    fn healthy_has_no_findings_and_all_profiles_reported() {
        let s = classify(&healthy());
        let FirewallStatus::Checked(states) = &s else {
            panic!()
        };
        assert_eq!(states.len(), 3);
        assert!(events(&s).is_empty());
    }

    #[test]
    fn disabled_public_is_high_private_is_medium() {
        let mut r = healthy();
        r[2] = row("Public", 0, 4);
        r[1] = row("Private", 0, 4);
        assert_eq!(
            events(&classify(&r)),
            [
                (Severity::Medium, Some("Private".into())),
                (Severity::High, Some("Public".into()))
            ]
        );
    }

    fn active(r: &[RawProfile], a: Option<&[Profile]>) -> Vec<(Severity, Option<String>)> {
        events(&classify_with_active(r, a))
    }

    #[test]
    fn disabled_in_active_is_stricter_than_in_inactive() {
        let mut r = healthy();
        r[2] = row("Public", 0, 4);
        let inactive = || (Severity::Low, Some(SUBJECT_FW_PROFILE_INACTIVE.to_owned()));
        // Public активен — High; активен только Private — Public неактивен, Low.
        assert_eq!(
            active(&r, Some(&[Profile::Public])),
            [(Severity::High, Some("Public".into()))]
        );
        assert_eq!(active(&r, Some(&[Profile::Private])), [inactive()]);
        // Доменный профиль: активный — Medium, неактивный — Low; политика «разрешать» тоже смягчается только так.
        let mut d = healthy();
        d[0] = row("Domain", 1, 2);
        assert_eq!(
            active(&d, Some(&[Profile::Domain])),
            [(Severity::Medium, Some("Domain".into()))]
        );
        assert_eq!(active(&d, Some(&[Profile::Public])), [inactive()]);
    }

    #[test]
    fn unknown_activity_is_never_softer_than_active() {
        let mut r = healthy();
        r[2] = row("Public", 0, 4);
        let strict = [(Severity::High, Some("Public".into()))];
        assert_eq!(active(&r, None), strict); // не удалось определить
        assert_eq!(active(&r, Some(&[])), strict); // нет подключений — тоже неизвестно
        assert_eq!(events(&classify(&r)), strict);
        let FirewallStatus::Checked(s) = classify_with_active(&r, None) else {
            panic!()
        };
        assert!(s.iter().all(|p| p.active.is_none()));
    }

    #[test]
    fn active_flag_is_set_per_profile() {
        let FirewallStatus::Checked(s) =
            classify_with_active(&healthy(), Some(&[Profile::Private, Profile::Public]))
        else {
            panic!()
        };
        let a: Vec<_> = s.iter().map(|p| p.active).collect();
        assert_eq!(a, [Some(false), Some(true), Some(true)]);
    }

    #[test]
    fn inbound_allow_on_enabled_profile_is_medium_once() {
        let mut r = healthy();
        r[0] = row("domain", 1, 2); // регистр имени не важен
        assert_eq!(
            events(&classify(&r)),
            [(Severity::Medium, Some("Domain".into()))]
        );
        r[0] = row("Domain", 0, 2); // выключен — одна находка, а не две
        assert_eq!(events(&classify(&r)).len(), 1);
    }

    #[test]
    fn unknown_is_reported_as_check_failed_not_healthy() {
        let failed = [(Severity::Info, Some(CHECK_FAILED.to_owned()))];
        assert_eq!(events(&classify(&[])), failed);
        // Enabled = 2 («не задано») у одного профиля при здоровых остальных.
        let mut r = healthy();
        r[2] = row("Public", 2, 0);
        assert_eq!(events(&classify(&r)), failed);
        // Включён, но политика входящих не вернулась.
        r[2] = RawProfile {
            name: "Public".into(),
            enabled: Some(1),
            default_inbound: None,
        };
        assert_eq!(events(&classify(&r)), failed);
    }

    #[test]
    fn forged_names_cannot_hide_a_profile() {
        // Подделанные имена не выбирают профиль и в отчёт не попадают; профили остаются неопределёнными.
        let r = [row("Public\u{202e}evil", 0, 2), row("\u{0}", 0, 2)];
        assert_eq!(
            events(&classify(&r)),
            [(Severity::Info, Some(CHECK_FAILED.to_owned()))]
        );
        // Подделка вместе с настоящим профилем не заменяет его.
        let mut h = healthy();
        h[2] = row("Public\u{202e}", 1, 4);
        assert_eq!(events(&classify(&h)).len(), 1);
    }

    #[test]
    fn unavailable_is_info_not_an_error() {
        for u in [Unavailable::AccessDenied, Unavailable::Failed] {
            assert_eq!(
                events(&FirewallStatus::Unavailable(u)),
                [(Severity::Info, Some(CHECK_FAILED.to_owned()))]
            );
        }
    }

    #[test]
    fn bad_timestamp_is_rejected_by_schema() {
        let s = FirewallStatus::Unavailable(Unavailable::Failed);
        assert!(s.to_events("вчера", || "x".into()).is_err());
    }

    /// Живой запрос только на чтение; брандмауэр не меняется. Сверка с `Get-NetFirewallProfile -PolicyStore
    /// ActiveStore` (только чтение, только в тесте): действующее состояние, а не PersistentStore.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        let com = crate::com::init().expect("безопасность COM");
        let FirewallStatus::Checked(states) = super::collect(com) else {
            return; // нет прав/WMI — штатный статус
        };
        assert_eq!(states.len(), 3);
        let out = std::process::Command::new("powershell.exe")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                "Get-NetFirewallProfile -PolicyStore ActiveStore | ForEach-Object { \"$($_.Name)=$($_.Enabled)\" }",
            ])
            .output();
        let Some(out) = out.ok().filter(|o| o.status.success()) else {
            return; // эталон недоступен — сверку пропускаем
        };
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            let Some((name, val)) = line.trim().split_once('=') else {
                continue;
            };
            let Some(p) = Profile::parse(name) else {
                continue;
            };
            let want = match val.trim() {
                "True" => Some(true),
                "False" => Some(false),
                _ => None,
            };
            let got = states.iter().find(|s| s.profile == p).unwrap().enabled;
            assert_eq!(got, want, "{name}");
        }
    }
}
