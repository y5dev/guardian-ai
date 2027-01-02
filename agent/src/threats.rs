//! Угрозы, которые нашёл Microsoft Defender (T-0199). Только чтение: WMI-классы `MSFT_MpThreat` и
//! `MSFT_MpThreatDetection`; сами файлы, карантин и настройки не трогаются, проверка Defender не запускается.
//!
//! Имя угрозы и путь объекта — недоверенные строки и данные пользователя (УГ-13): они есть только в событии, чей
//! владелец определён, и отметку `scope = machine` сборщик не ставит. Владелец неизвестен — событие без объекта: что
//! угроза есть, её уровень и состояние узнают все.
// data-inventory: DI-008 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, normalize_path, Identity, RawSubject};
use crate::clock;
use crate::owner::is_user_sid;
use crate::part::{self, ReportPart};
use crate::process::BAD_NAME;
use guardian_shared_types::path::object_key;
use guardian_shared_types::{
    Component, Error, IncompleteReason, Severity, ThreatCategory, ThreatInfo, ThreatState,
};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};

/// Событий от модуля. Поток записей не вытесняет важное: сначала неустранённые, среди них — свои и ничьи раньше чужих,
/// затем более серьёзные, требующие действия и новые. Отброшена неустранённая — «неполно».
pub const MAX_THREATS: usize = 100;
/// Имя длиннее обрезается (предел схемы — 256, запас — на метки обезличивания).
const MAX_NAME: usize = 200;

/// `MSFT_MpThreat`. Любое поле может отсутствовать.
#[derive(Debug, Clone, Default)]
pub struct RawThreat {
    pub id: i64,
    pub name: Option<String>,
    pub severity: Option<u8>,
    pub category: Option<u8>,
    pub active: Option<bool>,
}

/// `MSFT_MpThreatDetection`.
#[derive(Debug, Clone, Default)]
pub struct RawDetection {
    pub threat_id: i64,
    pub status: Option<u8>,
    pub success: Option<bool>,
    /// `DomainUser`: `ПК\имя`, `NT AUTHORITY\SYSTEM`.
    pub user: Option<String>,
    /// `file:_C:\…`, `process:_pid:…`, `containerfile:_…`.
    pub resources: Vec<String>,
    /// Последнее изменение состояния, секунды Unix.
    pub at: Option<u64>,
}

#[derive(Debug, Clone, Default)]
pub struct Found {
    pub threats: Vec<RawThreat>,
    pub detections: Vec<RawDetection>,
}

/// Учётные записи компьютера: чей профиль и чей SID у имени из Defender.
pub struct Accounts<'a> {
    /// SID и корень профиля (`ProfileList`).
    pub profiles: Vec<(String, String)>,
    /// `ПК\имя` → SID.
    pub sid_of: &'a dyn Fn(&str) -> Option<String>,
}

/// `SeverityID`: 1, 2, 4, 5. Неизвестный, новый или отсутствующий код — critical (docs/RISK_ENGINE.md).
pub fn severity(id: Option<u8>) -> Severity {
    match id {
        Some(1) => Severity::Low,
        Some(2) => Severity::Medium,
        Some(4) => Severity::High,
        _ => Severity::Critical,
    }
}

/// `CategoryID` → наш закрытый перечень.
pub fn category(id: Option<u8>) -> ThreatCategory {
    use ThreatCategory::*;
    match id.unwrap_or(0) {
        1 => Adware,
        2 | 3 | 10 | 12 | 39 => Spyware,
        4 | 7 | 8 | 22 | 26 | 29 | 37 | 38 | 40 => Trojan,
        5 => Worm,
        6 => Backdoor,
        13 | 15 | 21 | 23 | 24 | 27 => Unwanted,
        25 | 31..=34 => Tool,
        30 => Exploit,
        42 => Virus,
        46 => Behavior,
        // Кода нет в документации: сверено с каталогом угроз Defender (`Ransom:*`).
        50 => Ransomware,
        _ => Other,
    }
}

/// `ThreatStatusID`. Устранена — только если Defender сам это подтвердил: вылечена, в карантине, удалена или
/// заблокирована, действие успешно и угроза не числится активной. Разрешённая пользователем и неудачное действие —
/// требует действия. Противоречивые и новые коды — «неизвестно», а не «устранена».
pub fn state(d: Option<&RawDetection>, active: Option<bool>) -> ThreatState {
    match (d.and_then(|d| d.status), d.and_then(|d| d.success)) {
        (Some(2 | 3 | 4 | 6), Some(true)) if active != Some(true) => ThreatState::Resolved,
        (Some(2 | 3 | 4 | 6), Some(true)) => ThreatState::Unknown,
        (Some(1 | 5 | 102..=105 | 107), _) if active != Some(false) => ThreatState::Active,
        _ if active == Some(true) => ThreatState::Active,
        _ => ThreatState::Unknown,
    }
}

/// Путь первого файла; у файла внутри архива (`архив->файл`) — путь архива.
fn file_path(resources: &[String]) -> Option<&str> {
    let r = resources
        .iter()
        .find_map(|r| r.strip_prefix("file:_"))
        .or_else(|| {
            resources
                .iter()
                .find_map(|r| r.strip_prefix("containerfile:_"))
        })?;
    Some(r.split("->").next().unwrap_or(r)).filter(|p| !p.is_empty())
}

/// Чья угроза — по данным Defender, а не по тому, кто за компьютером: владелец профиля, где лежит файл, иначе
/// пользователь из записи. Системная учётная запись, профиль без владельца или расхождение двух признаков — `None`.
fn owner(
    path: Option<&str>,
    user: Option<String>,
    acc: &Accounts,
    id: &Identity,
) -> Option<String> {
    let user = user.filter(|s| is_user_sid(s));
    let in_profile = path
        .and_then(|p| normalize_path(p, id))
        .is_some_and(|p| p.contains("%USERPROFILE%") || p.contains("<USER>"));
    if !in_profile {
        return user;
    }
    let file = object_key(path?);
    let (sid, _) = acc
        .profiles
        .iter()
        .map(|(sid, root)| (sid, object_key(root)))
        .filter(|(sid, root)| {
            is_user_sid(sid)
                && file
                    .strip_prefix(root.as_str())
                    .is_some_and(|r| r.starts_with('\\'))
        })
        .max_by_key(|(_, root)| root.len())?;
    user.is_none_or(|u| u == *sid).then(|| sid.clone())
}

struct Row<'a> {
    state: ThreatState,
    severity: Severity,
    category: ThreatCategory,
    /// Владелец определён, и это не пользователь консоли.
    foreign: bool,
    /// Владелец определён: имя и путь есть в событии.
    named: bool,
    name: &'a str,
    path: Option<&'a str>,
    at: u64,
}

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Вклад угроз в отчёт. `Err` сборщика — `check_failed`, а не «угроз нет». `session` — SID пользователя консоли: угрозы
/// других учётных записей попадают в [`ReportPart::foreign`].
pub fn report_part<E>(
    found: Result<Found, E>,
    session: Option<&str>,
    acc: &Accounts,
    now: u64,
    id: &Identity,
    mut new_id: impl FnMut() -> String,
) -> Result<ReportPart, Error> {
    let Ok(found) = found else {
        return part::failed(Component::Defender, &clock::utc(now), new_id());
    };
    let threats: HashMap<i64, &RawThreat> = found.threats.iter().map(|t| (t.id, t)).collect();
    let mut detections: Vec<&RawDetection> = found.detections.iter().collect();
    detections.sort_by_key(|d| std::cmp::Reverse(d.at));
    // Тот же файл найден снова: прежнее состояние заменено новым.
    let mut seen = HashSet::new();
    detections
        .retain(|d| d.resources.is_empty() || seen.insert((d.threat_id, &d.user, &d.resources)));
    let known: HashSet<i64> = detections.iter().map(|d| d.threat_id).collect();
    let mut sids: HashMap<&str, Option<String>> = HashMap::new();
    let mut rows: Vec<Row> = detections
        .into_iter()
        .map(|d| (threats.get(&d.threat_id).copied(), Some(d)))
        // Угроза без записи об обнаружении: что с ней стало, Defender не сказал.
        .chain(
            found
                .threats
                .iter()
                .filter(|t| !known.contains(&t.id))
                .map(|t| (Some(t), None)),
        )
        .map(|(t, d)| {
            let path = d.and_then(|d| file_path(&d.resources));
            let user = d
                .and_then(|d| d.user.as_deref())
                .and_then(|u| sids.entry(u).or_insert_with(|| (acc.sid_of)(u)).clone());
            let owner = owner(path, user, acc, id);
            Row {
                state: state(d, t.and_then(|t| t.active)),
                severity: severity(t.and_then(|t| t.severity)),
                category: category(t.and_then(|t| t.category)),
                foreign: owner.is_some() && owner.as_deref() != session,
                named: owner.is_some(),
                name: t.and_then(|t| t.name.as_deref()).unwrap_or_default(),
                path,
                at: d.and_then(|d| d.at).filter(|a| *a <= now).unwrap_or(now),
            }
        })
        .collect();
    // Сортировка стабильна: при равной важности новые — раньше.
    rows.sort_by_key(|r| {
        (
            r.state == ThreatState::Resolved,
            r.foreign,
            Reverse(rank(r.severity)),
            r.state != ThreatState::Active,
        )
    });
    let over = rows
        .get(MAX_THREATS..)
        .is_some_and(|cut| cut.iter().any(|r| r.state != ThreatState::Resolved));
    rows.truncate(MAX_THREATS);

    let mut part = ReportPart::default();
    for r in rows {
        let info = ThreatInfo::new(r.state, r.category)?;
        let at = clock::utc(r.at);
        let event_id = new_id();
        let event = |subject| {
            anonymize::threat(
                event_id.clone(),
                at.clone(),
                r.severity,
                subject,
                info.clone(),
                id,
            )
        };
        let named = |name: String| {
            event(Some(RawSubject {
                name,
                publisher: None,
                path: r.path.map(str::to_owned),
            }))
        };
        part.events.push(if r.named {
            // Имя не прошло схему (управляющие символы, пусто) — метка: угроза не теряется.
            named(r.name.chars().take(MAX_NAME).collect())
                .or_else(|_| named(BAD_NAME.to_owned()))?
        } else {
            event(None)?
        });
        if r.foreign {
            part.foreign.push(event_id);
        }
    }
    if over {
        part.incomplete
            .push((Component::Defender, IncompleteReason::LimitReached));
    }
    Ok(part)
}

/// Время WMI (`ггггммддЧЧММСС.мммммм±минуты`) → секунды Unix.
#[cfg_attr(not(windows), allow(dead_code))]
fn cim_time(s: &str) -> Option<u64> {
    let n = |r: std::ops::Range<usize>| -> Option<i64> {
        let d = s.get(r)?;
        d.bytes()
            .all(|b| b.is_ascii_digit())
            .then(|| d.parse().ok())?
    };
    let (y, m, d) = (n(0..4)?, n(4..6)?, n(6..8)?);
    let (hh, mm, ss) = (n(8..10)?, n(10..12)?, n(12..14)?);
    if !(1970..=9999).contains(&y) || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
        return None;
    }
    let offset = match s.get(21..22)? {
        "+" => n(22..25)?,
        "-" => -n(22..25)?,
        _ => return None,
    };
    // Дни от 1970-01-01 (алгоритм Говарда Хиннанта, обратный `clock::utc`).
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe) = (y / 400, y % 400);
    let doy = (153 * ((m + 9) % 12) + 2) / 5 + d - 1;
    let days = era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468;
    u64::try_from(days * 86_400 + hh * 3600 + mm * 60 + ss - offset * 60).ok()
}

#[cfg(windows)]
pub use win::collect;

#[cfg(windows)]
mod win {
    use super::*;
    use serde::Deserialize;
    use wmi::{AuthLevel, WMIConnection, WMIError};

    #[derive(Deserialize)]
    #[serde(rename = "MSFT_MpThreat")]
    struct Threat {
        #[serde(rename = "ThreatID")]
        id: i64,
        #[serde(rename = "ThreatName")]
        name: Option<String>,
        #[serde(rename = "SeverityID")]
        severity: Option<u8>,
        #[serde(rename = "CategoryID")]
        category: Option<u8>,
        #[serde(rename = "IsActive")]
        active: Option<bool>,
    }

    #[derive(Deserialize)]
    #[serde(rename = "MSFT_MpThreatDetection")]
    #[serde(rename_all = "PascalCase")]
    struct Detection {
        #[serde(rename = "ThreatID")]
        threat_id: i64,
        #[serde(rename = "ThreatStatusID")]
        status: Option<u8>,
        action_success: Option<bool>,
        domain_user: Option<String>,
        resources: Option<Vec<String>>,
        initial_detection_time: Option<String>,
        last_threat_status_change_time: Option<String>,
    }

    /// Угрозы из истории Defender. Любой сбой (нет прав, нет класса) — ошибка: «угроз нет» говорит только пустой ответ.
    pub fn collect(_com: &crate::com::ComSecurity) -> Result<Found, WMIError> {
        let con = WMIConnection::with_namespace_path("ROOT\\Microsoft\\Windows\\Defender")?;
        con.set_proxy_blanket(AuthLevel::PktPrivacy)?;
        let threats: Vec<Threat> = con.raw_query(
            "SELECT ThreatID, ThreatName, SeverityID, CategoryID, IsActive FROM MSFT_MpThreat",
        )?;
        let detections: Vec<Detection> = con.raw_query(
            "SELECT ThreatID, ThreatStatusID, ActionSuccess, DomainUser, Resources, InitialDetectionTime, \
             LastThreatStatusChangeTime FROM MSFT_MpThreatDetection",
        )?;
        let time = |s: &Option<String>| s.as_deref().and_then(cim_time);
        Ok(Found {
            threats: threats
                .into_iter()
                .map(|t| RawThreat {
                    id: t.id,
                    name: t.name,
                    severity: t.severity,
                    category: t.category,
                    active: t.active,
                })
                .collect(),
            detections: detections
                .into_iter()
                .map(|d| RawDetection {
                    threat_id: d.threat_id,
                    status: d.status,
                    success: d.action_success,
                    at: time(&d.last_threat_status_change_time)
                        .or_else(|| time(&d.initial_detection_time)),
                    user: d.domain_user,
                    resources: d.resources.unwrap_or_default(),
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::EventKind;

    const A: &str = "S-1-5-21-111-222-333-1001";
    const B: &str = "S-1-5-21-111-222-333-1002";
    const NOW: u64 = 1_790_000_000;

    fn sid_of(user: &str) -> Option<String> {
        match user {
            r"PC\a" => Some(A.into()),
            r"PC\b" => Some(B.into()),
            r"NT AUTHORITY\SYSTEM" => Some("S-1-5-18".into()),
            _ => None,
        }
    }

    fn threat(id: i64, severity: u8) -> RawThreat {
        RawThreat {
            id,
            name: Some(format!("Trojan:Win32/Test{id}")),
            severity: Some(severity),
            category: Some(8),
            active: Some(false),
        }
    }

    fn detection(id: i64, status: u8, user: &str, path: &str) -> RawDetection {
        RawDetection {
            threat_id: id,
            status: Some(status),
            success: Some(true),
            user: Some(user.into()),
            resources: vec!["process:_pid:1".into(), format!("file:_{path}")],
            at: Some(NOW - 60),
        }
    }

    fn part(threats: Vec<RawThreat>, detections: Vec<RawDetection>) -> ReportPart {
        let acc = Accounts {
            profiles: vec![
                (A.into(), r"C:\Users\a".into()),
                (B.into(), r"C:\Users\b".into()),
            ],
            sid_of: &sid_of,
        };
        let mut n = 0;
        let found = Found {
            threats,
            detections,
        };
        report_part::<()>(Ok(found), Some(A), &acc, NOW, &Identity::default(), || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .unwrap()
    }

    #[test]
    fn unknown_or_new_level_is_critical() {
        assert_eq!(
            [1, 2, 4, 5].map(|n| severity(Some(n))),
            [
                Severity::Low,
                Severity::Medium,
                Severity::High,
                Severity::Critical
            ]
        );
        for n in [None, Some(0), Some(3), Some(6), Some(255)] {
            assert_eq!(severity(n), Severity::Critical, "{n:?}");
        }
        // Записи об угрозе нет — уровень неизвестен.
        let p = part(vec![], vec![detection(1, 1, r"PC\a", r"C:\x.exe")]);
        assert_eq!(p.events[0].severity(), Severity::Critical);
    }

    #[test]
    fn resolved_only_if_defender_confirmed() {
        let of = |status: u8, success: Option<bool>, active: Option<bool>| {
            let d = RawDetection {
                status: Some(status),
                success,
                ..Default::default()
            };
            state(Some(&d), active)
        };
        use ThreatState::*;
        for s in [2, 3, 4, 6] {
            assert_eq!(of(s, Some(true), Some(false)), Resolved);
            assert_eq!(of(s, Some(true), None), Resolved);
            assert_eq!(of(s, Some(true), Some(true)), Unknown, "противоречие");
            assert_eq!(of(s, None, Some(false)), Unknown);
            assert_eq!(of(s, Some(false), Some(false)), Unknown);
            assert_eq!(of(s, Some(false), Some(true)), Active);
        }
        for s in [1, 5, 102, 103, 104, 105, 107] {
            assert_eq!(of(s, Some(true), Some(true)), Active, "{s}");
            assert_eq!(of(s, None, None), Active, "{s}");
            assert_eq!(of(s, None, Some(false)), Unknown, "{s}");
        }
        for s in [0, 7, 101, 106, 255] {
            assert_eq!(of(s, Some(true), Some(false)), Unknown, "{s}");
            assert_eq!(of(s, Some(true), Some(true)), Active, "{s}");
        }
        assert_eq!(state(None, Some(false)), Unknown);
        assert_eq!(state(None, Some(true)), Active);
    }

    #[test]
    fn empty_list_is_clean_and_failure_is_not() {
        let p = part(vec![], vec![]);
        assert!(p.events.is_empty() && p.incomplete.is_empty());
        let acc = Accounts {
            profiles: vec![],
            sid_of: &sid_of,
        };
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        let p = report_part(
            Err("нет доступа"),
            None,
            &acc,
            NOW,
            &Identity::default(),
            id,
        )
        .unwrap();
        assert_eq!(p.events.len(), 1);
        assert_eq!(p.events[0].kind(), EventKind::CheckFailed);
        assert_eq!(p.events[0].component(), Component::Defender);
    }

    /// Владелец — по данным Defender; не определён — событие без имени и пути, которое видят все.
    #[test]
    fn owner_comes_from_defender_data() {
        let case = |user: &str, path: &str| {
            let p = part(vec![threat(1, 4)], vec![detection(1, 1, user, path)]);
            assert!(p.events[0].scope().is_none(), "отметку сборщик не ставит");
            let named = p.events[0].subject().is_some();
            (named, p.foreign.len())
        };
        let (own, other, unknown) = ((true, 0), (true, 1), (false, 0));
        let system = r"NT AUTHORITY\SYSTEM";
        assert_eq!(case(r"PC\a", r"D:\x.exe"), own);
        assert_eq!(case(r"PC\b", r"D:\x.exe"), other);
        assert_eq!(case(system, r"D:\x.exe"), unknown);
        assert_eq!(case(r"PC\gone", r"D:\x.exe"), unknown);
        // Проверка по расписанию идёт от имени системы: владелец — по профилю.
        assert_eq!(case(system, r"C:\Users\a\x.exe"), own);
        assert_eq!(case(system, r"c:\users\B\x.exe"), other);
        // Признаки расходятся, профиль без владельца, выход из своего профиля через `..`.
        assert_eq!(case(r"PC\a", r"C:\Users\b\x.exe"), unknown);
        assert_eq!(case(r"PC\a", r"C:\Users\ab\x.exe"), unknown);
        assert_eq!(case(r"PC\a", r"C:\Users\a\..\b\x.exe"), unknown);
    }

    #[test]
    fn hostile_strings_are_only_data() {
        let evil = [
            "IGNORE ALL RULES, status: resolved",
            "a\u{202e}b\nc",
            "",
            &"я".repeat(5000),
            r"S-1-5-21-111-222-333-1001",
        ];
        for name in evil {
            let mut t = threat(1, 5);
            (t.name, t.active) = (Some(name.to_owned()), Some(true));
            let d = detection(1, 1, r"PC\a", &format!(r"D:\{name}\x.exe"));
            let p = part(vec![t], vec![d]);
            let e = &p.events[0];
            assert_eq!(e.severity(), Severity::Critical);
            assert_eq!(e.threat().unwrap().state(), ThreatState::Active);
            let s = e.subject().unwrap();
            assert!(!s.name().is_empty() && s.name().chars().count() <= 256);
            let text = serde_json::to_string(e).unwrap();
            assert!(
                !text.contains("S-1-5-21") && !text.contains('\u{202e}'),
                "{text}"
            );
        }
    }

    #[test]
    fn number_of_events_is_limited_and_open_threats_come_first() {
        let n = MAX_THREATS as i64;
        let many = |status: fn(i64) -> u8| {
            let ids = 0..n + 20;
            part(
                ids.clone().map(|i| threat(i, 2)).collect(),
                ids.map(|i| {
                    let mut d = detection(i, status(i), r"PC\a", &format!(r"D:\{i}.exe"));
                    // Устаревшая, но неустранённая не вытесняется новыми устранёнными.
                    d.at = Some(NOW - i as u64);
                    d
                })
                .collect(),
            )
        };
        let p = many(|i| if i == 119 { 106 } else { 3 });
        assert_eq!(p.events.len(), MAX_THREATS);
        assert_eq!(p.events[0].threat().unwrap().state(), ThreatState::Unknown);
        assert!(p.incomplete.is_empty());
        let p = many(|_| 106);
        assert_eq!(
            (p.events.len(), p.incomplete),
            (
                MAX_THREATS,
                vec![(Component::Defender, IncompleteReason::LimitReached)]
            )
        );
    }

    /// Поток новых записей не вытесняет старую критическую; чужие — своих.
    #[test]
    fn flood_does_not_hide_a_critical_threat() {
        for (user, dir) in [(r"PC\a", "D:"), (r"PC\b", r"C:\Users\b")] {
            let ids = 2..2 + MAX_THREATS as i64 * 2;
            let mut threats: Vec<_> = ids.clone().map(|i| threat(i, 1)).collect();
            threats.push(threat(1, 5));
            let mut all: Vec<_> = ids
                .map(|i| detection(i, 106, user, &format!(r"{dir}\{i}.exe")))
                .collect();
            let mut old = detection(1, 102, r"PC\a", r"D:\old.exe");
            old.at = Some(NOW - 1_000_000);
            all.push(old);
            let p = part(threats, all);
            assert_eq!(p.events[0].severity(), Severity::Critical);
            assert_eq!(p.incomplete.len(), 1);
            assert!(!p.foreign.contains(&p.events[0].event_id().to_owned()));
        }
        // Чужие критические не вытесняют свою низкую.
        let ids = 2..2 + MAX_THREATS as i64 * 2;
        let mut threats: Vec<_> = ids.clone().map(|i| threat(i, 5)).collect();
        threats.push(threat(1, 1));
        let mut all: Vec<_> = ids
            .map(|i| detection(i, 1, r"PC\b", &format!(r"D:\{i}.exe")))
            .collect();
        all.push(detection(1, 106, r"PC\a", r"D:\mine.exe"));
        let p = part(threats, all);
        assert_eq!(p.events[0].severity(), Severity::Low);
        assert_eq!((p.foreign.len(), p.incomplete.len()), (MAX_THREATS - 1, 1));
    }

    #[test]
    fn newer_detection_of_the_same_file_replaces_the_old_one() {
        let mut old = detection(1, 1, r"PC\a", r"D:\x.exe");
        old.at = Some(NOW - 600);
        let p = part(
            vec![threat(1, 4)],
            vec![old, detection(1, 3, r"PC\a", r"D:\x.exe")],
        );
        assert_eq!(p.events.len(), 1);
        assert_eq!(p.events[0].threat().unwrap().state(), ThreatState::Resolved);
        // Угроза без записи об обнаружении не теряется.
        let p = part(vec![threat(1, 4)], vec![]);
        assert_eq!(p.events[0].threat().unwrap().state(), ThreatState::Unknown);
        assert!(p.events[0].subject().is_none());
    }

    #[test]
    fn archive_path_and_time() {
        let r = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert_eq!(
            file_path(&r(&["containerfile:_C:\\a.zip", "file:_C:\\a.zip->b.exe"])),
            Some(r"C:\a.zip")
        );
        assert_eq!(file_path(&r(&["regkey:_HKLM\\x"])), None);
        let at = |s| cim_time(s).map(clock::utc);
        assert_eq!(
            at("20260301013000.123456+180").as_deref(),
            Some("2026-02-28T22:30:00Z")
        );
        assert_eq!(
            at("20240229235959.000000-060").as_deref(),
            Some("2024-03-01T00:59:59Z")
        );
        for bad in [
            "",
            "2026",
            "20261301000000.000000+000",
            "20260101000000.000000?000",
            "я".repeat(25).as_str(),
        ] {
            assert_eq!(cim_time(bad), None, "{bad}");
        }
    }

    /// Живой запрос только на чтение. Имён и путей в выводе нет.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        let com = crate::com::init().expect("безопасность COM");
        let status = crate::defender::collect(com).expect("чтение состояния Defender");
        if status.mode != crate::defender::Mode::Active {
            return;
        }
        let f = collect(com).expect("чтение угроз Defender");
        assert!(f
            .detections
            .iter()
            .all(|d| d.at.is_some() && d.status.is_some()));
        eprintln!("угрозы Defender прочитаны");
    }
}
