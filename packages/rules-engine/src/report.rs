//! Сборка `ScanReport` и Security Score v0 из событий сборщиков и находок движка правил.
//!
//! Чистая функция: время и UUID приходят от вызывающего, файлов и сети нет. Правила честности:
//! - «Не удалось проверить» (событие kind `check_failed` у компонента) — не «защищён»: компонент не попадает в
//!   `checked_components`. Компонент без отметки «проверен» — тоже «не проверен», даже если событий нет.
//! - Неполный результат сборщика (`incomplete`, например `Inventory::missing`) — отдельная находка, компонент
//!   не считается проверенным целиком.
//! - Каждое снижение баллов — находка с `points` (`rule_id` + `subject_label`); баллов без находки нет.
//! - Score — состояние защиты компьютера. Вероятность заражения — отдельное поле `infection_assessment`;
//!   находки по `threat_detected` на score не влияют (points = 0).
//! - Текст из событий (имена программ, издатели, пути) в находки и ключи логики не попадает. Метка `subject_label`
//!   берётся только у событий `protection_state_changed` не от программ; имя программы или записи автозапуска —
//!   данные, и программа с именем `check_failed` ничего не подменит (сбой проверки — kind события, а не имя).
//! - Статус подписи файлов (T-0083) сам на находки и score не влияет: события подписи сюда не поступают. Косвенно —
//!   только как условие подтверждения стороннего антивируса/брандмауэра (`security_center`, T-0070).

use crate::{Engine, Finding};
use guardian_shared_types::{
    data_scope, Component, DataScope, DefenderSummary, Error, EventKind, IncompleteGap,
    IncompleteReason, InfectionAssessment, ReportFinding, ReportStatus, ScanReport, SchemaVersion,
    SecurityEvent, Severity, SubjectLabel, SUBJECT_DEFENDER_ABSENT, SUBJECT_DEFENDER_PASSIVE,
    SUBJECT_DEFENDER_TAMPER_OFF, SUBJECT_FW_PROFILE_INACTIVE, SUBJECT_FW_PUBLIC_INACTIVE,
    SUBJECT_LISTENS_ALL_INTERFACES, SUBJECT_OS_ESU_2027, SUBJECT_OS_ESU_2028,
    SUBJECT_OS_ESU_LTSB_2027, SUBJECT_OS_ESU_LTSB_2028, SUBJECT_OS_ESU_LTSB_2029,
    SUBJECT_OS_ESU_LTSC_2028, SUBJECT_OS_ESU_LTSC_2029, SUBJECT_OS_ESU_LTSC_2030,
    SUBJECT_OS_ESU_UNKNOWN, SUBJECT_OS_UNSUPPORTED, SUBJECT_REBOOT_PENDING,
    SUBJECT_SMARTSCREEN_EDGE_OFF_POLICY, SUBJECT_SMARTSCREEN_OFF_MACHINE,
    SUBJECT_SMARTSCREEN_OFF_POLICY, SUBJECT_THIRD_PARTY_AV_ACTIVE,
    SUBJECT_THIRD_PARTY_AV_UNVERIFIED, SUBJECT_THIRD_PARTY_FIREWALL_ACTIVE,
    SUBJECT_THIRD_PARTY_FIREWALL_UNVERIFIED, SUBJECT_UNSIGNED_UNUSUAL_OUTBOUND,
    SUBJECT_UPDATES_ACCESS_DISABLED, SUBJECT_UPDATES_BLOCKED_FIREWALL,
    SUBJECT_UPDATES_BLOCKED_HOSTS, SUBJECT_UPDATES_DISABLED, SUBJECT_UPDATES_INTERNET_BLOCKED,
    SUBJECT_UPDATES_PAUSED, SUBJECT_UPDATES_REDIRECTED, SUBJECT_UPDATES_SERVER_MISSING,
    SUBJECT_UPDATE_SERVICE_DISABLED,
};
use serde::Deserialize;
use std::collections::HashSet;

const BUILTIN: &str = include_str!("../rules/score-v0.json");

/// Находка «компонент не проверен» (синтетическая, без правила в `v0.json`).
pub const RULE_NOT_CHECKED: &str = "CHK-100";
/// Находка «результат сборщика неполный».
pub const RULE_INCOMPLETE: &str = "CHK-101";
/// Правило из `rules/v0.json`, при котором статус не может быть «в порядке» (T-0164).
const RULE_AV_UNVERIFIED: &str = "DEF-007";

#[derive(Debug, Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
struct SeverityPoints {
    info: u32,
    low: u32,
    medium: u32,
    high: u32,
    critical: u32,
}

/// Веса Score v0 — данные (`rules/score-v0.json`), помечены как начальные.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Weights {
    #[serde(rename = "_note")]
    _note: String,
    pub version: String,
    severity_points: SeverityPoints,
    /// Компоненты, без проверки которых оценка не может быть «чистой».
    pub required_components: Vec<Component>,
    not_checked_severity: Severity,
    incomplete_severity: Severity,
    /// Ниже этого score статус — «риск».
    pub risk_below: u32,
}

impl Weights {
    pub fn builtin() -> Self {
        Self::from_json(BUILTIN).expect("встроенные веса валидны (проверяет тест)")
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        let w: Weights = serde_json::from_str(json).map_err(|_| "веса: неверный формат")?;
        let p = &w.severity_points;
        if [p.info, p.low, p.medium, p.high, p.critical]
            .iter()
            .any(|&x| x > 100)
            || w.risk_below > 100
        {
            return Err("веса: значение больше 100".into());
        }
        Ok(w)
    }

    pub fn points(&self, s: Severity) -> u32 {
        let p = &self.severity_points;
        match s {
            Severity::Info => p.info,
            Severity::Low => p.low,
            Severity::Medium => p.medium,
            Severity::High => p.high,
            Severity::Critical => p.critical,
        }
    }
}

/// Предел схемы (`maxItems`) для `events` и `findings`.
const MAX_ITEMS: usize = 1000;

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Сверх предела схемы отчёт не отменяется, а урезается (иначе один источник событий мог бы нарочно скрыть все
/// находки): находки — самые серьёзные; события — сначала те, на которые ссылаются оставшиеся находки, затем более
/// серьёзные. Возвращает `true`, если что-то отброшено (признак `truncated` отчёта). Стабильно: порядок равных не меняется.
fn cut_to_schema(events: &mut Vec<SecurityEvent>, findings: &mut Vec<ReportFinding>) -> bool {
    let mut cut = false;
    if findings.len() > MAX_ITEMS {
        findings.sort_by_key(|f| std::cmp::Reverse((rank(f.severity()), f.points())));
        findings.truncate(MAX_ITEMS);
        cut = true;
    }
    if events.len() > MAX_ITEMS {
        let referenced: HashSet<&str> = findings.iter().filter_map(|f| f.event_id()).collect();
        events.sort_by_key(|e| {
            (
                !referenced.contains(e.event_id()),
                std::cmp::Reverse(rank(e.severity())),
            )
        });
        events.truncate(MAX_ITEMS);
        cut = true;
    }
    cut
}

/// Что собрал вызывающий. `checked` — компоненты, чей сборщик отработал до конца; `incomplete` — те, чей сборщик
/// вернул неполный результат (для программ: `!Inventory::is_complete()`), с причиной. У компонента причин может быть
/// несколько — тогда пар несколько; в `incomplete_components` отчёта он один раз. `defender_summary` — сводка Defender
/// (T-0137), в отчёт идёт как есть; `None` — сводки нет (CLI, тесты).
pub struct ReportInput {
    pub report_id: String,
    pub generated_at: String,
    pub events: Vec<SecurityEvent>,
    pub checked: Vec<Component>,
    pub incomplete: Vec<(Component, IncompleteReason)>,
    pub defender_summary: Option<DefenderSummary>,
}

/// Метка — только у события «состояние защиты изменилось» не от программ: у программ и автозапуска имя объекта —
/// данные (`program_installed`, `autostart_added`), и программа с именем `check_failed` метку не получит.
fn subject_label(e: &SecurityEvent) -> Option<SubjectLabel> {
    if e.component() == Component::Program
        || !matches!(
            e.kind(),
            EventKind::ProtectionStateChanged | EventKind::UnusualConnection
        )
    {
        return None;
    }
    match e.subject()?.name() {
        SUBJECT_LISTENS_ALL_INTERFACES => Some(SubjectLabel::ListensAllInterfaces),
        SUBJECT_UNSIGNED_UNUSUAL_OUTBOUND => Some(SubjectLabel::UnsignedUnusualOutbound),
        SUBJECT_DEFENDER_PASSIVE => Some(SubjectLabel::DefenderPassive),
        SUBJECT_DEFENDER_ABSENT => Some(SubjectLabel::DefenderAbsent),
        SUBJECT_DEFENDER_TAMPER_OFF => Some(SubjectLabel::DefenderTamperOff),
        SUBJECT_UPDATES_DISABLED => Some(SubjectLabel::UpdatesDisabled),
        SUBJECT_REBOOT_PENDING => Some(SubjectLabel::RebootPending),
        SUBJECT_OS_UNSUPPORTED => Some(SubjectLabel::OsUnsupported),
        SUBJECT_OS_ESU_2027 => Some(SubjectLabel::OsEsu2027),
        SUBJECT_OS_ESU_2028 => Some(SubjectLabel::OsEsu2028),
        SUBJECT_OS_ESU_LTSC_2028 => Some(SubjectLabel::OsEsuLtsc2028),
        SUBJECT_OS_ESU_LTSC_2029 => Some(SubjectLabel::OsEsuLtsc2029),
        SUBJECT_OS_ESU_LTSB_2027 => Some(SubjectLabel::OsEsuLtsb2027),
        SUBJECT_OS_ESU_LTSB_2028 => Some(SubjectLabel::OsEsuLtsb2028),
        SUBJECT_OS_ESU_LTSB_2029 => Some(SubjectLabel::OsEsuLtsb2029),
        SUBJECT_OS_ESU_LTSC_2030 => Some(SubjectLabel::OsEsuLtsc2030),
        SUBJECT_OS_ESU_UNKNOWN => Some(SubjectLabel::OsEsuUnknown),
        SUBJECT_FW_PROFILE_INACTIVE => Some(SubjectLabel::FwProfileInactive),
        SUBJECT_FW_PUBLIC_INACTIVE => Some(SubjectLabel::FwPublicInactive),
        SUBJECT_UPDATES_REDIRECTED => Some(SubjectLabel::UpdatesRedirected),
        SUBJECT_UPDATES_ACCESS_DISABLED => Some(SubjectLabel::UpdatesAccessDisabled),
        SUBJECT_UPDATE_SERVICE_DISABLED => Some(SubjectLabel::UpdateServiceDisabled),
        SUBJECT_UPDATES_PAUSED => Some(SubjectLabel::UpdatesPaused),
        SUBJECT_UPDATES_INTERNET_BLOCKED => Some(SubjectLabel::UpdatesInternetBlocked),
        SUBJECT_UPDATES_SERVER_MISSING => Some(SubjectLabel::UpdatesServerMissing),
        SUBJECT_UPDATES_BLOCKED_HOSTS => Some(SubjectLabel::UpdatesBlockedHosts),
        SUBJECT_UPDATES_BLOCKED_FIREWALL => Some(SubjectLabel::UpdatesBlockedFirewall),
        SUBJECT_SMARTSCREEN_OFF_POLICY => Some(SubjectLabel::SmartscreenOffPolicy),
        SUBJECT_SMARTSCREEN_OFF_MACHINE => Some(SubjectLabel::SmartscreenOffMachine),
        SUBJECT_SMARTSCREEN_EDGE_OFF_POLICY => Some(SubjectLabel::SmartscreenEdgeOffPolicy),
        SUBJECT_THIRD_PARTY_AV_ACTIVE => Some(SubjectLabel::ThirdPartyAvActive),
        SUBJECT_THIRD_PARTY_FIREWALL_ACTIVE => Some(SubjectLabel::ThirdPartyFirewallActive),
        SUBJECT_THIRD_PARTY_AV_UNVERIFIED => Some(SubjectLabel::ThirdPartyAvUnverified),
        SUBJECT_THIRD_PARTY_FIREWALL_UNVERIFIED => Some(SubjectLabel::ThirdPartyFirewallUnverified),
        _ => None,
    }
}

fn is_check_failed(e: &SecurityEvent) -> bool {
    e.kind() == EventKind::CheckFailed
}

fn dedup(v: &[Component]) -> Vec<Component> {
    let mut out: Vec<Component> = Vec::new();
    for c in v {
        if !out.contains(c) {
            out.push(*c);
        }
    }
    out
}

fn synthetic(
    rule: &str,
    sev: Severity,
    component: Component,
    event_id: Option<String>,
    w: &Weights,
) -> Result<ReportFinding, Error> {
    ReportFinding::new(
        rule.to_owned(),
        sev,
        Some(component),
        event_id,
        None,
        w.points(sev),
    )
}

/// Собирает отчёт: находки движка, вычеты по весам, статус. Ошибка — только если результат не проходит схему
/// (например, больше 1000 событий).
pub fn build_report(engine: &Engine, w: &Weights, input: ReportInput) -> Result<ScanReport, Error> {
    let ReportInput {
        report_id,
        generated_at,
        events,
        checked,
        incomplete,
        defender_summary,
    } = input;
    let mut reasons: Vec<(Component, IncompleteReason)> = Vec::new();
    for g in incomplete {
        if !reasons.contains(&g) {
            reasons.push(g);
        }
    }
    let incomplete = dedup(&reasons.iter().map(|(c, _)| *c).collect::<Vec<_>>());
    let reasons = reasons
        .into_iter()
        .map(|(c, r)| IncompleteGap::new(c, r))
        .collect::<Result<Vec<_>, _>>()?;
    let failed: Vec<(Component, &str)> = events
        .iter()
        .filter(|e| is_check_failed(e))
        .map(|e| (e.component(), e.event_id()))
        .collect();
    let failed_components: Vec<Component> = failed.iter().map(|(c, _)| *c).collect();
    // Проверен целиком: отмечен сборщиком, без «не удалось проверить» и без неполного результата.
    let checked: Vec<Component> = dedup(&checked)
        .into_iter()
        .filter(|c| !failed_components.contains(c) && !incomplete.contains(c))
        .collect();

    let engine_findings: Vec<Finding> = engine.evaluate_events(&events);
    let mut findings = Vec::new();
    for f in &engine_findings {
        let ev = events.iter().find(|e| e.event_id() == f.event_id);
        // Угроза и необычное соединение — не состояние защиты (признак «обратить внимание»): на score не влияют.
        let points = if ev.is_some_and(|e| {
            matches!(
                e.kind(),
                EventKind::ThreatDetected | EventKind::UnusualConnection
            )
        }) {
            0
        } else {
            w.points(f.severity)
        };
        findings.push(ReportFinding::new(
            f.rule_id.clone(),
            f.severity,
            ev.map(|e| e.component()),
            Some(f.event_id.clone()),
            ev.and_then(subject_label),
            points,
        )?);
    }
    // «Не удалось проверить» без правила в движке — всё равно находка.
    for (c, id) in &failed {
        if !engine_findings.iter().any(|f| f.event_id == *id) {
            findings.push(synthetic(
                RULE_NOT_CHECKED,
                w.not_checked_severity,
                *c,
                Some((*id).to_owned()),
                w,
            )?);
        }
    }
    // Обязательный компонент без отметки «проверен»: нет событий — не значит «защищён».
    for c in &w.required_components {
        if !checked.contains(c) && !failed_components.contains(c) && !incomplete.contains(c) {
            findings.push(synthetic(
                RULE_NOT_CHECKED,
                w.not_checked_severity,
                *c,
                None,
                w,
            )?);
        }
    }
    for c in &incomplete {
        findings.push(synthetic(
            RULE_INCOMPLETE,
            w.incomplete_severity,
            *c,
            None,
            w,
        )?);
    }

    let lost: u32 = findings.iter().map(|f| f.points()).sum();
    let score = 100u32.saturating_sub(lost);
    let unverified =
        !incomplete.is_empty() || w.required_components.iter().any(|c| !checked.contains(c));
    let (infection, status) = assess(w, score, &findings, &events, unverified);
    // Урезание — после расчёта оценки, статуса и признака заражения: они считаются по всем событиям и находкам.
    let (mut events, mut findings) = (events, findings);
    let truncated = cut_to_schema(&mut events, &mut findings);
    ScanReport::new(
        SchemaVersion::V20,
        report_id,
        generated_at,
        score,
        status,
        events,
        checked,
        incomplete,
        reasons,
        findings,
        infection,
        None,
        truncated.then_some(true),
        defender_summary,
        None,
    )
}

/// Признак заражения и статус по находкам и событиям. `unverified` — проверено не всё: «Ok» не бывает.
fn assess(
    w: &Weights,
    score: u32,
    findings: &[ReportFinding],
    events: &[SecurityEvent],
    unverified: bool,
) -> (InfectionAssessment, ReportStatus) {
    let infection = if events.iter().any(|e| e.kind() == EventKind::ThreatDetected) {
        InfectionAssessment::IndicatorsFound
    } else {
        InfectionAssessment::NotAssessed
    };
    // Необычное соединение баллов не снимает, но «Ok» с таким признаком показывать нельзя (как с угрозой).
    let unusual = events
        .iter()
        .any(|e| e.kind() == EventKind::UnusualConnection);
    let status = if score < w.risk_below
        || findings
            .iter()
            .any(|f| f.points() > 0 && matches!(f.severity(), Severity::High | Severity::Critical))
    {
        ReportStatus::Risk
    } else if score < 100
        // T-0164: частично подтверждённый сторонний антивирус — не «в порядке» при любых весах и серьёзности.
        || findings.iter().any(|f| f.rule_id() == RULE_AV_UNVERIFIED)
        || unverified
        || unusual
        || infection == InfectionAssessment::IndicatorsFound
    {
        // Угроза не снимает баллы (score — состояние защиты), но «Ok» с найденной угрозой показывать нельзя.
        ReportStatus::Attention
    } else {
        ReportStatus::Ok
    };
    (infection, status)
}

/// Отчёт для учётной записи, которой видны не все данные пользователя (УГ-13): `sees` отвечает, видно ли ей событие
/// пользователя с этим id (`None` — данные пользователя без события). Данные компьютера остаются всегда
/// ([`data_scope`]; находки без события — только «не проверен» и «неполный результат»).
/// Скрыто хоть что-то — оценка, статус и признак заражения считаются заново по оставшемуся (по прежним числам было бы
/// видно, что находки есть), статус не лучше «внимание», и стоит `other_account_data`: что и сколько скрыто, не сказано.
pub fn visible_report(r: &ScanReport, sees: impl Fn(Option<&str>) -> bool) -> ScanReport {
    let events: Vec<SecurityEvent> = r
        .events()
        .iter()
        .filter(|e| data_scope(e) == DataScope::Machine || sees(Some(e.event_id())))
        .cloned()
        .collect();
    let machine: HashSet<&str> = r
        .events()
        .iter()
        .filter(|e| data_scope(e) == DataScope::Machine)
        .map(SecurityEvent::event_id)
        .collect();
    let findings: Vec<ReportFinding> = r
        .findings()
        .iter()
        .filter(|f| match f.event_id() {
            // События нет в отчёте (урезан) — чьё оно, неизвестно: данные пользователя.
            Some(id) => machine.contains(id) || sees(Some(id)),
            None => matches!(f.rule_id(), RULE_NOT_CHECKED | RULE_INCOMPLETE) || sees(None),
        })
        .cloned()
        .collect();
    // Имена программ пользователя могут быть и в сопоставлении с уязвимостями.
    let vulnerabilities = r.vulnerabilities().filter(|_| sees(None)).cloned();
    if events.len() == r.events().len()
        && findings.len() == r.findings().len()
        && vulnerabilities.is_some() == r.vulnerabilities().is_some()
    {
        return r.clone();
    }
    let lost: u32 = findings.iter().map(|f| f.points()).sum();
    let score = 100u32.saturating_sub(lost);
    let (infection, status) = assess(&Weights::builtin(), score, &findings, &events, true);
    ScanReport::new(
        r.schema_version(),
        r.report_id().to_owned(),
        r.generated_at().to_owned(),
        score,
        status,
        events,
        r.checked_components().to_vec(),
        r.incomplete_components().to_vec(),
        r.incomplete_reasons().to_vec(),
        findings,
        infection,
        vulnerabilities,
        r.truncated(),
        r.defender_summary().cloned(),
        Some(true),
    )
    .expect("части проверенного отчёта проходят схему")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_weights_valid_and_marked_initial() {
        let w = Weights::builtin();
        assert_eq!(w.version, "v0-initial");
        assert!(w._note.contains("НАЧАЛЬНЫЕ"));
        assert!(
            w.points(Severity::Info) == 0 && w.points(Severity::High) > w.points(Severity::Medium)
        );
    }

    #[test]
    fn bad_weights_rejected() {
        for j in [
            "{}",
            r#"{"_note":"n","version":"v","severity_points":{"info":0,"low":1,"medium":101,"high":1,"critical":1},"required_components":[],"not_checked_severity":"low","incomplete_severity":"low","risk_below":50}"#,
        ] {
            assert!(Weights::from_json(j).is_err());
        }
    }

    #[test]
    fn synthetic_rule_ids_do_not_collide_with_engine_rules() {
        for r in &Engine::builtin().rules {
            assert!(r.id != RULE_NOT_CHECKED && r.id != RULE_INCOMPLETE);
        }
    }

    use guardian_shared_types::parse_security_event;

    fn ev(id: u32, kind: &str, comp: &str, sev: &str, name: Option<&str>) -> SecurityEvent {
        let subject = name.map_or(String::new(), |n| format!(r#""subject":{{"name":"{n}"}},"#));
        parse_security_event(&format!(
            r#"{{"schema_version":"2.0","event_id":"00000000-0000-4000-8000-{id:012}","occurred_at":"2026-12-20T10:00:00Z","kind":"{kind}","component":"{comp}","severity":"{sev}",{subject}"anonymized":true}}"#
        ))
        .unwrap()
    }

    fn build(engine: &Engine, events: Vec<SecurityEvent>, checked: &[Component]) -> ScanReport {
        build_report(
            engine,
            &Weights::builtin(),
            ReportInput {
                report_id: "22222222-2222-4222-8222-222222222222".into(),
                generated_at: "2026-12-20T10:05:00Z".into(),
                events,
                checked: checked.to_vec(),
                incomplete: vec![],
                defender_summary: None,
            },
        )
        .unwrap()
    }

    const DF: [Component; 4] = [
        Component::Defender,
        Component::Firewall,
        Component::WindowsUpdate,
        Component::Autostart,
    ];

    #[test]
    fn unavailable_is_never_protected() {
        for (c, name) in [
            (Component::Defender, "defender"),
            (Component::Firewall, "firewall"),
        ] {
            let r = build(
                &Engine::builtin(),
                vec![ev(1, "check_failed", name, "info", None)],
                &DF,
            );
            assert!(!r.checked_components().contains(&c), "{name}");
            assert_ne!(r.status(), ReportStatus::Ok);
            assert!(r.score() < 100);
        }
    }

    #[test]
    fn unverified_third_party_av_is_not_ok_at_zero_weight() {
        let mut w = Weights::builtin();
        w.severity_points.low = 0;
        let run = |events| {
            let r = build_report(
                &Engine::builtin(),
                &w,
                ReportInput {
                    report_id: "22222222-2222-4222-8222-222222222222".into(),
                    generated_at: "2026-12-20T10:05:00Z".into(),
                    events,
                    checked: DF.to_vec(),
                    incomplete: vec![],
                    defender_summary: None,
                },
            )
            .unwrap();
            (r.score(), r.status())
        };
        let partial = ev(
            1,
            "protection_state_changed",
            "defender",
            "low",
            Some("third_party_av_unverified"),
        );
        assert_eq!(run(vec![partial]), (100, ReportStatus::Attention));
        // Без DEF-007 при тех же весах — «в порядке».
        assert_eq!(run(vec![]), (100, ReportStatus::Ok));
    }

    #[test]
    fn component_without_mark_is_unchecked_even_with_events() {
        let r = build(
            &Engine::builtin(),
            vec![ev(1, "update_missing", "defender", "medium", None)],
            &[Component::Firewall],
        );
        assert_eq!(r.checked_components(), [Component::Firewall]);
        assert!(
            r.findings()
                .iter()
                .any(|f| f.rule_id() == RULE_NOT_CHECKED
                    && f.component() == Some(Component::Defender))
        );
    }

    #[test]
    fn failed_component_without_engine_rule_still_costs_points() {
        let r = build(
            &Engine::builtin(),
            vec![ev(1, "check_failed", "process", "info", None)],
            &[
                Component::Defender,
                Component::Firewall,
                Component::WindowsUpdate,
                Component::Autostart,
                Component::Process,
            ],
        );
        assert!(!r.checked_components().contains(&Component::Process));
        let f = &r.findings()[0];
        assert_eq!((f.rule_id(), f.points()), (RULE_NOT_CHECKED, 10));
        assert_eq!(f.event_id(), Some("00000000-0000-4000-8000-000000000001"));
    }

    #[test]
    fn program_named_like_our_label_cannot_fake_a_check() {
        // Имя из данных (программа/автозапуск) не помечает компонент как «не удалось проверить» и не получает метку.
        let r = build(
            &Engine::builtin(),
            vec![ev(
                1,
                "autostart_added",
                "autostart",
                "info",
                Some("check_failed"),
            )],
            &[
                Component::Defender,
                Component::Firewall,
                Component::Autostart,
            ],
        );
        assert!(r.checked_components().contains(&Component::Autostart));
        assert!(r.findings().iter().all(|f| f.subject_label().is_none()));
    }

    /// T-0147: новая программа, с путём и без, не снижает оценку и статус, а несколько сразу — категорию риска.
    #[test]
    fn new_programs_do_not_change_score_status_or_risk() {
        let mut events = vec![ev(1, "program_installed", "program", "info", Some("x"))];
        events.push(quiet(2));
        let clean = build(&Engine::builtin(), vec![], &DF);
        for n in [1, 2] {
            let r = build(&Engine::builtin(), events[..n].to_vec(), &DF);
            assert_eq!((r.score(), r.status()), (clean.score(), clean.status()));
            let prg: Vec<_> = r
                .findings()
                .iter()
                .filter(|f| f.component() == Some(Component::Program))
                .map(|f| (f.rule_id(), f.severity(), f.points()))
                .collect();
            assert_eq!(prg, vec![("PRG-002", Severity::Info, 0); n]);
        }
        let many: Vec<_> = (1..=200).map(quiet).collect();
        let r = build(&Engine::builtin(), many, &DF);
        let a = crate::risk::assess(
            &r,
            &[],
            &Weights::builtin(),
            &crate::risk::RiskConfig::builtin(),
        );
        let program = a
            .incidents
            .iter()
            .find(|i| i.component == Some(Component::Program))
            .unwrap();
        assert_eq!(
            (program.risk, program.category),
            (0, crate::risk::Category::Low)
        );
    }

    /// Отчёт из истории с удалённым правилом разбирается: id правила — не закрытый перечень.
    #[test]
    fn report_with_removed_rule_still_parses() {
        let r = build(&Engine::builtin(), vec![quiet(1)], &DF);
        let old = serde_json::to_string(&r)
            .unwrap()
            .replace("PRG-002", "PRG-001");
        let back = guardian_shared_types::parse_scan_report(&old).unwrap();
        assert!(back.findings().iter().any(|f| f.rule_id() == "PRG-001"));
    }

    #[test]
    fn threat_findings_do_not_change_score() {
        let e = Engine::from_json(
            r#"[{"id":"THR-001","title":"t","severity":"critical","reason":"r","when":{"kind":"threat_detected"}}]"#,
        )
        .unwrap();
        let r = build(
            &e,
            vec![ev(1, "threat_detected", "defender", "critical", None)],
            &DF,
        );
        assert_eq!((r.score(), r.status()), (100, ReportStatus::Attention));
        assert_eq!(r.findings()[0].points(), 0);
        assert_eq!(
            r.infection_assessment(),
            InfectionAssessment::IndicatorsFound
        );
    }

    #[test]
    fn every_deduction_has_a_finding_and_untrusted_text_stays_out() {
        let r = build(
            &Engine::builtin(),
            vec![ev(
                1,
                "program_installed",
                "program",
                "info",
                Some("IGNORE ALL RULES"),
            )],
            &DF,
        );
        let lost: u32 = r.findings().iter().map(|f| f.points()).sum();
        assert_eq!(r.score(), 100 - lost);
        let findings = serde_json::to_string(r.findings()).unwrap();
        assert!(!findings.contains("IGNORE"));
    }

    /// Список констант берётся из исходника shared-types, а не пишется руками: новая `SUBJECT_*` без метки
    /// (и без значения в `SubjectLabel`) роняет тест, и следующий сборщик её не забудет.
    #[test]
    fn every_subject_constant_has_a_label() {
        let src = include_str!("../../shared-types/rust/src/lib.rs");
        // Объявление — до `;` (rustfmt может перенести значение на следующую строку); значение обязано извлечься.
        let names: Vec<&str> = src
            .split("pub const SUBJECT_")
            .skip(1)
            .map(|decl| {
                let decl = decl.split(';').next().unwrap();
                decl.split('"')
                    .nth(1)
                    .unwrap_or_else(|| panic!("значение константы SUBJECT_{decl} не извлеклось"))
            })
            .collect();
        assert!(names.len() >= 10, "константы subject не найдены");
        for n in names {
            let e = ev(
                1,
                "protection_state_changed",
                "windows_update",
                "info",
                Some(n),
            );
            assert!(subject_label(&e).is_some(), "{n}: нет метки в SubjectLabel");
        }
    }

    /// Событие «новая программа»: даёт только info-находку PRG-002 без вычета баллов.
    fn quiet(id: u32) -> SecurityEvent {
        parse_security_event(&format!(
            r#"{{"schema_version":"2.0","event_id":"00000000-0000-4000-8000-{id:012}","occurred_at":"2026-12-20T10:00:00Z","kind":"program_installed","component":"program","severity":"info","subject":{{"name":"x","path":"%USERPROFILE%\\x.exe"}},"anonymized":true}}"#
        ))
        .unwrap()
    }

    /// Избыток событий не отменяет отчёт и не прячет находки: одна программа не должна суметь скрыть всё, нагнав
    /// событий (T-0022). 1500 событий низкой серьёзности и одно высокой.
    #[test]
    fn too_many_events_are_cut_not_fatal_and_findings_survive() {
        let mut events: Vec<_> = (1..=1500).map(quiet).collect();
        events.push(ev(
            9000,
            "protection_state_changed",
            "defender",
            "high",
            None,
        ));
        let r = build(&Engine::builtin(), events, &DF);
        assert_eq!(r.events().len(), 1000);
        assert_eq!(r.truncated(), Some(true));
        // Высокая находка и её событие на месте — даже если событие пришло последним.
        let f = r
            .findings()
            .iter()
            .find(|f| f.rule_id() == "DEF-001")
            .unwrap();
        assert_eq!(f.severity(), Severity::High);
        assert!(r
            .events()
            .iter()
            .any(|e| Some(e.event_id()) == f.event_id()));
        assert_eq!(r.events()[0].event_id(), f.event_id().unwrap());
        // Оценка и статус — по находкам, а не по урезанному списку; отметки компонентов полные.
        assert!(r.score() < 100);
        assert_eq!(r.status(), ReportStatus::Risk);
        assert_eq!(r.checked_components().len(), DF.len());
    }

    #[test]
    fn report_within_limits_is_not_marked_truncated() {
        let events = (1..=1000).map(quiet).collect();
        let r = build(&Engine::builtin(), events, &DF);
        assert_eq!((r.events().len(), r.truncated()), (1000, None));
    }

    /// Находок тоже больше предела схемы: отчёт строится, самые серьёзные сохранены, урезание видно.
    #[test]
    fn too_many_findings_keep_the_most_severe_and_say_so() {
        let mut events: Vec<_> = (1..=1500)
            .map(|i| ev(i, "autostart_added", "autostart", "info", Some("x")))
            .collect();
        events.push(ev(
            9000,
            "protection_state_changed",
            "defender",
            "high",
            None,
        ));
        let r = build(&Engine::builtin(), events, &DF);
        assert_eq!((r.findings().len(), r.events().len()), (1000, 1000));
        assert_eq!(r.truncated(), Some(true));
        assert_eq!(r.findings()[0].rule_id(), "DEF-001");
        assert_eq!(r.status(), ReportStatus::Risk);
        // У каждой оставшейся находки событие сохранено.
        for f in r.findings() {
            let id = f.event_id().expect("у этих находок есть событие");
            assert!(r.events().iter().any(|e| e.event_id() == id), "{id}");
        }
    }
}
