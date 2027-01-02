//! Фикстуры состояния Windows Update → `RawUpdate::to_events` → встроенные правила → ожидаемые находки.
use guardian_agent::windows_update::{events_from_check, report_part, RawUpdate, Val};
use guardian_notify::{State, Toast};
use guardian_rules_engine::report::{build_report, ReportInput, Weights};
use guardian_rules_engine::Engine;
use guardian_shared_types::{Component, IncompleteReason, ReportStatus, ScanReport, Severity};

const NOW: &str = "2026-12-20T10:00:00Z";
/// 2026-12-20 в днях с 1970-01-01.
const TODAY: i64 = 20_807;

fn healthy() -> RawUpdate {
    RawUpdate {
        major: Some(10),
        build: Some(26200),
        edition: Some("Core".into()),
        ubr: Val::Set(6456),
        esu_year: Val::Unset,
        policy_no_auto_update: None,
        policy_au_options: None,
        policy_unknown: false,
        use_wu_server: Val::Unset,
        wu_server_set: Val::Unset,
        wu_status_server_set: Val::Unset,
        disable_wu_access: Val::Unset,
        uso_start: Val::Set(3),
        waas_medic_start: Val::Set(3),
        pause_end_day: Val::Unset,
        policy_pause_feature: Val::Unset,
        policy_pause_quality: Val::Unset,
        policy_pause_feature_start: Val::Unset,
        policy_pause_quality_start: Val::Unset,
        do_not_connect_internet: Val::Unset,
        bits_start: Val::Set(3),
        crypt_start: Val::Set(2),
        installer_start: Val::Set(3),
        mdm_pause_quality: Val::Unset,
        mdm_pause_feature: Val::Unset,
        hosts_blocks_updates: Val::Set(false),
        firewall_blocks_updates: Val::Set(false),
        service_start: Some(3),
        last_install_day: Some(TODAY - 3),
        reboot_pending: Some(false),
    }
}

fn ids(r: &RawUpdate) -> Vec<String> {
    let mut n = 0u32;
    let ev = r
        .to_events(NOW, || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .unwrap();
    Engine::builtin()
        .evaluate_events(&ev)
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

#[test]
fn windows_update_fixtures_give_expected_findings() {
    assert!(ids(&healthy()).is_empty());
    let mut r = healthy();
    r.service_start = Some(4);
    assert_eq!(ids(&r), ["WU-001"]);
    r = healthy();
    r.last_install_day = Some(TODAY - 90);
    assert_eq!(ids(&r), ["WU-002"]);
    r = healthy();
    r.reboot_pending = Some(true);
    assert_eq!(ids(&r), ["WU-003"]);
    r = healthy();
    r.build = Some(19045);
    r.edition = Some("Professional".into());
    assert_eq!(ids(&r), ["WU-004"]);
    // Не определилось — «не проверено», а не «здоров».
    assert_eq!(ids(&RawUpdate::default()), ["CHK-004"]);
    // Политику прочитать не удалось (отказ в доступе) — «не проверено», а не пустой список.
    r = healthy();
    r.policy_unknown = true;
    assert_eq!(ids(&r), ["CHK-004"]);
    r = healthy();
    r.build = Some(19044);
    r.edition = Some("IoTEnterpriseS".into());
    assert_eq!(ids(&r), ["CHK-004"]);
    r.build = Some(19045);
    r.edition = Some("Professional".into());
    // Несколько находок сразу, от более серьёзных.
    r.service_start = Some(4);
    r.reboot_pending = Some(true);
    assert_eq!(ids(&r), ["WU-004", "WU-001", "WU-003"]);
}

#[test]
fn esu_fixtures_give_expected_findings() {
    let mut r = healthy();
    r.build = Some(19045);
    r.ubr = Val::Set(7943);
    assert_eq!(ids(&r), ["WU-014"]); // определить не удалось
    r.esu_year = Val::Set(2);
    assert_eq!(ids(&r), ["WU-012"]);
    r.esu_year = Val::Set(3);
    assert_eq!(ids(&r), ["WU-013"]);
    // Лицензия есть, обновлений ESU нет: исправления не приходят.
    r.ubr = Val::Set(6466);
    assert_eq!(ids(&r), ["WU-004"]);
    r.ubr = Val::Set(7943);
    // LTSB 2016: те же правила, третий год — своя дата.
    r.build = Some(14393);
    r.edition = Some("EnterpriseS".into());
    r.ubr = Val::Set(9688);
    assert_eq!(ids(&r), ["WU-017"]);
    r.esu_year = Val::Unknown;
    assert_eq!(ids(&r), ["WU-014"]); // служба лицензирования не ответила
    r.esu_year = Val::Unset;
    assert_eq!(ids(&r), ["WU-004"]); // лицензии нет, домашней программы у LTSB не бывает
    (r.ubr, r.esu_year) = (Val::Set(9615), Val::Set(3));
    assert_eq!(ids(&r), ["WU-004"]); // лицензия есть, обновлений ESU нет
    r.build = Some(19045);
    r.edition = Some("Core".into());
    (r.ubr, r.esu_year) = (Val::Set(7943), Val::Set(3));
    // ESU не отменяет остальные проверки.
    r.service_start = Some(4);
    r.last_install_day = Some(TODAY - 90);
    assert_eq!(ids(&r), ["WU-001", "WU-002", "WU-013"]);
}

#[test]
fn read_failure_is_a_finding_not_silence() {
    let ev = events_from_check::<()>(Err(()), NOW, || {
        "00000000-0000-4000-8000-000000000001".into()
    })
    .unwrap();
    let f = Engine::builtin().evaluate_events(&ev);
    assert_eq!(f.len(), 1);
    assert_eq!(f[0].rule_id, "CHK-004");
}

#[test]
fn update_tampering_fixtures_give_expected_findings() {
    let mut r = healthy();
    r.use_wu_server = Val::Set(1);
    r.wu_server_set = Val::Set(true);
    assert_eq!(ids(&r), ["WU-005"]);
    r = healthy();
    r.disable_wu_access = Val::Set(1);
    assert_eq!(ids(&r), ["WU-006"]);
    r = healthy();
    r.waas_medic_start = Val::Set(4);
    assert_eq!(ids(&r), ["WU-007"]);
    r = healthy();
    r.pause_end_day = Val::Set(TODAY + 7);
    assert_eq!(ids(&r), ["WU-008"]);
    // Нечитаемое значение — «не проверено», а не «здоров».
    for f in [
        |r: &mut RawUpdate| r.use_wu_server = Val::Unknown,
        |r: &mut RawUpdate| r.disable_wu_access = Val::Unknown,
        |r: &mut RawUpdate| r.uso_start = Val::Unknown,
        |r: &mut RawUpdate| r.pause_end_day = Val::Unknown,
    ] {
        let mut r = healthy();
        f(&mut r);
        assert_eq!(ids(&r), ["CHK-004"]);
    }
}

#[test]
fn indirect_update_blocking_fixtures_give_expected_findings() {
    let mut r = healthy();
    r.use_wu_server = Val::Set(1); // свой сервер включён, адреса нет
    assert_eq!(ids(&r), ["WU-010"]);
    r = healthy();
    r.bits_start = Val::Set(4);
    assert_eq!(ids(&r), ["WU-007"]);
    r = healthy();
    r.hosts_blocks_updates = Val::Set(true);
    assert_eq!(ids(&r), ["WU-011"]);
    r = healthy();
    r.firewall_blocks_updates = Val::Set(true);
    assert_eq!(ids(&r), ["WU-011"]);
    r.hosts_blocks_updates = Val::Set(true);
    assert_eq!(ids(&r), ["WU-011", "WU-011"]);
    // Неожиданное или нечитаемое значение — «не проверено», а не «здоров».
    for f in [
        |r: &mut RawUpdate| r.use_wu_server = Val::Set(2),
        |r: &mut RawUpdate| r.disable_wu_access = Val::Set(2),
        |r: &mut RawUpdate| r.crypt_start = Val::Unknown,
        |r: &mut RawUpdate| r.installer_start = Val::Unset,
        |r: &mut RawUpdate| r.hosts_blocks_updates = Val::Unknown,
    ] {
        let mut r = healthy();
        f(&mut r);
        assert_eq!(ids(&r), ["CHK-004"]);
    }
    // Правила брандмауэра не прочитались: не CHK-004 на весь компонент, а «неполно».
    let mut r = healthy();
    r.firewall_blocks_updates = Val::Unknown;
    assert!(ids(&r).is_empty() && r.is_incomplete());
}

/// Как в службе: вклад сборщика обновлений + остальные обязательные компоненты без находок.
fn report(r: RawUpdate) -> ScanReport {
    let mut n = 0u32;
    let part = report_part::<()>(Ok(r), NOW, || {
        n += 1;
        format!("00000000-0000-4000-8000-{n:012}")
    })
    .unwrap();
    let mut checked = vec![
        Component::Defender,
        Component::Firewall,
        Component::Autostart,
    ];
    let (mut events, mut incomplete) = (vec![], vec![]);
    part.merge_into(&mut events, &mut checked, &mut incomplete);
    build_report(
        &Engine::builtin(),
        &Weights::builtin(),
        ReportInput {
            report_id: "22222222-2222-4222-8222-222222222222".into(),
            generated_at: NOW.into(),
            events,
            checked,
            incomplete,
            defender_summary: None,
        },
    )
    .unwrap()
}

fn rules(r: &ScanReport) -> Vec<&str> {
    r.findings().iter().map(|f| f.rule_id()).collect()
}

/// Windows 10 22H2 с обновлениями ESU, служба лицензирования не ответила (T-0206).
fn licensing_failed() -> RawUpdate {
    let mut r = healthy();
    r.build = Some(19045);
    r.ubr = Val::Set(7943);
    r.esu_year = Val::Unknown;
    r
}

#[test]
fn licensing_failure_keeps_the_component_checked() {
    let r = report(licensing_failed());
    assert!(r.checked_components().contains(&Component::WindowsUpdate));
    assert!(r.incomplete_reasons().is_empty());
    assert_eq!(rules(&r), ["WU-014"]);
    assert_eq!(r.status(), ReportStatus::Attention);
}

/// Служба лицензирования не ответила, и одновременно не прочиталось другое: проверка по-прежнему неполная.
#[test]
fn other_read_failures_stay_incomplete_with_licensing_failure() {
    let mut raw = licensing_failed();
    raw.firewall_blocks_updates = Val::Unknown;
    let r = report(raw);
    assert!(!r.checked_components().contains(&Component::WindowsUpdate));
    let gaps = r.incomplete_reasons();
    assert_eq!(gaps.len(), 1);
    assert_eq!(gaps[0].component(), Component::WindowsUpdate);
    assert_eq!(gaps[0].reason(), IncompleteReason::SourceUnread);
    assert!(rules(&r).contains(&"CHK-101") && rules(&r).contains(&"WU-014"));
    // Нечитаемое поле: CHK-004 снимает «проверено» в build_report.
    let mut raw = licensing_failed();
    raw.hosts_blocks_updates = Val::Unknown;
    let r = report(raw);
    assert!(!r.checked_components().contains(&Component::WindowsUpdate));
    assert!(rules(&r).contains(&"CHK-004") && rules(&r).contains(&"WU-014"));
}

#[test]
fn licensing_failure_never_confirms_esu() {
    for edition in ["Core", "Professional", "Enterprise", "Education"] {
        for ubr in [
            Val::Set(6456),
            Val::Set(6575),
            Val::Set(7943),
            Val::Unset,
            Val::Unknown,
        ] {
            let mut raw = licensing_failed();
            raw.edition = Some(edition.into());
            raw.ubr = ubr;
            let r = report(raw);
            let got = rules(&r);
            assert!(
                got.contains(&"WU-004") || got.contains(&"WU-014"),
                "{edition} {ubr:?}: {got:?}"
            );
            assert!(
                !got.contains(&"WU-012") && !got.contains(&"WU-013"),
                "{edition} {ubr:?}: {got:?}"
            );
            assert_ne!(r.status(), ReportStatus::Ok, "{edition} {ubr:?}");
        }
    }
}

/// Сборщик → отчёт → уведомление: сбой службы лицензирования не глушит остальные находки по обновлениям.
#[test]
fn licensing_failure_does_not_mute_update_notifications() {
    type Change = fn(&mut RawUpdate);
    let toast = |change: Change| -> (Vec<String>, Option<Toast>) {
        let mut raw = licensing_failed();
        let mut s = State::default();
        let see = |s: &mut State, raw: &RawUpdate| {
            let r = report(raw.clone());
            s.observe(&serde_json::to_value(&r).unwrap());
            rules(&r).iter().map(|x| x.to_string()).collect()
        };
        let before: Vec<String> = see(&mut s, &raw);
        assert_eq!(before, ["WU-014"]);
        assert!(s.due(1_800_000_000, Some(12 * 60)).is_none());
        change(&mut raw);
        (see(&mut s, &raw), s.due(1_800_000_000, Some(12 * 60)))
    };
    let cases: [(&str, bool, Change); 4] = [
        ("WU-010", false, |r| r.use_wu_server = Val::Set(1)),
        ("WU-011", false, |r| r.hosts_blocks_updates = Val::Set(true)),
        ("WU-001", true, |r| r.service_start = Some(4)),
        ("WU-007", true, |r| r.bits_start = Val::Set(4)),
    ];
    for (rule, warning, change) in cases {
        let (got, t) = toast(change);
        assert!(got.iter().any(|x| x == rule), "{rule}: {got:?}");
        let t = t.unwrap_or_else(|| panic!("{rule}: уведомления нет"));
        assert_eq!(
            (t.warning, t.notices),
            (warning, vec!["windows_update"]),
            "{rule}"
        );
    }
}

/// T-0204: два способа блокировки серверов обновлений — две находки, оценка ниже на 20.
#[test]
fn both_ways_of_blocking_updates_lower_the_score_by_20() {
    let score = |hosts: bool, firewall: bool| {
        let mut r = healthy();
        r.hosts_blocks_updates = Val::Set(hosts);
        r.firewall_blocks_updates = Val::Set(firewall);
        let mut n = 0u32;
        let events = r
            .to_events(NOW, || {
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
                events,
                checked: vec![Component::WindowsUpdate],
                incomplete: vec![],
                defender_summary: None,
            },
        )
        .unwrap()
        .score()
    };
    assert_eq!(score(false, false) - score(true, true), 20);
}

/// T-0205: инвариант для уведомлений: непрочитанное поле не даёт находку high — только прямо прочитанное «выключено».
#[test]
fn incomplete_check_gives_high_only_from_read_values() {
    // Все поля по именам: новое поле не скомпилируется, пока его не учтут здесь и в списке непрочитанных ниже.
    let RawUpdate {
        major: _,
        build: _,
        edition: _,
        ubr: _,
        esu_year: _,
        // `None` у этих двух — «не задана»; непрочитанная политика — это `policy_unknown`.
        policy_no_auto_update: _,
        policy_au_options: _,
        policy_unknown: _,
        service_start: _,
        last_install_day: _,
        reboot_pending: _,
        use_wu_server: _,
        wu_server_set: _,
        wu_status_server_set: _,
        disable_wu_access: _,
        uso_start: _,
        waas_medic_start: _,
        pause_end_day: _,
        policy_pause_feature: _,
        policy_pause_quality: _,
        policy_pause_feature_start: _,
        policy_pause_quality_start: _,
        do_not_connect_internet: _,
        bits_start: _,
        crypt_start: _,
        installer_start: _,
        mdm_pause_quality: _,
        mdm_pause_feature: _,
        hosts_blocks_updates: _,
        firewall_blocks_updates: _,
    } = healthy();
    let unread: [fn(&mut RawUpdate); 28] = [
        |r| r.major = None,
        |r| r.build = None,
        |r| r.edition = None,
        |r| r.ubr = Val::Unknown,
        |r| r.reboot_pending = None,
        |r| r.wu_server_set = Val::Unknown,
        |r| r.wu_status_server_set = Val::Unknown,
        |r| r.policy_pause_feature = Val::Unknown,
        |r| r.policy_pause_quality = Val::Unknown,
        |r| r.policy_pause_feature_start = Val::Unknown,
        |r| r.policy_pause_quality_start = Val::Unknown,
        |r| r.mdm_pause_quality = Val::Unknown,
        |r| r.mdm_pause_feature = Val::Unknown,
        |r| r.policy_unknown = true,
        |r| r.service_start = None,
        |r| r.use_wu_server = Val::Unknown,
        |r| r.disable_wu_access = Val::Unknown,
        |r| r.do_not_connect_internet = Val::Unknown,
        |r| r.uso_start = Val::Unknown,
        |r| r.waas_medic_start = Val::Unknown,
        |r| r.bits_start = Val::Unknown,
        |r| r.crypt_start = Val::Unknown,
        |r| r.installer_start = Val::Unknown,
        |r| r.pause_end_day = Val::Unknown,
        |r| r.hosts_blocks_updates = Val::Unknown,
        |r| r.firewall_blocks_updates = Val::Unknown,
        |r| r.esu_year = Val::Unknown,
        |r| r.last_install_day = None,
    ];
    let engine = Engine::builtin();
    let high = |r: &RawUpdate| {
        let mut n = 0u32;
        let events = r
            .to_events(NOW, || {
                n += 1;
                format!("00000000-0000-4000-8000-{n:012}")
            })
            .unwrap();
        engine
            .evaluate_events(&events)
            .into_iter()
            .filter(|f| matches!(f.severity, Severity::High | Severity::Critical))
            .map(|f| f.rule_id)
            .collect::<Vec<_>>()
    };
    let mut all = healthy();
    for (i, f) in unread.iter().enumerate() {
        let mut one = healthy();
        f(&mut one);
        assert!(high(&one).is_empty(), "поле {i}");
        f(&mut all);
        assert!(high(&all).is_empty(), "поля 0..={i}");
    }
    // Прочитанное «выключено» находку даёт, что бы рядом ни не прочиталось.
    all.bits_start = Val::Set(4);
    assert_eq!(high(&all), ["WU-007"]);
}
