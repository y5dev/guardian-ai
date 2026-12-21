//! Фикстуры Центра безопасности + Defender/брандмауэр → встроенные правила. Подделка регистрации (нет процесса,
//! противоречивый productState, чужой путь при знакомом имени, нет службы) оценивается как выключенная защита.
use guardian_agent::anonymize::normalize_path;
use guardian_agent::anonymize::Identity;
use guardian_agent::defender::{self, RawDefender};
use guardian_agent::firewall::{self, RawProfile};
use guardian_agent::security_center::{
    classify, Host, Kind, RawProduct, SecurityCenter, Service, ThirdParty,
};
use guardian_rules_engine::Engine;
use guardian_shared_types::SecurityEvent;

const NOW: &str = "2026-12-20T10:00:00Z";
const ON: u32 = 0x0006_1100;
const OFF: u32 = 0x0006_0100;
const EXE: &str = r"C:\Program Files\Acme\acme.exe";

fn ids(ev: &[SecurityEvent]) -> Vec<String> {
    Engine::builtin()
        .evaluate_events(ev)
        .into_iter()
        .map(|f| f.rule_id)
        .collect()
}

fn ids_counter() -> impl FnMut() -> String {
    let mut n = 0u32;
    move || {
        n += 1;
        format!("00000000-0000-4000-8000-{n:012}")
    }
}

/// Защищённый уровень antimalware (и у процесса, и у запуска службы).
const PPL: Option<u32> = Some(3);

fn wsc(kind: Kind, name: &str, exe: &str, state: u32, services: &[&str]) -> SecurityCenter {
    wsc_probed(kind, name, exe, state, services, PPL, PPL)
}

/// `services` — работающие службы; `process` — уровень защиты процесса службы, `launch` — защищённый запуск в SCM.
fn wsc_probed(
    kind: Kind,
    name: &str,
    exe: &str,
    state: u32,
    services: &[&str],
    process: Option<u32>,
    launch: Option<u32>,
) -> SecurityCenter {
    let id = Identity::default();
    let services: Vec<_> = services
        .iter()
        .map(|p| Service {
            pid: 100,
            path: normalize_path(p, &id).unwrap(),
            launch_protected: launch,
        })
        .collect();
    let row = RawProduct {
        name: Some(name.into()),
        product_exe: Some(exe.into()),
        reporting_exe: None,
        state: Some(state),
    };
    classify(
        &[(kind, row)],
        &services,
        &id,
        &mut |_| None,
        &mut |_, _| process,
    )
}

fn passive_defender(av: ThirdParty) -> Vec<String> {
    passive_on(av, Host::Client)
}

fn passive_on(av: ThirdParty, host: Host) -> Vec<String> {
    let raw = RawDefender {
        service_enabled: Some(true),
        antivirus_enabled: Some(true),
        realtime_enabled: Some(false),
        running_mode: Some("Passive".into()),
        signature_age_days: Some(0),
        tamper_protected: Some(true),
    };
    let ev = defender::classify(Some(raw))
        .to_events_with(av, host, NOW, ids_counter())
        .unwrap();
    ids(&ev)
}

fn absent_on(av: ThirdParty, host: Host) -> Vec<String> {
    let ev = defender::classify(None)
        .to_events_with(av, host, NOW, ids_counter())
        .unwrap();
    ids(&ev)
}

fn public_off(fw: ThirdParty) -> Vec<String> {
    let row = |n: &str, e| RawProfile {
        name: n.into(),
        enabled: Some(e),
        default_inbound: Some(4),
    };
    let s = firewall::classify(&[row("Domain", 1), row("Private", 0), row("Public", 0)]);
    ids(&s.to_events_with(fw, NOW, ids_counter()).unwrap())
}

#[test]
fn confirmed_third_party_av_replaces_def002() {
    let s = wsc(Kind::Antivirus, "Acme", EXE, ON, &[EXE]);
    assert_eq!(
        passive_defender(s.third_party(Kind::Antivirus)),
        ["DEF-006"]
    );
    // Центр безопасности не прочитан. Клиентская Windows: не мягче, чем «не подтверждён» (запрет доступа к Центру
    // не должен смягчать оценку). Серверная без Центра: «не норма, пока не подтверждено».
    let unknown = SecurityCenter::Unavailable.third_party(Kind::Antivirus);
    assert_eq!(passive_on(unknown, Host::Client), ["DEF-001"]);
    assert_eq!(passive_on(unknown, Host::Server), ["DEF-002"]);
}

#[test]
fn absent_defender_is_not_milder_than_passive() {
    for av in [
        ThirdParty::None,
        ThirdParty::Unconfirmed,
        ThirdParty::Unknown,
    ] {
        assert_eq!(
            absent_on(av, Host::Client),
            passive_on(av, Host::Client),
            "{av:?}"
        );
        assert_eq!(absent_on(av, Host::Client), ["DEF-001"], "{av:?}");
    }
    assert_eq!(absent_on(ThirdParty::Unknown, Host::Server), ["DEF-004"]);
    assert_eq!(absent_on(ThirdParty::None, Host::Server), ["DEF-001"]);
    for host in [Host::Client, Host::Server] {
        assert_eq!(absent_on(ThirdParty::Confirmed, host), ["DEF-006"]);
    }
}

#[test]
fn forged_av_registration_is_protection_off() {
    let forged = [
        // Зарегистрирован, но процесса нет.
        wsc(Kind::Antivirus, "Acme", EXE, ON, &[]),
        // productState противоречит: «выключен» при запущенном процессе.
        wsc(Kind::Antivirus, "Acme", EXE, OFF, &[EXE]),
        // Имя как у известного продукта, путь чужой.
        wsc(
            Kind::Antivirus,
            "Windows Defender",
            r"C:\Users\Public\MsMpEng.exe",
            ON,
            &[r"C:\Users\Public\MsMpEng.exe"],
        ),
        // Путь продукта верный, но одноимённый процесс запущен из другого места.
        wsc(
            Kind::Antivirus,
            "Acme",
            EXE,
            ON,
            &[r"C:\ProgramData\acme.exe"],
        ),
    ];
    for s in &forged {
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Unconfirmed);
        assert_eq!(
            passive_defender(s.third_party(Kind::Antivirus)),
            ["DEF-001"]
        );
    }
    // Сторонний антивирус не зарегистрирован вовсе, а Defender пассивен — тоже как выключенная защита.
    assert_eq!(passive_defender(ThirdParty::None), ["DEF-001"]);
}

#[test]
fn confirmed_third_party_firewall_replaces_fw001_fw002() {
    let s = wsc(Kind::Firewall, "Acme FW", EXE, ON, &[EXE]);
    assert_eq!(public_off(s.third_party(Kind::Firewall)), ["FW-003"]);
    let forged = wsc(Kind::Firewall, "Acme FW", EXE, ON, &[]);
    for tp in [
        forged.third_party(Kind::Firewall),
        ThirdParty::None,
        ThirdParty::Unknown,
    ] {
        assert_eq!(public_off(tp), ["FW-001", "FW-002"], "{tp:?}");
    }
}

/// Без защищённого процесса — «подтверждён частично»: пометка low (DEF-007 / FW-004), а не DEF-006 / FW-003 (info)
/// и не тревога DEF-001 / FW-001. Неизвестный уровень защиты — тоже не PPL.
#[test]
fn partial_confirmation_is_a_low_mark_not_full_protection() {
    for (process, launch) in [(Some(0xFFFF_FFFE), None), (None, Some(0)), (None, None)] {
        let av = wsc_probed(Kind::Antivirus, "Acme", EXE, ON, &[EXE], process, launch);
        assert_eq!(av.third_party(Kind::Antivirus), ThirdParty::Partial);
        for host in [Host::Client, Host::Server] {
            assert_eq!(passive_on(ThirdParty::Partial, host), ["DEF-007"]);
            assert_eq!(absent_on(ThirdParty::Partial, host), ["DEF-007"]);
        }
        let fw = wsc_probed(Kind::Firewall, "Acme FW", EXE, ON, &[EXE], process, launch);
        assert_eq!(public_off(fw.third_party(Kind::Firewall)), ["FW-004"]);
    }
}

/// Подделка, указывающая на обычную программу, или остаточная запись WSC с запущенным пользователем интерфейсом:
/// процесс есть, но службы с этим путём нет — «не подтверждён» и тревога, как при выключенной защите.
#[test]
fn not_a_service_is_not_an_engine() {
    let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
    let s = wsc(Kind::Antivirus, "Acme", chrome, ON, &[]);
    assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Unconfirmed);
    assert_eq!(
        passive_defender(s.third_party(Kind::Antivirus)),
        ["DEF-001"]
    );
    let s = wsc(Kind::Firewall, "Acme FW", EXE, ON, &[]);
    assert_eq!(
        public_off(s.third_party(Kind::Firewall)),
        ["FW-001", "FW-002"]
    );
}
