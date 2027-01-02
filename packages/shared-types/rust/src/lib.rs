//! Контракты данных Guardian (SecurityEvent, EventBatch, ScanReport, ModelAdvice) и сообщения IPC десктоп ↔ служба (Ipc*).
//! Типы генерируются из `../schema/guardian.schema.json` — руками `generated.rs` не править.
//!
//! Непроверенный объект собрать нельзя: поля приватны, а `parse_*`, `new()` и serde-десериализация проходят
//! через `validate()` (длины, диапазоны, шаблоны, управляющие символы) и отклоняют неизвестные поля.
#[rustfmt::skip]
mod generated;
pub use generated::*;
pub mod path;

/// Чьи данные в событии (УГ-13, перечень — `DataScope` в схеме). Всё, что не отнесено к данным компьютера явно, —
/// данные пользователя. `match` по виду события без `_`: новый вид не скомпилируется, пока его не отнесут к группе.
pub fn data_scope(e: &SecurityEvent) -> DataScope {
    if e.scope() == Some(DataScope::User) {
        return DataScope::User;
    }
    let machine = match e.kind() {
        EventKind::CheckFailed => e.subject().is_none(),
        EventKind::ProtectionStateChanged | EventKind::UpdateMissing => matches!(
            e.component(),
            Component::Defender
                | Component::Firewall
                | Component::Smartscreen
                | Component::WindowsUpdate
        ),
        // Вид сам не говорит, чья это запись: нужна отметка сборщика.
        EventKind::ProgramInstalled | EventKind::AutostartAdded | EventKind::ThreatDetected => {
            e.scope() == Some(DataScope::Machine)
        }
        EventKind::UnusualConnection => false,
    };
    if machine {
        DataScope::Machine
    } else {
        DataScope::User
    }
}

// Метки `subject.name`, которые ставят только наши сборщики (не данные из системы). Единый источник: сборщики
// пишут их в события, правила движка (`subject_name`) сверяют по точному совпадению. Сбой проверки — не метка,
// а kind события `check_failed`.
/// Defender в пассивном режиме (основной антивирус — сторонний).
pub const SUBJECT_DEFENDER_PASSIVE: &str = "defender_passive";
/// Defender не установлен или его WMI-провайдера нет.
pub const SUBJECT_DEFENDER_ABSENT: &str = "defender_absent";
/// Автоматические обновления Windows выключены (политикой или отключённой службой).
pub const SUBJECT_UPDATES_DISABLED: &str = "updates_disabled";
/// Windows ждёт перезагрузки, чтобы завершить установку обновлений.
pub const SUBJECT_REBOOT_PENDING: &str = "reboot_pending";
/// Версия Windows (по номеру сборки) больше не получает обновлений безопасности.
pub const SUBJECT_OS_UNSUPPORTED: &str = "os_unsupported";
/// Обычная поддержка закончилась, но активирована лицензия расширенных обновлений (ESU) до 12 октября 2027 года.
pub const SUBJECT_OS_ESU_2027: &str = "os_esu_2027";
/// То же, до 10 октября 2028 года.
pub const SUBJECT_OS_ESU_2028: &str = "os_esu_2028";
/// То же, до 11 января 2028 года (LTSC 2021).
pub const SUBJECT_OS_ESU_LTSC_2028: &str = "os_esu_ltsc_2028";
/// То же, до 9 января 2029 года (LTSC 2021).
pub const SUBJECT_OS_ESU_LTSC_2029: &str = "os_esu_ltsc_2029";
/// То же, до 9 октября 2029 года (LTSB 2016).
pub const SUBJECT_OS_ESU_LTSB_2029: &str = "os_esu_ltsb_2029";
/// То же, до 12 октября 2027 года (LTSB 2016, год 1).
pub const SUBJECT_OS_ESU_LTSB_2027: &str = "os_esu_ltsb_2027";
/// То же, до 10 октября 2028 года (LTSB 2016, год 2).
pub const SUBJECT_OS_ESU_LTSB_2028: &str = "os_esu_ltsb_2028";
/// То же, до 8 января 2030 года (LTSC 2021).
pub const SUBJECT_OS_ESU_LTSC_2030: &str = "os_esu_ltsc_2030";
/// Обычная поддержка закончилась, есть ли расширенные обновления (ESU) — определить не удалось.
pub const SUBJECT_OS_ESU_UNKNOWN: &str = "os_esu_unknown";
/// SmartScreen для приложений и файлов выключен групповой политикой.
pub const SUBJECT_SMARTSCREEN_OFF_POLICY: &str = "smartscreen_off_policy";
/// SmartScreen для приложений и файлов выключен в параметрах всего компьютера.
pub const SUBJECT_SMARTSCREEN_OFF_MACHINE: &str = "smartscreen_off_machine";
/// SmartScreen в Microsoft Edge выключен политикой.
pub const SUBJECT_SMARTSCREEN_EDGE_OFF_POLICY: &str = "smartscreen_edge_off_policy";
/// Обновления перенаправлены на свой сервер (`UseWUServer = 1` и задан `WUServer`/`WUStatusServer`). Адрес не передаётся.
pub const SUBJECT_UPDATES_REDIRECTED: &str = "updates_redirected";
/// Политика `DisableWindowsUpdateAccess` закрывает доступ к функциям Windows Update.
pub const SUBJECT_UPDATES_ACCESS_DISABLED: &str = "updates_access_disabled";
/// Служба `UsoSvc` или `WaaSMedicSvc` отключена (тип запуска «Отключена»).
pub const SUBJECT_UPDATE_SERVICE_DISABLED: &str = "update_service_disabled";
/// Обновления приостановлены, пауза ещё действует.
pub const SUBJECT_UPDATES_PAUSED: &str = "updates_paused";
/// Политика `DoNotConnectToWindowsUpdateInternetLocations` = 1 при заданном своём сервере обновлений: Windows не ходит
/// за информацией на публичные адреса Windows Update.
pub const SUBJECT_UPDATES_INTERNET_BLOCKED: &str = "updates_internet_blocked";
/// `UseWUServer = 1`, но адрес сервера обновлений не задан: Windows некуда ходить за обновлениями (T-0093).
pub const SUBJECT_UPDATES_SERVER_MISSING: &str = "updates_server_missing";
/// Серверы обновлений закрыты косвенно (T-0093): запись в `hosts` на адрес-заглушку. Сами адреса не передаются. Способ
/// блокировки — в метке (T-0195): отметка «это нормально» об одном способе не скрывает другой.
pub const SUBJECT_UPDATES_BLOCKED_HOSTS: &str = "updates_blocked_hosts";
/// То же активным исходящим блокирующим правилом брандмауэра для службы обновлений. Сами правила не передаются.
pub const SUBJECT_UPDATES_BLOCKED_FIREWALL: &str = "updates_blocked_firewall";
/// У активного Defender выключена защита от подделки (`IsTamperProtected = false`).
pub const SUBJECT_DEFENDER_TAMPER_OFF: &str = "defender_tamper_off";
/// Defender пассивен или отсутствует, основной антивирус — сторонний, и его активность подтверждена (T-0070).
pub const SUBJECT_THIRD_PARTY_AV_ACTIVE: &str = "third_party_av_active";
/// Брандмауэр Windows выключен, сеть защищает сторонний брандмауэр с подтверждённой активностью (T-0070).
pub const SUBJECT_THIRD_PARTY_FIREWALL_ACTIVE: &str = "third_party_firewall_active";
/// Профиль брандмауэра с отклонением, но подтверждённо неактивный (нет подключения в этой сети). Имя профиля не
/// передаётся; активный или неопределённый профиль несёт своё имя (строгая оценка).
pub const SUBJECT_FW_PROFILE_INACTIVE: &str = "fw_profile_inactive";
/// Публичный профиль брандмауэра выключен или разрешает входящие по умолчанию и сейчас неактивен. Не смягчается до
/// low: публичный профиль включается сам (кафе, гостиница, аэропорт), без участия пользователя.
pub const SUBJECT_FW_PUBLIC_INACTIVE: &str = "fw_public_inactive";
/// Процесс вне `Program Files` и `Windows` принимает входящие TCP-подключения из сети: на всех интерфейсах или на конкретном адресе, не loopback (T-0026).
pub const SUBJECT_LISTENS_ALL_INTERFACES: &str = "listens_all_interfaces";
/// Неподписанный (или с непроверяемой подписью) процесс держит исходящее соединение на публичный адрес и нестандартный порт (T-0026).
pub const SUBJECT_UNSIGNED_UNUSUAL_OUTBOUND: &str = "unsigned_unusual_outbound";
/// Как `third_party_av_active`, но движок антивируса не подтверждён как защищённый процесс (PPL antimalware, T-0086).
pub const SUBJECT_THIRD_PARTY_AV_UNVERIFIED: &str = "third_party_av_unverified";
/// Как `third_party_firewall_active`, но движок брандмауэра не подтверждён как защищённый процесс (T-0086).
pub const SUBJECT_THIRD_PARTY_FIREWALL_UNVERIFIED: &str = "third_party_firewall_unverified";

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::Path};

    fn examples(dir: &str) -> Vec<(String, String)> {
        let p = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../examples")
            .join(dir);
        let mut v: Vec<_> = fs::read_dir(p)
            .unwrap()
            .map(|e| e.unwrap().path())
            .map(|p| {
                (
                    p.file_name().unwrap().to_string_lossy().into_owned(),
                    fs::read_to_string(&p).unwrap(),
                )
            })
            .collect();
        v.sort();
        assert!(!v.is_empty());
        v
    }

    fn parses(name: &str, json: &str) -> bool {
        match name.trim_start_matches("sem-").split('-').next().unwrap() {
            "event" => parse_security_event(json).is_ok(),
            "batch" => parse_event_batch(json).is_ok(),
            "report" => parse_scan_report(json).is_ok(),
            "advice" => parse_model_advice(json).is_ok(),
            "airequest" => parse_report_request(json).is_ok(),
            "aireport" => parse_ai_report(json).is_ok(),
            "program" => parse_installed_program(json).is_ok(),
            "hello" => parse_ipc_hello(json).is_ok(),
            "request" => parse_ipc_request(json).is_ok(),
            "response" => parse_ipc_response(json).is_ok(),
            other => panic!("неизвестный префикс примера: {other}"),
        }
    }

    #[test]
    fn valid_examples_parse() {
        for (n, j) in examples("valid") {
            assert!(parses(&n, &j), "{n} должен разбираться");
        }
    }

    #[test]
    fn all_invalid_examples_rejected() {
        for (n, j) in examples("invalid") {
            assert!(!parses(&n, &j), "{n} должен отклоняться");
        }
    }

    /// Перечень групп (УГ-13): без явного отнесения — данные пользователя.
    #[test]
    fn unclassified_events_are_user_data() {
        let scope = |kind: &str, component: &str, extra: &str| {
            let e = parse_security_event(&format!(
                r#"{{"schema_version":"2.0","event_id":"11111111-1111-4111-8111-111111111111","occurred_at":"2026-12-20T10:00:00Z","kind":"{kind}","component":"{component}","severity":"info",{extra}"anonymized":true}}"#
            ))
            .unwrap();
            data_scope(&e)
        };
        let (machine, user) = (r#""scope":"machine","#, r#""scope":"user","#);
        for c in ["defender", "firewall", "smartscreen", "windows_update"] {
            for k in ["protection_state_changed", "update_missing", "check_failed"] {
                assert_eq!(scope(k, c, ""), DataScope::Machine, "{k} {c}");
                assert_eq!(scope(k, c, user), DataScope::User, "{k} {c}");
            }
        }
        for (k, c) in [
            ("program_installed", "program"),
            ("autostart_added", "autostart"),
            ("threat_detected", "defender"),
        ] {
            assert_eq!(scope(k, c, ""), DataScope::User, "{k}");
            assert_eq!(scope(k, c, user), DataScope::User, "{k}");
            assert_eq!(scope(k, c, machine), DataScope::Machine, "{k}");
        }
        for c in ["autostart", "program", "process", "network"] {
            assert_eq!(scope("check_failed", c, ""), DataScope::Machine, "{c}");
            // Сочетание, которого сборщики не выпускают, к данным компьютера не относится.
            assert_eq!(
                scope("protection_state_changed", c, machine),
                DataScope::User,
                "{c}"
            );
        }
        let named = r#""subject":{"name":"x"},"#;
        assert_eq!(scope("check_failed", "program", named), DataScope::User);
        assert_eq!(
            scope("unusual_connection", "network", machine),
            DataScope::User
        );
    }

    #[test]
    fn plain_serde_also_validates() {
        let j = r#"{"schema_version":"2.0","event_id":"11111111-1111-4111-8111-111111111111","explanation":"ok","action_id":"x; rm -rf /"}"#;
        assert!(serde_json::from_str::<ModelAdvice>(j).is_err());
    }

    #[test]
    fn oversized_document_rejected() {
        assert!(parse_model_advice(&" ".repeat(MAX_DOCUMENT_BYTES + 1)).is_err());
    }

    #[test]
    fn error_does_not_quote_input() {
        for j in [
            r#"{"schema_version":"2.0","event_id":"11111111-1111-4111-8111-111111111111","explanation":"ok","SECRET-FIELD":1}"#,
            r#"{"schema_version":"SECRET-VALUE","event_id":"11111111-1111-4111-8111-111111111111","explanation":"ok"}"#,
            r#"{"schema_version":"2.0","event_id":"SECRET-VALUE","explanation":"ok"}"#,
            r#"{"schema_version":"2.0","event_id":"11111111-1111-4111-8111-111111111111","explanation":"ok","action_id":"SECRET; VALUE"}"#,
        ] {
            let msg = parse_model_advice(j).unwrap_err().to_string();
            assert!(!msg.contains("SECRET"), "ошибка цитирует вход: {msg}");
        }
    }

    #[test]
    fn new_validates() {
        assert!(Subject::new("x".into(), None, Some("C:\\Users\\Ivan".into())).is_err());
        assert!(Subject::new("x".into(), None, Some("%USERPROFILE%\\x".into())).is_ok());
    }

    #[test]
    fn roundtrip_keeps_document() {
        for (n, j) in examples("valid")
            .into_iter()
            .filter(|(n, _)| n.starts_with("event"))
        {
            let e: SecurityEvent = serde_json::from_str(&j).unwrap();
            let back: serde_json::Value = serde_json::to_value(&e).unwrap();
            assert_eq!(
                back,
                serde_json::from_str::<serde_json::Value>(&j).unwrap(),
                "{n}"
            );
        }
    }
}
