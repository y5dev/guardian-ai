// Ответ ядра для UI: форма JSON без линковки tauri (как tests/nav.rs). Только Windows: guardian-ipc там.
#![cfg(windows)]

#[path = "../src/answer.rs"]
mod answer;

use guardian_ipc::pipe::ReportReply;
use guardian_ipc::ReportInfo;
use guardian_shared_types::{History, ReportState};

const REPORT: &str =
    include_str!("../../../../packages/shared-types/examples/valid/report-basic.json");

fn info(state: ReportState, progress: Option<u32>, with_report: bool) -> ReportReply {
    ReportReply::Answer(Box::new(ReportInfo {
        state,
        report: with_report.then(|| guardian_shared_types::parse_scan_report(REPORT).unwrap()),
        progress,
    }))
}

#[test]
fn state_progress_and_report_reach_the_ui_as_json() {
    let a = answer::report_answer(info(ReportState::ScanRunning, Some(40), true));
    assert_eq!(a["state"], "scan_running");
    assert_eq!(a["progress"], 40);
    assert!(a["report"]["checked_components"].is_array());
    assert!(a["report"]["findings"].is_array());
}

#[test]
fn no_report_and_no_progress_are_absent_not_null() {
    let a = answer::report_answer(info(ReportState::NoReport, None, false));
    assert_eq!(a, serde_json::json!({ "state": "no_report" }));
}

#[test]
fn missing_or_foreign_service_carries_nothing_else() {
    assert_eq!(
        answer::report_answer(ReportReply::Unavailable),
        serde_json::json!({ "state": "unavailable" })
    );
    assert_eq!(
        answer::report_answer(ReportReply::Foreign),
        serde_json::json!({ "state": "foreign" })
    );
}

#[test]
fn action_outcome_and_log_reach_the_ui_as_codes() {
    use guardian_ipc::fix::Launch;
    use guardian_ipc::pipe::ServiceReply;
    use guardian_shared_types::{ActionOutcome, ActionRecord, ActionTarget, RecordedAction};
    for (l, code) in [
        (Launch::Finished(ActionOutcome::Done), "done"),
        (
            Launch::Finished(ActionOutcome::NotEffective),
            "not_effective",
        ),
        (Launch::Finished(ActionOutcome::RolledBack), "rolled_back"),
        // Отказ в окне UAC — ничего не изменено; не запустился или итог неизвестен — это не «готово».
        (Launch::Cancelled, "cancelled"),
        (Launch::NotStarted, "not_started"),
        (Launch::Unknown, "unknown"),
    ] {
        assert_eq!(
            answer::action_answer(l),
            serde_json::json!({ "state": code })
        );
    }
    let rec = ActionRecord::new(
        RecordedAction::EnableFirewall,
        ActionTarget::FirewallPublic,
        "2026-12-24T10:00:00Z".into(),
        ActionOutcome::Done,
    )
    .unwrap();
    assert_eq!(
        answer::log_answer(ServiceReply::Answer(vec![rec])),
        serde_json::json!({ "state": "log", "log": [{
            "action_id": "enable_firewall", "target": "firewall_public",
            "at": "2026-12-24T10:00:00Z", "outcome": "done"
        }] })
    );
    assert_eq!(
        answer::log_answer(ServiceReply::Unavailable),
        serde_json::json!({ "state": "unavailable" })
    );
}

#[test]
fn history_goes_to_ui_as_is_or_not_at_all() {
    use guardian_ipc::pipe::ServiceReply;
    let h = History::new(
        vec![],
        vec!["2026-12-24T10:00:00Z".into()],
        false,
        None,
        Some("2026-12-23T10:00:00Z".into()),
        Some(true),
    )
    .unwrap();
    assert_eq!(
        answer::history_answer(ServiceReply::Answer(h)),
        serde_json::json!({ "state": "history", "history": {
            "items": [], "unread": ["2026-12-24T10:00:00Z"], "truncated": false,
            "earliest_report_at": "2026-12-23T10:00:00Z",
            "clock_changed": true
        } })
    );
    assert_eq!(
        answer::history_answer(ServiceReply::Foreign),
        serde_json::json!({ "state": "foreign" })
    );
}

#[test]
fn helper_launch_is_rate_limited() {
    use std::time::{Duration, Instant};
    let t = Instant::now();
    let mut last = None;
    assert!(answer::fix_allowed(&mut last, t));
    assert!(!answer::fix_allowed(&mut last, t + Duration::from_secs(5)));
    assert!(!answer::fix_allowed(
        &mut last,
        t + answer::FIX_GAP - Duration::from_millis(1)
    ));
    assert!(answer::fix_allowed(&mut last, t + answer::FIX_GAP));
}

#[test]
fn forget_device_result_reaches_the_ui_as_a_code() {
    use guardian_ipc::pipe::ServiceReply;
    use guardian_ipc::CloudDeviceState;
    for (s, code) in [
        (CloudDeviceState::Forgotten, "forgotten"),
        (CloudDeviceState::None, "none"),
        (CloudDeviceState::Failed, "failed"),
    ] {
        assert_eq!(
            answer::forget_answer(ServiceReply::Answer(s)),
            serde_json::json!({ "state": code })
        );
    }
    assert_eq!(
        answer::forget_answer(ServiceReply::Unavailable)["state"],
        "unavailable"
    );
    assert_eq!(
        answer::forget_answer(ServiceReply::Foreign)["state"],
        "foreign"
    );
}

/// Отзыв согласия не ждёт минуту, но и не засыпает окнами UAC: одно окно одновременно и пауза после него.
#[test]
fn consent_prompts_are_one_at_a_time_with_a_pause_after() {
    use std::time::Duration;
    let gate = std::sync::Mutex::new(None);
    let (pause, done) = (answer::PROMPT_GAP, || answer::only("done"));
    let first = answer::one_prompt(&gate, pause, || {
        // Пока окно открыто, второе не запускается.
        assert_eq!(
            answer::one_prompt(&gate, Duration::ZERO, || unreachable!()),
            answer::only("too_often")
        );
        done()
    });
    assert_eq!(first, answer::only("done"));
    assert_eq!(
        answer::one_prompt(&gate, pause, || unreachable!()),
        answer::only("too_often")
    );
    assert_eq!(
        answer::one_prompt(&gate, Duration::ZERO, done),
        answer::only("done")
    );
}

#[test]
fn threat_data_answer_is_on_off_or_no_answer() {
    use guardian_ipc::pipe::ServiceReply;
    for (reply, state) in [
        (ServiceReply::Answer(true), "on"),
        (ServiceReply::Answer(false), "off"),
        (ServiceReply::Unavailable, "unavailable"),
        (ServiceReply::Foreign, "foreign"),
    ] {
        assert_eq!(answer::threat_data_answer(reply), answer::only(state));
    }
}

#[test]
fn update_status_reaches_the_ui_with_version_only_when_available() {
    use guardian_ipc::pipe::ServiceReply;
    use guardian_ipc::{UpdateChecks, UpdateResult, UpdateStatus};
    let status = |checks, result, version: Option<&str>| {
        let s = UpdateStatus::new(checks, result, version.map(str::to_owned), None).unwrap();
        answer::update_status_answer(ServiceReply::Answer(s))
    };
    assert_eq!(
        status(UpdateChecks::On, UpdateResult::Available, Some("1.2.3")),
        serde_json::json!({ "state": "on", "result": "available", "version": "1.2.3" })
    );
    assert_eq!(
        status(UpdateChecks::Off, UpdateResult::Unconfirmed, None),
        serde_json::json!({ "state": "off", "result": "unconfirmed" })
    );
    assert_eq!(
        answer::update_status_answer(ServiceReply::Foreign),
        answer::only("foreign")
    );
}
