// Ответ ядра для UI: форма JSON без линковки tauri (как tests/nav.rs). Только Windows: guardian-ipc там.
#![cfg(windows)]

#[path = "../src/answer.rs"]
mod answer;

use guardian_ipc::pipe::ReportReply;
use guardian_ipc::ReportInfo;
use guardian_shared_types::ReportState;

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
    use guardian_ipc::pipe::ServiceReply;
    use guardian_shared_types::{ActionId, ActionOutcome, ActionRecord, ActionTarget};
    assert_eq!(
        answer::action_answer(ServiceReply::Answer(ActionOutcome::NoPermission)),
        serde_json::json!({ "state": "no_permission" })
    );
    // Нет ответа службы — «неизвестно», а не «готово».
    assert_eq!(
        answer::action_answer(ServiceReply::Unavailable),
        serde_json::json!({ "state": "unavailable" })
    );
    assert_eq!(
        answer::action_answer(ServiceReply::Foreign),
        serde_json::json!({ "state": "foreign" })
    );
    let rec = ActionRecord::new(
        ActionId::EnableFirewall,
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
