/// Ответ UI на команды отчёта: `{"state": код, "progress"?: 0–100, "report"?: ScanReport}`. Коды — `state_code`
/// службы, а также `unavailable` (службы нет или ответ не прошёл проверку: ничего не показываем частично) и
/// `foreign` (канал держит не служба — тревога). Отчёт уходит в webview только после той же проверки, что и в
/// клиенте IPC (`parse_ipc_response` + `report_info`), и заново сериализуется здесь; с диска ничего не читается.
pub type Answer = serde_json::Value;

pub fn only(state: &str) -> Answer {
    serde_json::json!({ "state": state })
}

#[cfg(windows)]
pub fn report_answer(reply: guardian_ipc::pipe::ReportReply) -> Answer {
    use guardian_ipc::pipe::ReportReply;
    match reply {
        ReportReply::Answer(info) => {
            let mut a = only(guardian_ipc::state_code(info.state));
            if let Some(p) = info.progress {
                a["progress"] = p.into();
            }
            match info.report.as_ref().map(serde_json::to_value) {
                Some(Ok(r)) => a["report"] = r,
                // Отчёт не сериализовался — «не удалось получить»: частично не показываем.
                Some(Err(_)) => return only("unavailable"),
                None => {}
            }
            a
        }
        ReportReply::Unavailable => only("unavailable"),
        ReportReply::Foreign => only("foreign"),
    }
}

/// Ответ UI на `enable_firewall`: `{"state": итог}` — код `ActionOutcome` службы (`done`, `no_permission`, …), а
/// также `unavailable` (результат неизвестен — это не «готово») и `foreign`.
#[cfg(windows)]
pub fn action_answer(
    reply: guardian_ipc::pipe::ServiceReply<guardian_ipc::ActionOutcome>,
) -> Answer {
    service_answer(reply.map(serde_json::to_value), |v| match v {
        serde_json::Value::String(s) => Some(only(&s)),
        _ => None,
    })
}

/// Ответ UI на `action_log`: `{"state": "log", "log": [ActionRecord…]}` (записи уже прошли схему в клиенте IPC)
/// либо `unavailable`/`foreign`.
#[cfg(windows)]
pub fn log_answer(
    reply: guardian_ipc::pipe::ServiceReply<Vec<guardian_ipc::ActionRecord>>,
) -> Answer {
    service_answer(reply.map(serde_json::to_value), |v| {
        v.is_array()
            .then(|| serde_json::json!({ "state": "log", "log": v }))
    })
}

#[cfg(windows)]
fn service_answer(
    reply: guardian_ipc::pipe::ServiceReply<serde_json::Result<serde_json::Value>>,
    shape: impl FnOnce(serde_json::Value) -> Option<Answer>,
) -> Answer {
    use guardian_ipc::pipe::ServiceReply;
    match reply {
        ServiceReply::Answer(v) => v
            .ok()
            .and_then(shape)
            .unwrap_or_else(|| only("unavailable")),
        ServiceReply::Unavailable => only("unavailable"),
        ServiceReply::Foreign => only("foreign"),
    }
}
