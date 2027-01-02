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

/// Ответ UI на `enable_firewall`: `{"state": код}` — итог помощника исправлений (`done`, `not_effective`,
/// `rolled_back`, …, коды `ActionOutcome`), `cancelled` (отказ в окне UAC, ничего не изменено), `not_started`
/// (помощник не запустился), `unknown` (итог неизвестен — это не «готово»).
pub fn action_answer(launch: guardian_ipc::fix::Launch) -> Answer {
    use guardian_ipc::fix::Launch;
    match launch {
        Launch::Finished(o) => match serde_json::to_value(o) {
            Ok(serde_json::Value::String(s)) => only(&s),
            _ => only("unknown"),
        },
        Launch::Cancelled => only("cancelled"),
        Launch::NotStarted => only("not_started"),
        Launch::Unknown => only("unknown"),
    }
}

/// Не чаще одного запуска помощника за это время (и помощник сам не делает действий чаще раза в минуту).
pub const FIX_GAP: std::time::Duration = std::time::Duration::from_secs(60);

/// Предел частоты запуска помощника: `true` — запускать (момент запоминается). Время передаётся снаружи.
pub fn fix_allowed(last: &mut Option<std::time::Instant>, now: std::time::Instant) -> bool {
    if last.is_some_and(|t| now.saturating_duration_since(t) < FIX_GAP) {
        return false;
    }
    *last = Some(now);
    true
}

/// Пауза после окна UAC о согласии (T-0155): отзыв не ждёт [`FIX_GAP`], но скрипт в WebView не засыплет окнами.
pub const PROMPT_GAP: std::time::Duration = std::time::Duration::from_secs(5);

/// Одно окно UAC одновременно и не раньше `gap` после закрытия прошлого; иначе `too_often`, `run` не вызывается.
pub fn one_prompt(
    closed: &std::sync::Mutex<Option<std::time::Instant>>,
    gap: std::time::Duration,
    run: impl FnOnce() -> Answer,
) -> Answer {
    use std::sync::TryLockError;
    let mut closed = match closed.try_lock() {
        Ok(g) => g,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => return only("too_often"),
    };
    if closed.is_some_and(|t| t.elapsed() < gap) {
        return only("too_often");
    }
    let answer = run();
    *closed = Some(std::time::Instant::now());
    answer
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

/// Ответ UI на `history`: `{"state": "history", "history": History}` (уже прошла схему в клиенте IPC) либо
/// `unavailable`/`foreign`.
#[cfg(windows)]
pub fn history_answer(reply: guardian_ipc::pipe::ServiceReply<guardian_ipc::History>) -> Answer {
    service_answer(reply.map(serde_json::to_value), |v| {
        v.is_object()
            .then(|| serde_json::json!({ "state": "history", "history": v }))
    })
}

/// Ответ UI на `forget_device`: `{"state": "forgotten" | "none" | "failed"}` (код `CloudDevice`) либо
/// `unavailable`/`foreign`.
#[cfg(windows)]
pub fn forget_answer(
    reply: guardian_ipc::pipe::ServiceReply<guardian_ipc::CloudDeviceState>,
) -> Answer {
    service_answer(reply.map(serde_json::to_value), |v| v.as_str().map(only))
}

/// Ответ UI на `threat_data`: `{"state": "on" | "off"}` либо `unavailable`/`foreign`.
#[cfg(windows)]
pub fn threat_data_answer(reply: guardian_ipc::pipe::ServiceReply<bool>) -> Answer {
    service_answer(reply.map(serde_json::to_value), |v| {
        v.as_bool().map(|on| only(if on { "on" } else { "off" }))
    })
}

/// Категория из аргументов `notifications_on` и `notifications_off`: ровно `{"category": код}`. Лишний ключ (например,
/// «подтверждено») — отказ.
#[cfg(windows)]
pub fn choice(args: &serde_json::Value) -> Option<guardian_ipc::NotificationChoice> {
    let args = args.as_object().filter(|a| a.len() == 1)?;
    serde_json::from_value(args.get("category")?.clone()).ok()
}

/// Выключение (T-0196): к службе (`send`) обращаемся только после согласия в системном окне (`confirm`).
pub fn turn_off(confirm: impl FnOnce() -> bool, send: impl FnOnce() -> Answer) -> Answer {
    if confirm() {
        send()
    } else {
        only("cancelled")
    }
}

/// Ответ UI об уведомлениях: `{"state": "ok", "off": [{"category", "since"}…]}` — что выключено по словам службы; отказ —
/// `not_saved` (запись в журнал не удалась, настройка прежняя), `too_often`; иначе `unavailable`/`foreign`.
#[cfg(windows)]
pub fn off_answer(
    reply: guardian_ipc::pipe::ServiceReply<Result<Vec<guardian_ipc::Off>, guardian_ipc::Refusal>>,
) -> Answer {
    use guardian_ipc::{pipe::ServiceReply, Refusal};
    match reply {
        ServiceReply::Answer(Ok(off)) => match serde_json::to_value(off) {
            Ok(off) => serde_json::json!({ "state": "ok", "off": off }),
            Err(_) => only("unavailable"),
        },
        ServiceReply::Answer(Err(Refusal::NotSaved)) => only("not_saved"),
        ServiceReply::Answer(Err(Refusal::TooOften)) => only("too_often"),
        ServiceReply::Answer(Err(_)) | ServiceReply::Unavailable => only("unavailable"),
        ServiceReply::Foreign => only("foreign"),
    }
}

/// Выключенные категории из [`off_answer`]; `None` — служба их не назвала.
pub fn off_categories(answer: &Answer) -> Option<Vec<String>> {
    let off = answer.get("off")?.as_array()?;
    let name = |o: &serde_json::Value| o["category"].as_str().map(str::to_owned);
    Some(off.iter().filter_map(name).collect())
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
