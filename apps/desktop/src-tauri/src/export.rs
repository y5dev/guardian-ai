//! Экспорт данных с устройства (T-0044, экран «Приватность»): история отчётов за срок хранения (страницы
//! `export_history` службы), журнал действий и настройки — в файл, который пользователь выбрал в окне ядра.
//! Документ пишется постранично, история целиком в памяти не собирается. Отчёты уже прошли схему в клиенте IPC
//! (`parse_ipc_response` + `history_reply`); здесь они только записываются. Сети нет.

use serde_json::Value;
use std::collections::HashSet;
use std::io::Write;

/// Страница истории от службы: отчёты, всего файлов, `offset` следующей страницы.
pub struct Page {
    pub reports: Vec<Value>,
    pub total: u32,
    pub next: Option<u32>,
}

/// Итог запроса страницы: как `ServiceReply` клиента IPC.
pub enum Fetch {
    Page(Page),
    Unavailable,
    Foreign,
}

/// Что записано: отчётов, файлов истории у службы, файлов, которые служба не смогла разобрать.
#[derive(Debug, PartialEq)]
pub struct Summary {
    pub reports: usize,
    pub files: u32,
    pub unreadable: u32,
}

/// Пишет документ экспорта. Ошибка — код для UI: `unavailable`, `foreign` (историю не получить) или `failed`
/// (запись); в файл пользователя пишет через [`save`]. Повтор `report_id` (файлы менялись между страницами) пишется один раз.
pub fn write(
    out: &mut impl Write,
    mut fetch: impl FnMut(u32) -> Fetch,
    log: &Value,
    settings: &Value,
    exported_at: u64,
) -> Result<Summary, &'static str> {
    let w = |out: &mut dyn Write, s: &[u8]| out.write_all(s).map_err(|_| "failed");
    w(out, format!(r#"{{"format":"guardian-ai-export","format_version":1,"exported_at":{exported_at},"history":["#).as_bytes())?;
    let (mut offset, mut seen, mut s) = (
        0,
        HashSet::new(),
        Summary {
            reports: 0,
            files: 0,
            unreadable: 0,
        },
    );
    loop {
        let page = match fetch(offset) {
            Fetch::Page(p) => p,
            Fetch::Unavailable => return Err("unavailable"),
            Fetch::Foreign => return Err("foreign"),
        };
        let files = page.next.unwrap_or(page.total).saturating_sub(offset);
        s.unreadable += files.saturating_sub(page.reports.len() as u32);
        s.files = page.total;
        for r in &page.reports {
            if !seen.insert(r["report_id"].as_str().unwrap_or_default().to_owned()) {
                continue;
            }
            if s.reports > 0 {
                w(out, b",")?;
            }
            w(out, &serde_json::to_vec(r).map_err(|_| "failed")?)?;
            s.reports += 1;
        }
        // Следующая страница всегда дальше (проверено в `history_reply`): цикл конечен.
        match page.next {
            Some(n) if n > offset => offset = n,
            _ => break,
        }
    }
    let tail = serde_json::json!({ "history_files": s.files, "history_unreadable": s.unreadable, "action_log": log, "settings": settings });
    let tail = serde_json::to_string(&tail).map_err(|_| "failed")?;
    w(out, format!("],{}", &tail[1..]).as_bytes())?;
    Ok(s)
}

/// Настройки для файла экспорта: флаги уведомлений ровно четырёх категорий (как `notify.ts` и хук изоляции) и
/// облачная аналитика — выключена: облачная часть не подключена, переключатель недоступен. Иное — `None`.
pub fn settings(notifications: &Value) -> Option<Value> {
    const CATEGORIES: [&str; 4] = ["defender", "firewall", "windows_update", "autostart"];
    let o = notifications.as_object()?;
    let ok = o.len() == CATEGORIES.len()
        && CATEGORIES
            .iter()
            .all(|c| o.get(*c).is_some_and(Value::is_boolean));
    ok.then(|| serde_json::json!({ "notifications": notifications, "cloud_analytics": false }))
}

/// Пишет выгрузку во временный файл рядом с выбранным и только после полной записи и `sync_all` переименовывает
/// его на место выбранного. При сбое удаляется лишь этот временный файл: прежний файл пользователя остаётся цел.
/// Временный файл создаётся только новым (`create_new`, уже существующий файл или ссылку с этим именем не
/// открывает) с неповторяющимся суффиксом — папка может быть общей, чужой файл не перезаписывается и не удаляется.
pub fn save<T>(
    path: &std::path::Path,
    body: impl FnOnce(&mut dyn Write) -> Result<T, &'static str>,
) -> Result<T, &'static str> {
    use std::io::ErrorKind::AlreadyExists;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let (tmp, file) = (0..16)
        .find_map(|n| {
            let mut tmp = path.as_os_str().to_owned();
            tmp.push(format!(".{}-{stamp}-{n}.tmp", std::process::id()));
            let tmp = std::path::PathBuf::from(tmp);
            match std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&tmp)
            {
                Ok(f) => Some(Ok((tmp, f))),
                Err(e) if e.kind() == AlreadyExists => None,
                Err(_) => Some(Err("failed")),
            }
        })
        .unwrap_or(Err("failed"))?;
    // Дальше удаляем только `tmp`: его создал этот вызов.
    let r = (|| {
        let mut out = std::io::BufWriter::new(file);
        let v = body(&mut out)?;
        out.into_inner()
            .map_err(|_| "failed")?
            .sync_all()
            .map_err(|_| "failed")?;
        std::fs::rename(&tmp, path).map_err(|_| "failed")?; // Windows: MoveFileEx с заменой существующего
        Ok(v)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}
