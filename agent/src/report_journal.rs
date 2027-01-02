//! Политика записи отчётов на диск (T-0092, условия ревью безопасности PR #169). Хранилище ([`ReportStore`]) только
//! пишет и чистит; здесь решается, *когда* писать:
//! - обычно — не чаще раза в [`MIN_SAVE_GAP`];
//! - вне очереди — если статус стал хуже или появилась новая находка high/critical; таких записей не более
//!   [`URGENT_MAX`] за [`MIN_SAVE_GAP`], чтобы колебания статуса не писали на диск без конца;
//! - при остановке службы — последний ещё не сохранённый отчёт ([`Journal::flush_on_stop`]), но не дольше заданного
//!   предела: SCM ждёт. Сбой или нехватка времени — фиксированная строка в журнал, без данных отчёта.
//!
//! Данные отчёта в журнал не попадают: `log` принимает только `&'static str`. События в отчёте уже прошли
//! `anonymize::event`; сюда приходит готовый `ScanReport`, и новых полей с путями или персональными данными нет.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use crate::owner::OwnedReport;
use crate::report_store::{ReportStore, MIN_SAVE_GAP};
use guardian_shared_types::{ReportStatus, ScanReport, Severity};
use std::collections::{HashSet, VecDeque};
use std::path::PathBuf;
use std::sync::{mpsc, Arc, Mutex, PoisonError, TryLockError};
use std::time::{Duration, Instant, SystemTime};

/// Внеочередных записей за [`MIN_SAVE_GAP`].
pub const URGENT_MAX: usize = 6;

/// Пауза между попытками взять замок при остановке службы.
const STOP_RETRY: Duration = Duration::from_millis(50);

type LogFn = dyn Fn(&'static str) + Send + Sync;

#[derive(Default)]
struct State {
    last_save: Option<Instant>,
    urgent: VecDeque<Instant>,
    /// Статус и серьёзные находки предыдущего увиденного отчёта: с ним сравнивается следующий.
    seen: Option<(ReportStatus, HashSet<String>)>,
    /// Отчёт, не попавший на диск (ждёт окна или упала запись).
    pending: Option<OwnedReport>,
}

pub struct Journal {
    dir: PathBuf,
    log: Box<LogFn>,
    state: Mutex<State>,
}

fn rank(s: ReportStatus) -> u8 {
    match s {
        ReportStatus::Ok => 0,
        ReportStatus::Attention => 1,
        ReportStatus::Risk => 2,
    }
}

/// Находки high/critical: правило + компонент + метка субъекта. `event_id` в ключ не входит: он новый в каждой
/// проверке, и та же находка считалась бы новой каждый раз. `subject_label` должен быть устойчив между проверками
/// (`anonymize` не добавляет соль), по той же причине.
fn serious(r: &ScanReport) -> HashSet<String> {
    r.findings()
        .iter()
        .filter(|f| matches!(f.severity(), Severity::High | Severity::Critical))
        .map(|f| {
            format!(
                "{}|{:?}|{:?}",
                f.rule_id(),
                f.component(),
                f.subject_label()
            )
        })
        .collect()
}

impl Journal {
    pub fn new(
        dir: impl Into<PathBuf>,
        log: impl Fn(&'static str) + Send + Sync + 'static,
    ) -> Self {
        Self {
            dir: dir.into(),
            log: Box::new(log),
            state: Mutex::new(State::default()),
        }
    }

    fn write(&self, report: &OwnedReport) -> bool {
        let store = ReportStore::new(&self.dir);
        let ok = store.save_owned(report).is_ok();
        let _ = store.prune(SystemTime::now());
        ok
    }

    /// Новый завершённый отчёт. Сбой записи не ломает проверку; метка окна — только после успешной записи.
    pub fn offer(&self, report: &OwnedReport, now: Instant) {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let cur = (report.whole().status(), serious(report.whole()));
        let worse = st
            .seen
            .as_ref()
            .is_some_and(|(s, f)| rank(cur.0) > rank(*s) || cur.1.iter().any(|k| !f.contains(k)));
        st.seen = Some(cur);
        while st
            .urgent
            .front()
            .is_some_and(|t| now.duration_since(*t) >= MIN_SAVE_GAP)
        {
            st.urgent.pop_front();
        }
        let regular = st
            .last_save
            .is_none_or(|t| now.duration_since(t) >= MIN_SAVE_GAP);
        let urgent = worse && !regular && st.urgent.len() < URGENT_MAX;
        if !regular && !urgent {
            st.pending = Some(report.clone());
            return;
        }
        if self.write(report) {
            st.last_save = Some(now);
            if urgent {
                st.urgent.push_back(now);
            }
            st.pending = None;
        } else {
            st.pending = Some(report.clone());
            (self.log)("report: not saved");
        }
    }

    /// При остановке службы: сохраняет последний несохранённый отчёт, ждёт не дольше `limit` в сумме (замок и
    /// запись). Запись идёт в отдельном потоке: если она зависла, остановка не ждёт (поток завершится вместе с
    /// процессом).
    pub fn flush_on_stop(&self, limit: Duration) {
        let start = Instant::now();
        // try_lock с повторами: короткий участок `offer` переждём, а зависшую под замком запись — не дольше `limit`.
        let taken = loop {
            match self.state.try_lock() {
                Ok(mut st) => break st.pending.take(),
                Err(TryLockError::Poisoned(e)) => break e.into_inner().pending.take(),
                Err(TryLockError::WouldBlock) => {
                    let left = limit.saturating_sub(start.elapsed());
                    if left.is_zero() {
                        (self.log)("report: not saved on stop");
                        return;
                    }
                    std::thread::sleep(left.min(STOP_RETRY));
                }
            }
        };
        let Some(report) = taken else {
            return;
        };
        let (tx, rx) = mpsc::channel();
        let dir = self.dir.clone();
        let report = Arc::new(report);
        let spawned = std::thread::Builder::new().spawn(move || {
            let _ = tx.send(ReportStore::new(dir).save_owned(&report).is_ok());
        });
        if spawned.is_err() || rx.recv_timeout(limit.saturating_sub(start.elapsed())) != Ok(true) {
            (self.log)("report: not saved on stop");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::{InfectionAssessment, ReportFinding, SchemaVersion};
    use std::fs;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn id(n: usize) -> String {
        format!("{n:08x}-2222-4222-8222-222222222222")
    }

    fn report(n: usize, status: ReportStatus) -> OwnedReport {
        ScanReport::new(
            SchemaVersion::V20,
            id(n),
            "2026-12-20T10:05:00Z".into(),
            100,
            status,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            InfectionAssessment::NotAssessed,
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .into()
    }

    fn with_finding(n: usize, rule: &str, sev: &str, component: &str) -> OwnedReport {
        let f: ReportFinding = serde_json::from_str(&format!(
            r#"{{"rule_id":"{rule}","severity":"{sev}","component":"{component}","event_id":"{}","points":0}}"#,
            id(n + 1000)
        ))
        .unwrap();
        ScanReport::new(
            SchemaVersion::V20,
            id(n),
            "2026-12-20T10:05:00Z".into(),
            100,
            ReportStatus::Ok,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![f],
            InfectionAssessment::NotAssessed,
            None,
            None,
            None,
            None,
        )
        .unwrap()
        .into()
    }

    fn setup(tag: &str) -> (PathBuf, Journal, Arc<AtomicUsize>) {
        let d = std::env::temp_dir().join(format!("guardian-journal-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let logs = Arc::new(AtomicUsize::new(0));
        let l = logs.clone();
        let j = Journal::new(&d, move |_| {
            l.fetch_add(1, Ordering::SeqCst);
        });
        (d, j, logs)
    }

    fn count(d: &PathBuf) -> usize {
        fs::read_dir(d).unwrap().count()
    }

    #[test]
    fn worse_status_is_saved_at_once() {
        let (d, j, _) = setup("worse");
        let t = Instant::now();
        j.offer(&report(1, ReportStatus::Ok), t);
        j.offer(&report(2, ReportStatus::Ok), t); // не хуже, окно закрыто
        assert_eq!(count(&d), 1);
        j.offer(&report(3, ReportStatus::Risk), t);
        assert_eq!(count(&d), 2);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn new_high_or_critical_finding_is_saved_at_once() {
        let (d, j, _) = setup("finding");
        let t = Instant::now();
        j.offer(&report(1, ReportStatus::Ok), t);
        j.offer(&with_finding(2, "r.a", "medium", "firewall"), t);
        assert_eq!(count(&d), 1);
        j.offer(&with_finding(3, "r.a", "high", "firewall"), t);
        assert_eq!(count(&d), 2);
        // Та же находка повторно — не «новая».
        j.offer(&with_finding(4, "r.a", "high", "firewall"), t);
        assert_eq!(count(&d), 2);
        j.offer(&with_finding(5, "r.b", "critical", "firewall"), t);
        assert_eq!(count(&d), 3);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn same_finding_with_new_event_ids_is_not_new_but_other_component_is() {
        let (d, j, _) = setup("event-id");
        let t = Instant::now();
        j.offer(&with_finding(1, "r.a", "high", "firewall"), t);
        // Те же правило и компонент, другой event_id в каждой проверке.
        j.offer(&with_finding(2, "r.a", "high", "firewall"), t);
        j.offer(&with_finding(3, "r.a", "high", "firewall"), t);
        assert_eq!(count(&d), 1);
        j.offer(&with_finding(4, "r.a", "high", "defender"), t);
        assert_eq!(count(&d), 2);
        j.offer(&with_finding(5, "r.b", "high", "defender"), t);
        assert_eq!(count(&d), 3);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn flapping_status_stays_within_urgent_budget() {
        let (d, j, _) = setup("flap");
        let t = Instant::now();
        j.offer(&report(0, ReportStatus::Ok), t);
        for n in 1..=50 {
            let s = if n % 2 == 1 {
                ReportStatus::Risk
            } else {
                ReportStatus::Ok
            };
            j.offer(&report(n, s), t);
        }
        assert_eq!(count(&d), 1 + URGENT_MAX);
        // Окно прошло — бюджет и обычная запись снова доступны.
        j.offer(&report(99, ReportStatus::Risk), t + MIN_SAVE_GAP);
        assert_eq!(count(&d), 2 + URGENT_MAX);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn last_unsaved_report_is_saved_on_stop() {
        let (d, j, logs) = setup("stop");
        let t = Instant::now();
        j.offer(&report(1, ReportStatus::Ok), t);
        j.offer(&report(2, ReportStatus::Ok), t); // только в памяти
        assert_eq!(count(&d), 1);
        j.flush_on_stop(Duration::from_secs(5));
        assert_eq!(count(&d), 2);
        assert!(d.join(format!("report-{}.json", id(2))).exists());
        assert_eq!(logs.load(Ordering::SeqCst), 0);
        // Нечего сохранять — ничего не делаем.
        j.flush_on_stop(Duration::from_secs(5));
        assert_eq!(count(&d), 2);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn failed_save_on_stop_logs_fixed_line_only() {
        let (d, j, logs) = setup("stop-fail");
        let t = Instant::now();
        j.offer(&report(1, ReportStatus::Ok), t);
        j.offer(&report(2, ReportStatus::Ok), t);
        fs::remove_dir_all(&d).unwrap(); // каталога нет — запись упадёт
        j.flush_on_stop(Duration::from_secs(5));
        assert_eq!(logs.load(Ordering::SeqCst), 1);
    }

    /// Поток держит замок состояния `hold`, как `offer`; `flush_on_stop` вызывается, пока замок занят.
    fn stop_while_locked(j: &Journal, hold: Duration, limit: Duration) -> Duration {
        let (tx, rx) = mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(move || {
                let _guard = j.state.lock().unwrap();
                tx.send(()).unwrap();
                std::thread::sleep(hold);
            });
            rx.recv().unwrap();
            let start = Instant::now();
            j.flush_on_stop(limit);
            start.elapsed()
        })
    }

    #[test]
    fn stop_during_short_offer_keeps_last_report() {
        let (d, j, logs) = setup("stop-busy");
        let t = Instant::now();
        j.offer(&report(1, ReportStatus::Ok), t);
        j.offer(&report(2, ReportStatus::Ok), t);
        stop_while_locked(&j, Duration::from_millis(200), Duration::from_secs(5));
        assert!(d.join(format!("report-{}.json", id(2))).exists());
        assert_eq!(logs.load(Ordering::SeqCst), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn stop_gives_up_after_total_limit() {
        let (d, j, logs) = setup("stop-limit");
        let t = Instant::now();
        j.offer(&report(1, ReportStatus::Ok), t);
        j.offer(&report(2, ReportStatus::Ok), t);
        let limit = Duration::from_millis(300);
        let waited = stop_while_locked(&j, Duration::from_secs(3), limit);
        assert!(
            waited >= limit && waited < Duration::from_secs(2),
            "{waited:?}"
        );
        assert_eq!(count(&d), 1);
        assert_eq!(logs.load(Ordering::SeqCst), 1);
        fs::remove_dir_all(d).unwrap();
    }
}
