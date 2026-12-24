//! Полная проверка по запросу десктопа (T-0022): этапы с отменой между ними, прогресс, ограничение частоты и ответы
//! на команды отчёта (`latest_report`, `rescan`, `cancel_scan`).
//!
//! Кто угодно из локальных пользователей консоли может слать `rescan` и `cancel_scan`, поэтому ими нельзя ни
//! нагрузить машину, ни бесконечно срывать проверку ([`Control`]):
//! - проверка одна: `rescan` во время проверки не запускает вторую, а отвечает «уже идёт» (запросы сливаются);
//! - следующая проверка — не раньше [`MIN_INTERVAL`] после *окончания* прошлой (завершённой, отменённой или
//!   упавшей): доля времени, которую проверки могут занять, ограничена сверху, сколько бы запросов ни пришло;
//! - отмена не сбрасывает интервал, а проверка, следующая за отменённой, отменить нельзя до её завершения: по
//!   «отмена сразу после старта» нельзя держать машину без отчёта — каждая вторая проверка доходит до конца;
//! - сама проверка идёт в отдельном потоке, поток обслуживания канала лишь запускает её и читает готовое
//!   (`service_status` не ждёт проверку). Паника сборщика не оставляет службу «вечно проверяющей».
//!
//! Отмена — флаг, который проверяется между этапами: этап, который уже идёт, дорабатывает (прерывать сборщики
//! посреди системного вызова небезопасно). Отменённая проверка отчёта не заменяет.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use crate::anonymize::Identity;
use crate::clock;
use crate::firewall::FirewallStatus;
use crate::network::{self, Analysis};
use crate::part::ReportPart;
use crate::process::{self, ProcessInfo};
use crate::programs::{self, Inventory};
use crate::report_state::{LiveReport, Parts};
use crate::security_center::ThirdParty;
use guardian_ipc::{ReportAnswer, ReportBackend};
use guardian_shared_types::{Component, Error, ReportState, ScanReport};
use std::collections::HashSet;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Минимальный интервал между полными проверками по запросу: от окончания прошлой до старта следующей.
pub const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Идущая проверка: флаг отмены и прогресс (0–100), общие с потоком проверки.
#[derive(Clone, Default)]
pub struct Run {
    pub cancel: Arc<AtomicBool>,
    pub progress: Arc<AtomicU8>,
}

/// Чем кончилась последняя проверка.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Last {
    Never,
    Done,
    Canceled,
    Failed,
}

#[derive(Debug)]
pub enum Begin {
    Started(Run),
    AlreadyRunning,
    TooOften,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CancelResult {
    Requested,
    NotRunning,
    /// Проверка идёт, но отменить её нельзя: она следует за отменённой (см. описание модуля).
    Refused,
}

impl std::fmt::Debug for Run {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Run")
    }
}

struct Active {
    run: Run,
    cancelable: bool,
}

#[derive(Default)]
struct Inner {
    active: Option<Active>,
    ended: Option<Instant>,
    /// Прошлая проверка отменена: следующую отменить нельзя.
    protect_next: bool,
    last: Option<Last>,
}

/// Правила запуска и отмены проверок. Время передаёт вызывающий — правила проверяются без ожидания.
pub struct Control {
    inner: Mutex<Inner>,
    interval: Duration,
}

impl Default for Control {
    fn default() -> Self {
        Self::new(MIN_INTERVAL)
    }
}

impl Control {
    pub fn new(interval: Duration) -> Self {
        Self {
            inner: Mutex::default(),
            interval,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn begin(&self, now: Instant) -> Begin {
        let mut g = self.lock();
        if g.active.is_some() {
            return Begin::AlreadyRunning;
        }
        if g.ended
            .is_some_and(|t| now.saturating_duration_since(t) < self.interval)
        {
            return Begin::TooOften;
        }
        let run = Run::default();
        let cancelable = !g.protect_next;
        g.active = Some(Active {
            run: run.clone(),
            cancelable,
        });
        Begin::Started(run)
    }

    pub fn cancel(&self) -> CancelResult {
        match &self.lock().active {
            None => CancelResult::NotRunning,
            Some(a) if a.cancelable => {
                a.run.cancel.store(true, Ordering::Relaxed);
                CancelResult::Requested
            }
            Some(_) => CancelResult::Refused,
        }
    }

    pub fn end(&self, now: Instant, outcome: Last) {
        let mut g = self.lock();
        g.active = None;
        g.ended = Some(now);
        g.last = Some(outcome);
        // Защита снимается только после завершённой проверки: упавшая защищённая не делает следующую отменяемой
        // (иначе отмена + сбой снимали бы защиту).
        match outcome {
            Last::Canceled => g.protect_next = true,
            Last::Done => g.protect_next = false,
            Last::Failed | Last::Never => {}
        }
    }

    /// Прогресс идущей проверки; `None` — проверка не идёт.
    pub fn progress(&self) -> Option<u32> {
        self.lock()
            .active
            .as_ref()
            .map(|a| u32::from(a.run.progress.load(Ordering::Relaxed)))
    }

    pub fn last(&self) -> Last {
        self.lock().last.unwrap_or(Last::Never)
    }
}

pub enum Outcome {
    Done(Parts),
    Canceled,
    Failed,
}

/// Выполняет `n` этапов по порядку; перед каждым смотрит флаг отмены. Ошибка этапа (событие не прошло схему) —
/// проверка не удалась, а не «чисто». Отмена после последнего этапа уже ничего не отменяет: данные собраны целиком.
pub fn run_stages(
    n: usize,
    mut stage: impl FnMut(usize, &mut Parts) -> Result<(), Error>,
    run: &Run,
) -> Outcome {
    let mut parts = Parts::default();
    for i in 0..n {
        if run.cancel.load(Ordering::Relaxed) {
            return Outcome::Canceled;
        }
        run.progress
            .store(u8::try_from(i * 100 / n).unwrap_or(100), Ordering::Relaxed);
        if stage(i, &mut parts).is_err() {
            return Outcome::Failed;
        }
    }
    run.progress.store(100, Ordering::Relaxed);
    Outcome::Done(parts)
}

/// Вклад брандмауэра. Как в CLI: компонент отмечен «проверен» всегда — «не удалось проверить» отражено событием
/// внутри `to_events_with`, а сборка отчёта снимает отметку у компонента с таким событием.
pub fn firewall_part(
    status: &FirewallStatus,
    third_party: ThirdParty,
    now: &str,
    new_id: impl FnMut() -> String,
) -> Result<ReportPart, Error> {
    Ok(ReportPart {
        events: status.to_events_with(third_party, now, new_id)?,
        checked: Some(Component::Firewall),
        incomplete: None,
    })
}

/// Программы, процессы и сетевые соединения → вклады в отчёт. Только через `programs::report_part`,
/// `process::report_part` и `network::report_part`: `Err` сборщика и закрытые процессы чужих сеансов не дают
/// отметку «проверен».
///
/// В отчёт идёт **полный** результат анализа соединений, а не `network::fresh()`: `scan` получает пустое
/// множество «виденного» при каждой проверке, поэтому одно и то же необычное соединение есть в каждом отчёте
/// подряд. `fresh()` — только для уведомлений «появилось новое».
pub fn inventory_parts(
    programs: io::Result<Inventory>,
    procs: io::Result<Vec<ProcessInfo>>,
    scan: impl FnOnce(&[ProcessInfo], &mut HashSet<String>) -> io::Result<Analysis>,
    now: &str,
    id: &Identity,
    mut new_id: impl FnMut() -> String,
) -> Result<Vec<ReportPart>, Error> {
    let net = match &procs {
        Ok(list) => scan(list, &mut HashSet::new()),
        Err(_) => Err(io::Error::other("нет списка процессов")),
    };
    // Пути процессов видны не у большинства (LocalService) — «чисто» по соединениям утверждать нельзя.
    let hidden = procs.as_ref().is_ok_and(|l| process::is_incomplete(l));
    Ok(vec![
        programs::report_part(programs, now, &mut new_id)?,
        network::report_part(net, hidden, now, id, &mut new_id)?,
        process::report_part(procs, now, &mut new_id)?,
    ])
}

/// Идентификатор отчёта. Источник случайных чисел недоступен — пустая строка не пройдёт схему, проверка упадёт
/// (fail closed), а не выдаст отчёт с предсказуемым идентификатором.
pub fn new_id() -> String {
    guardian_ipc::new_uuid().unwrap_or_default()
}

type Job = dyn Fn(&Run) -> Outcome + Send + Sync;
type OnReport = dyn Fn(&ScanReport) + Send + Sync;

struct Shared {
    control: Control,
    live: Arc<LiveReport>,
    job: Box<Job>,
    on_report: Box<OnReport>,
}

/// Ответы службы на команды отчёта. Дёшево клонируется (общее состояние).
#[derive(Clone)]
pub struct Scanner(Arc<Shared>);

impl Scanner {
    /// `job` — сама проверка (в службе — [`win::full_scan`]), `on_report` — что сделать с завершённым отчётом
    /// (в службе — сохранить в журнал отчётов; ошибки обработчик глотает сам).
    pub fn new(live: Arc<LiveReport>, job: Box<Job>, on_report: Box<OnReport>) -> Self {
        Self::with_interval(live, job, on_report, MIN_INTERVAL)
    }

    /// То же с другим минимальным интервалом (тесты; в службе — [`MIN_INTERVAL`]).
    pub fn with_interval(
        live: Arc<LiveReport>,
        job: Box<Job>,
        on_report: Box<OnReport>,
        interval: Duration,
    ) -> Self {
        Self(Arc::new(Shared {
            control: Control::new(interval),
            live,
            job,
            on_report,
        }))
    }

    pub fn live(&self) -> &Arc<LiveReport> {
        &self.0.live
    }

    /// Тело потока проверки. Что бы ни случилось (в том числе паника), проверка помечается оконченной.
    fn execute(&self, run: Run) {
        let sh = &self.0;
        let last = catch_unwind(AssertUnwindSafe(|| match (sh.job)(&run) {
            Outcome::Canceled => Last::Canceled,
            Outcome::Failed => Last::Failed,
            Outcome::Done(parts) => match sh.live.complete(parts, &clock::now(), new_id) {
                Ok(report) => {
                    (sh.on_report)(&report);
                    Last::Done
                }
                Err(_) => Last::Failed,
            },
        }))
        .unwrap_or(Last::Failed);
        sh.control.end(Instant::now(), last);
    }

    /// Ждёт окончания идущей проверки (для тестов и остановки службы).
    pub fn wait_idle(&self, limit: Duration) -> bool {
        let end = Instant::now() + limit;
        while self.0.control.progress().is_some() {
            if Instant::now() >= end {
                return false;
            }
            thread::sleep(Duration::from_millis(5));
        }
        true
    }
}

impl ReportBackend for Scanner {
    fn latest_report(&self) -> ReportAnswer {
        let sh = &self.0;
        // Сначала состояние проверки, потом отчёт: `complete()` всегда раньше `end()`. Если проверка кончится между
        // чтениями, отчёт окажется новее состояния («идёт», с новым отчётом) — но не наоборот («report» со старым).
        let (progress, last) = (sh.control.progress(), sh.control.last());
        let report = sh.live.latest().map(|r| (*r).clone());
        let (state, progress) = match (progress, last) {
            (Some(p), _) => (ReportState::ScanRunning, Some(p)),
            // Отменённая или упавшая проверка не выдаётся за завершённую; прежний полный отчёт, если он есть,
            // приложен как есть — со своей датой.
            (None, Last::Canceled) => (ReportState::ScanCanceled, None),
            (None, Last::Failed) => (ReportState::ScanFailed, None),
            (None, _) if report.is_some() => (ReportState::Report, None),
            (None, _) => (ReportState::NoReport, None),
        };
        ReportAnswer {
            state,
            report,
            progress,
        }
    }

    fn rescan(&self) -> ReportAnswer {
        let sh = &self.0;
        match sh.control.begin(Instant::now()) {
            Begin::AlreadyRunning => ReportAnswer {
                state: ReportState::ScanRunning,
                report: None,
                progress: sh.control.progress(),
            },
            Begin::TooOften => ReportAnswer::state(ReportState::TooOften),
            Begin::Started(run) => {
                let me = self.clone();
                let spawned = thread::Builder::new()
                    .name("guardian-scan".into())
                    .spawn(move || me.execute(run));
                if spawned.is_err() {
                    sh.control.end(Instant::now(), Last::Failed);
                    return ReportAnswer::state(ReportState::ScanFailed);
                }
                ReportAnswer {
                    state: ReportState::ScanStarted,
                    report: None,
                    progress: Some(0),
                }
            }
        }
    }

    fn cancel_scan(&self) -> ReportAnswer {
        let sh = &self.0;
        match sh.control.cancel() {
            CancelResult::Requested => ReportAnswer::state(ReportState::ScanCanceled),
            CancelResult::NotRunning => ReportAnswer::state(ReportState::NotRunning),
            CancelResult::Refused => ReportAnswer {
                state: ReportState::ScanRunning,
                report: None,
                progress: sh.control.progress(),
            },
        }
    }
}

#[cfg(windows)]
pub use win::full_scan;

#[cfg(windows)]
mod win {
    use super::*;
    use crate::com::ComSecurity;
    use crate::security_center::{self, Kind, SecurityCenter};
    use crate::{autostart, defender, firewall, windows_update};

    /// Этапы: Defender и Центр безопасности; брандмауэр; Windows Update; автозагрузка; программы, процессы и
    /// соединения.
    const STAGES: usize = 5;

    /// Полная проверка: те же сборщики и тот же порядок, что у CLI, но результат — вклады для `LiveReport`.
    /// Под службой HKCU не собирается (T-0080): пользовательская автозагрузка и программы — «не проверено».
    /// `&ComSecurity` — доказательство, что безопасность COM процесса уже задана (`com::init`).
    pub fn full_scan(com: &'static ComSecurity, live: &LiveReport, run: &Run) -> Outcome {
        let now = clock::now();
        let ident = Identity::from_system();
        let mut wsc: Option<SecurityCenter> = None;
        run_stages(
            STAGES,
            |i, parts| {
                match i {
                    0 => {
                        let w = security_center::collect(com, &ident);
                        let host = security_center::host();
                        let d = defender::collect(com);
                        let checked = d.is_ok().then_some(Component::Defender);
                        let events = match d {
                            Ok(s) => {
                                s.to_events_with(w.third_party(Kind::Antivirus), host, &now, new_id)
                            }
                            Err(e) => defender::events_from_check(Err(e), &now, new_id),
                        }?;
                        parts.other.push(ReportPart {
                            events,
                            checked,
                            incomplete: None,
                        });
                        wsc = Some(w);
                    }
                    1 => {
                        let f = firewall::collect(com);
                        let at = live.stamp();
                        let third = wsc
                            .as_ref()
                            .map_or(ThirdParty::Unknown, |w| w.third_party(Kind::Firewall));
                        parts.firewall = Some((at, firewall_part(&f, third, &now, new_id)?));
                    }
                    2 => {
                        let u = windows_update::collect();
                        let checked = u.is_ok().then_some(Component::WindowsUpdate);
                        parts.other.push(ReportPart {
                            events: windows_update::events_from_check(u, &now, new_id)?,
                            checked,
                            incomplete: None,
                        });
                    }
                    3 => {
                        // ponytail: каждая проверка — базовая линия (`prev = None`): «появилось» между проверками
                        // не сообщается, только сбой источника. Сравнение со снимком — когда появится хранилище снимков (F004).
                        let snap = autostart::collect();
                        parts.other.push(ReportPart {
                            events: autostart::diff_events(None, &snap, &now, &ident, new_id)?,
                            checked: Some(Component::Autostart),
                            incomplete: autostart::incomplete(),
                        });
                    }
                    _ => parts.other.extend(inventory_parts(
                        programs::collect(),
                        process::collect(&ident),
                        network::scan,
                        &now,
                        &ident,
                        new_id,
                    )?),
                }
                Ok(())
            },
            run,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> Instant {
        Instant::now()
    }

    #[test]
    fn second_request_during_scan_is_merged_not_duplicated() {
        let c = Control::default();
        assert!(matches!(c.begin(t0()), Begin::Started(_)));
        assert!(matches!(c.begin(t0()), Begin::AlreadyRunning));
        assert!(matches!(c.begin(t0()), Begin::AlreadyRunning));
    }

    #[test]
    fn next_scan_waits_min_interval_after_the_end_of_previous() {
        let c = Control::default();
        let start = t0();
        assert!(matches!(c.begin(start), Begin::Started(_)));
        // Проверка шла долго: интервал считается от окончания, а не от старта.
        let end = start + Duration::from_secs(300);
        c.end(end, Last::Done);
        assert!(matches!(c.begin(end), Begin::TooOften));
        assert!(matches!(
            c.begin(end + MIN_INTERVAL - Duration::from_secs(1)),
            Begin::TooOften
        ));
        assert!(matches!(c.begin(end + MIN_INTERVAL), Begin::Started(_)));
    }

    #[test]
    fn cancel_does_not_reset_interval() {
        let c = Control::default();
        let start = t0();
        let Begin::Started(run) = c.begin(start) else {
            panic!("не запустилась")
        };
        assert_eq!(c.cancel(), CancelResult::Requested);
        assert!(run.cancel.load(Ordering::Relaxed));
        c.end(start, Last::Canceled);
        assert!(matches!(c.begin(start), Begin::TooOften));
    }

    #[test]
    fn scan_after_a_canceled_one_cannot_be_canceled_until_it_ends() {
        let c = Control::default();
        let mut now = t0();
        assert_eq!(c.cancel(), CancelResult::NotRunning);
        for _ in 0..3 {
            // Отменяемая проверка → отменена.
            assert!(matches!(c.begin(now), Begin::Started(_)));
            assert_eq!(c.cancel(), CancelResult::Requested);
            c.end(now, Last::Canceled);
            now += MIN_INTERVAL;
            // Следующая — защищена: сколько бы отмен ни пришло, она дойдёт до конца.
            let Begin::Started(run) = c.begin(now) else {
                panic!("не запустилась")
            };
            assert_eq!(c.cancel(), CancelResult::Refused);
            assert_eq!(c.cancel(), CancelResult::Refused);
            assert!(!run.cancel.load(Ordering::Relaxed));
            c.end(now, Last::Done);
            now += MIN_INTERVAL;
        }
    }

    #[test]
    fn failed_protected_scan_keeps_the_protection() {
        let c = Control::default();
        let mut now = t0();
        assert!(matches!(c.begin(now), Begin::Started(_)));
        assert_eq!(c.cancel(), CancelResult::Requested);
        c.end(now, Last::Canceled);
        now += MIN_INTERVAL;
        // Защищённая проверка упала — следующая всё ещё защищена.
        assert!(matches!(c.begin(now), Begin::Started(_)));
        c.end(now, Last::Failed);
        now += MIN_INTERVAL;
        assert!(matches!(c.begin(now), Begin::Started(_)));
        assert_eq!(c.cancel(), CancelResult::Refused);
        // После завершённой защита снята.
        c.end(now, Last::Done);
        now += MIN_INTERVAL;
        assert!(matches!(c.begin(now), Begin::Started(_)));
        assert_eq!(c.cancel(), CancelResult::Requested);
    }

    #[test]
    fn stages_run_in_order_and_stop_between_stages_on_cancel() {
        let run = Run::default();
        let mut seen = vec![];
        let out = run_stages(
            4,
            |i, _| {
                seen.push(i);
                if i == 1 {
                    run.cancel.store(true, Ordering::Relaxed); // отмена, пока идёт этап 1
                }
                Ok(())
            },
            &run,
        );
        // Этап 1 доработал, этап 2 не начат.
        assert!(matches!(out, Outcome::Canceled));
        assert_eq!(seen, [0, 1]);
        assert_eq!(run.progress.load(Ordering::Relaxed), 25);
    }

    #[test]
    fn finished_scan_reports_full_progress_and_stage_error_is_failure() {
        let run = Run::default();
        assert!(matches!(
            run_stages(3, |_, _| Ok(()), &run),
            Outcome::Done(_)
        ));
        assert_eq!(run.progress.load(Ordering::Relaxed), 100);
        let bad = |i: usize, _: &mut Parts| {
            if i == 1 {
                Err(guardian_shared_types::Subject::new(String::new(), None, None).unwrap_err())
            } else {
                Ok(())
            }
        };
        assert!(matches!(
            run_stages(3, bad, &Run::default()),
            Outcome::Failed
        ));
    }
}
