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
//! Этапы изолированы ([`Steps`]): каждый идёт в своём потоке и отдаёт готовый вклад, общее состояние проверки
//! меняет только поток проверки. Ошибка схемы, паника или зависание этапа дольше предела ([`WMI_TIMEOUT`],
//! [`STAGE_TIMEOUT`]) — `check_failed` только его компоненту, остальные этапы идут дальше и отчёт сохраняется.
//! Данные сборщиков частично контролируют посторонние программы: текст ошибки или паники этапа никуда не пишется.
//!
//! Отмена — флаг: он проверяется перед этапом и пока проверка ждёт этап (в том числе запрос WMI). Зависший поток
//! не убивается (прерывать сборщик посреди системного вызова небезопасно) — его бросают, он доработает сам.
//! Брошенные потоки не копятся без предела: живых потоков этапов не больше [`MAX_STAGE_THREADS`] на службу, при
//! исчерпании этап сразу даёт `check_failed`, пока зависшие не завершатся. Отменённая проверка отчёта не заменяет.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use crate::anonymize::Identity;
use crate::clock;
use crate::firewall::FirewallStatus;
use crate::network::{self, Analysis};
use crate::part::{self, ReportPart};
use crate::process::{self, ProcessInfo};
use crate::programs::{self, Inventory};
use crate::report_state::{LiveReport, Parts};
use crate::security_center::ThirdParty;
use guardian_ipc::{ReportAnswer, ReportBackend};
use guardian_shared_types::{Component, Error, ReportState, ScanReport};
use std::collections::HashSet;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Минимальный интервал между полными проверками по запросу: от окончания прошлой до старта следующей.
pub const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Предел этапа с запросами WMI (Центр безопасности, Defender, брандмауэр); обычно они идут секунды.
pub const WMI_TIMEOUT: Duration = Duration::from_secs(30);
/// Предел остальных этапов (реестр, файлы задач, процессы, проверка подписей у соединений).
pub const STAGE_TIMEOUT: Duration = Duration::from_secs(300);
/// Живых потоков этапов на службу, включая брошенные зависшими. Этапы идут по одному, так что зависнуть может не
/// больше `MAX_STAGE_THREADS` потоков; дальше этапы сразу дают `check_failed`, пока зависшие не завершатся.
pub const MAX_STAGE_THREADS: usize = 4;
/// Как часто ожидание этапа смотрит на флаг отмены.
const POLL: Duration = Duration::from_millis(20);

/// Идущая проверка: флаг отмены и прогресс (0–100), общие с потоком проверки. `threads` — счётчик живых потоков
/// этапов, общий для всех проверок одного [`Control`] (см. [`MAX_STAGE_THREADS`]).
#[derive(Clone, Default)]
pub struct Run {
    pub cancel: Arc<AtomicBool>,
    pub progress: Arc<AtomicU8>,
    pub threads: Arc<AtomicUsize>,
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
    threads: Arc<AtomicUsize>,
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
            threads: Arc::default(),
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
        let run = Run {
            threads: self.threads.clone(),
            ..Run::default()
        };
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

/// Почему проверка прервана целиком (сбой одного этапа её не прерывает).
#[derive(Debug)]
pub enum Stop {
    Canceled,
    /// Не собралось даже событие `check_failed` (нет источника случайных чисел) — fail closed.
    Failed,
}

impl From<Error> for Stop {
    fn from(_: Error) -> Self {
        Stop::Failed
    }
}

/// Место в [`MAX_STAGE_THREADS`]: освобождается, когда поток этапа кончился (как угодно, в том числе паникой).
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Этапы одной проверки по порядку; перед каждым — флаг отмены и прогресс.
pub struct Steps<'a> {
    run: &'a Run,
    total: usize,
    done: usize,
}

impl Steps<'_> {
    /// Этап в своём потоке. `Ok(None)` — этап не удался: ошибка схемы, паника, не уложился в `limit` или живых
    /// потоков этапов уже [`MAX_STAGE_THREADS`] (тогда `work` не запускается). `Err(Canceled)` — отмена до или во
    /// время этапа. Зависший поток не ждут: он доработает сам и освободит место.
    pub fn run<T: Send + 'static>(
        &mut self,
        limit: Duration,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Result<Option<T>, Stop> {
        let run = self.run;
        if run.cancel.load(Ordering::Relaxed) {
            return Err(Stop::Canceled);
        }
        run.progress.store(
            u8::try_from(self.done * 100 / self.total.max(1)).unwrap_or(100),
            Ordering::Relaxed,
        );
        self.done += 1;
        if run.threads.fetch_add(1, Ordering::SeqCst) >= MAX_STAGE_THREADS {
            run.threads.fetch_sub(1, Ordering::SeqCst);
            return Ok(None);
        }
        let slot = Slot(run.threads.clone());
        let (tx, rx) = mpsc::sync_channel(1);
        // Не запустился — замыкание со `slot` уничтожено, место освобождено.
        let spawned = thread::Builder::new()
            .name("guardian-stage".into())
            .spawn(move || {
                let _slot = slot;
                // Паника — сбой этапа; её текст не сохраняется. Проверка могла уйти — тогда отправка не нужна.
                let _ = tx.send(
                    catch_unwind(AssertUnwindSafe(work))
                        .ok()
                        .and_then(Result::ok),
                );
            });
        if spawned.is_err() {
            return Ok(None);
        }
        let deadline = Instant::now() + limit;
        loop {
            if run.cancel.load(Ordering::Relaxed) {
                return Err(Stop::Canceled);
            }
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Ok(None);
            }
            match rx.recv_timeout(left.min(POLL)) {
                Ok(v) => return Ok(v),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return Ok(None),
            }
        }
    }

    /// Этап одного компонента: не удался — `check_failed` этого компонента, а не «проверен» и не «чисто».
    pub fn part(
        &mut self,
        c: Component,
        limit: Duration,
        now: &str,
        work: impl FnOnce() -> Result<ReportPart, Error> + Send + 'static,
    ) -> Result<ReportPart, Stop> {
        match self.run(limit, work)? {
            Some(p) => Ok(p),
            None => Ok(part::failed(c, now, new_id())?),
        }
    }
}

/// Проверка из `total` этапов: `body` проходит их через [`Steps`] и собирает вклады. Отмена после последнего
/// этапа уже ничего не отменяет: данные собраны целиком.
pub fn run_stages(
    run: &Run,
    total: usize,
    body: impl FnOnce(&mut Steps<'_>) -> Result<Parts, Stop>,
) -> Outcome {
    let mut steps = Steps {
        run,
        total,
        done: 0,
    };
    match body(&mut steps) {
        Ok(parts) => {
            run.progress.store(100, Ordering::Relaxed);
            Outcome::Done(parts)
        }
        Err(Stop::Canceled) => Outcome::Canceled,
        Err(Stop::Failed) => Outcome::Failed,
    }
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

/// Программы, процессы и сетевые соединения — три этапа ([`STAGE_TIMEOUT`]) → вклады в отчёт. Только через
/// `programs::report_part`, `process::report_part` и `network::report_part`: `Err` сборщика и закрытые процессы
/// чужих сеансов не дают отметку «проверен». Соединения привязываются к процессам по PID, поэтому без списка
/// процессов они «не удалось проверить»; сбой анализа соединений вклад процессов не трогает.
///
/// В отчёт идёт **полный** результат анализа соединений, а не `network::fresh()`: `scan` получает пустое
/// множество «виденного» при каждой проверке, поэтому одно и то же необычное соединение есть в каждом отчёте
/// подряд. `fresh()` — только для уведомлений «появилось новое».
pub fn inventory_parts(
    steps: &mut Steps<'_>,
    collect_programs: impl FnOnce() -> io::Result<Inventory> + Send + 'static,
    collect_procs: impl FnOnce() -> io::Result<Vec<ProcessInfo>> + Send + 'static,
    scan: impl FnOnce(&[ProcessInfo], &mut HashSet<String>) -> io::Result<Analysis> + Send + 'static,
    now: &str,
    id: Arc<Identity>,
) -> Result<Vec<ReportPart>, Stop> {
    let t = now.to_owned();
    let programs = steps.part(Component::Program, STAGE_TIMEOUT, now, move || {
        programs::report_part(collect_programs(), &t, new_id)
    })?;
    let t = now.to_owned();
    let procs = steps.run(STAGE_TIMEOUT, move || {
        let r = collect_procs();
        let list = r.as_ref().ok().cloned();
        Ok((process::report_part(r, &t, new_id)?, list))
    })?;
    let (process, list) = match procs {
        Some(v) => v,
        None => (part::failed(Component::Process, now, new_id())?, None),
    };
    let t = now.to_owned();
    let network = steps.part(Component::Network, STAGE_TIMEOUT, now, move || {
        let net = match &list {
            Some(l) => scan(l, &mut HashSet::new()),
            None => Err(io::Error::other("нет списка процессов")),
        };
        // Пути процессов видны не у большинства (LocalService) — «чисто» по соединениям утверждать нельзя.
        let hidden = list.as_deref().is_some_and(process::is_incomplete);
        network::report_part(net, hidden, &t, &id, new_id)
    })?;
    Ok(vec![programs, network, process])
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

    /// Этапы: Центр безопасности; Defender; брандмауэр; Windows Update; автозагрузка; программы; процессы;
    /// соединения.
    const STAGES: usize = 8;

    /// Полная проверка: те же сборщики и тот же порядок, что у CLI, но результат — вклады для `LiveReport`.
    /// Под службой HKCU не собирается (T-0080): пользовательская автозагрузка и программы — «не проверено».
    /// `&ComSecurity` — доказательство, что безопасность COM процесса уже задана (`com::init`); потоки этапов входят
    /// в MTA процесса неявно (счётчик MTA держит `com::init`).
    pub fn full_scan(com: &'static ComSecurity, live: &LiveReport, run: &Run) -> Outcome {
        let now = clock::now();
        let ident = Arc::new(Identity::from_system());
        run_stages(run, STAGES, |st| {
            let mut parts = Parts::default();
            // У Центра безопасности нет своего компонента: не прочитан — сторонние продукты «неизвестно» (строже).
            let id = ident.clone();
            let wsc = st
                .run(WMI_TIMEOUT, move || Ok(security_center::collect(com, &id)))?
                .unwrap_or(SecurityCenter::Unavailable);
            let (av, fw) = (
                wsc.third_party(Kind::Antivirus),
                wsc.third_party(Kind::Firewall),
            );

            let t = now.clone();
            parts
                .other
                .push(st.part(Component::Defender, WMI_TIMEOUT, &now, move || {
                    let d = defender::collect(com);
                    let checked = d.is_ok().then_some(Component::Defender);
                    let events = match d {
                        Ok(s) => s.to_events_with(av, security_center::host(), &t, new_id),
                        Err(e) => defender::events_from_check(Err(e), &t, new_id),
                    }?;
                    Ok(ReportPart {
                        events,
                        checked,
                        incomplete: None,
                    })
                })?);

            let t = now.clone();
            let f = st.part(Component::Firewall, WMI_TIMEOUT, &now, move || {
                firewall_part(&firewall::collect(com), fw, &t, new_id)
            })?;
            parts.firewall = Some((live.stamp(), f));

            let t = now.clone();
            parts.other.push(st.part(
                Component::WindowsUpdate,
                STAGE_TIMEOUT,
                &now,
                move || {
                    let u = windows_update::collect();
                    let checked = u.is_ok().then_some(Component::WindowsUpdate);
                    Ok(ReportPart {
                        events: windows_update::events_from_check(u, &t, new_id)?,
                        checked,
                        incomplete: None,
                    })
                },
            )?);

            // ponytail: каждая проверка — базовая линия (`prev = None`): «появилось» между проверками
            // не сообщается, только сбой источника. Сравнение со снимком — когда появится хранилище снимков (F004).
            let (t, id) = (now.clone(), ident.clone());
            parts
                .other
                .push(st.part(Component::Autostart, STAGE_TIMEOUT, &now, move || {
                    autostart::diff_events(None, &autostart::collect(), &t, &id, new_id)
                })?);

            let id = ident.clone();
            parts.other.extend(inventory_parts(
                st,
                programs::collect,
                move || process::collect(&id),
                network::scan,
                &now,
                ident.clone(),
            )?);
            Ok(parts)
        })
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

    fn ok(c: Component) -> Result<ReportPart, Error> {
        Ok(ReportPart {
            checked: Some(c),
            ..ReportPart::default()
        })
    }

    fn schema_error() -> Error {
        guardian_shared_types::Subject::new(String::new(), None, None).unwrap_err()
    }

    const NOW: &str = "2026-12-20T10:00:00Z";
    const LONG: Duration = Duration::from_secs(10);

    #[test]
    fn stages_run_in_order_and_cancel_stops_the_rest() {
        let run = Run::default();
        let seen = Arc::new(Mutex::new(vec![]));
        let out = run_stages(&run, 4, |st| {
            for i in 0..4 {
                let (seen, cancel) = (seen.clone(), run.cancel.clone());
                st.run(LONG, move || {
                    seen.lock().unwrap().push(i);
                    if i == 1 {
                        cancel.store(true, Ordering::Relaxed); // отмена, пока идёт этап 1
                    }
                    Ok(())
                })?;
            }
            Ok(Parts::default())
        });
        assert!(matches!(out, Outcome::Canceled));
        assert_eq!(*seen.lock().unwrap(), [0, 1], "этап 2 не начат");
        assert_eq!(run.progress.load(Ordering::Relaxed), 25);
    }

    #[test]
    fn finished_scan_reports_full_progress() {
        let run = Run::default();
        let out = run_stages(&run, 2, |st| {
            st.run(LONG, || Ok(()))?;
            st.run(LONG, || Ok(()))?;
            Ok(Parts::default())
        });
        assert!(matches!(out, Outcome::Done(_)));
        assert_eq!(run.progress.load(Ordering::Relaxed), 100);
    }

    /// Ошибка схемы и паника этапа — `check_failed` только его компоненту; следующие этапы идут.
    #[test]
    fn schema_error_or_panic_fails_only_its_component() {
        let run = Run::default();
        let Outcome::Done(parts) = run_stages(&run, 3, |st| {
            let mut p = Parts::default();
            p.other
                .push(st.part(Component::Defender, LONG, NOW, || Err(schema_error()))?);
            p.other
                .push(st.part(Component::WindowsUpdate, LONG, NOW, || {
                    panic!("сборщик упал")
                })?);
            p.other
                .push(st.part(Component::Autostart, LONG, NOW, || ok(Component::Autostart))?);
            Ok(p)
        }) else {
            panic!("проверка не завершилась")
        };
        let failed = |c| {
            parts.other.iter().any(|p| {
                p.checked.is_none()
                    && p.events.iter().any(|e| {
                        e.kind() == guardian_shared_types::EventKind::CheckFailed
                            && e.component() == c
                    })
            })
        };
        assert!(failed(Component::Defender) && failed(Component::WindowsUpdate));
        assert!(!failed(Component::Autostart));
        assert_eq!(parts.other[2].checked, Some(Component::Autostart));
        assert_eq!(
            run.threads.load(Ordering::SeqCst),
            0,
            "потоки этапов кончились"
        );
    }

    /// Зависший этап прерывается по пределу времени, отмена действует во время ожидания этапа.
    #[test]
    fn hung_stage_times_out_and_cancel_works_while_waiting() {
        let (release, gate) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let hang = move || {
            let gate = gate.clone();
            move || {
                let _ = gate.lock().unwrap().recv_timeout(LONG);
                ok(Component::Firewall)
            }
        };
        let run = Run::default();
        let t = Instant::now();
        let Outcome::Done(parts) = run_stages(&run, 2, |st| {
            let mut p = Parts::default();
            p.other
                .push(st.part(Component::Firewall, Duration::from_millis(50), NOW, hang())?);
            p.other
                .push(st.part(Component::Autostart, LONG, NOW, || ok(Component::Autostart))?);
            Ok(p)
        }) else {
            panic!("проверка не завершилась")
        };
        assert!(t.elapsed() < LONG, "не ждали зависший этап");
        assert_eq!(parts.other[0].checked, None);
        assert_eq!(parts.other[1].checked, Some(Component::Autostart));

        // Отмена во время зависшего этапа (предел большой).
        let cancel = run.cancel.clone();
        let canceler = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            cancel.store(true, Ordering::Relaxed);
        });
        let t = Instant::now();
        let out = run_stages(&run, 1, |st| {
            st.part(Component::Firewall, LONG, NOW, hang())?;
            Ok(Parts::default())
        });
        assert!(matches!(out, Outcome::Canceled));
        assert!(t.elapsed() < LONG, "отмена не ждала этап");
        canceler.join().unwrap();
        // Зависшие доработали — места освобождены.
        release.send(()).unwrap();
        release.send(()).unwrap();
        let end = Instant::now() + LONG;
        while run.threads.load(Ordering::SeqCst) > 0 && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(run.threads.load(Ordering::SeqCst), 0);
    }

    /// Повторные зависания не копят потоки: живых потоков этапов не больше `MAX_STAGE_THREADS`, лишние этапы
    /// не запускаются и дают `check_failed`; когда зависшие кончились, этапы снова работают.
    #[test]
    fn repeated_hangs_are_bounded_by_max_stage_threads() {
        let (release, gate) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let started = Arc::new(AtomicUsize::new(0));
        let run = Run::default();
        for _ in 0..MAX_STAGE_THREADS + 3 {
            let (gate, started) = (gate.clone(), started.clone());
            let out = run_stages(&run, 1, |st| {
                let p = st.part(
                    Component::Firewall,
                    Duration::from_millis(20),
                    NOW,
                    move || {
                        started.fetch_add(1, Ordering::SeqCst);
                        let _ = gate.lock().unwrap().recv_timeout(LONG);
                        ok(Component::Firewall)
                    },
                )?;
                assert_eq!(p.checked, None, "зависший этап — не «проверен»");
                Ok(Parts::default())
            });
            assert!(matches!(out, Outcome::Done(_)));
            assert!(run.threads.load(Ordering::SeqCst) <= MAX_STAGE_THREADS);
        }
        // Первый поток держит замок, остальные ждут его: запущено не больше предела.
        assert!(started.load(Ordering::SeqCst) <= MAX_STAGE_THREADS);
        assert_eq!(run.threads.load(Ordering::SeqCst), MAX_STAGE_THREADS);
        for _ in 0..MAX_STAGE_THREADS {
            release.send(()).unwrap();
        }
        let end = Instant::now() + LONG;
        while run.threads.load(Ordering::SeqCst) > 0 && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(run.threads.load(Ordering::SeqCst), 0);
        let out = run_stages(&run, 1, |st| {
            assert_eq!(
                st.part(Component::Firewall, LONG, NOW, || ok(Component::Firewall))?
                    .checked,
                Some(Component::Firewall)
            );
            Ok(Parts::default())
        });
        assert!(matches!(out, Outcome::Done(_)));
    }

    /// Все проверки одного `Control` делят счётчик потоков этапов: предел — на службу, а не на проверку.
    #[test]
    fn stage_threads_are_counted_per_control_not_per_run() {
        let c = Control::new(Duration::ZERO);
        let Begin::Started(a) = c.begin(t0()) else {
            panic!("не запустилась")
        };
        c.end(t0(), Last::Done);
        let Begin::Started(b) = c.begin(t0()) else {
            panic!("не запустилась")
        };
        assert!(Arc::ptr_eq(&a.threads, &b.threads));
    }
}
