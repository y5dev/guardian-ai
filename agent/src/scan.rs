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
//! Брошенные потоки не копятся без предела: у каждого этапа одно место на службу, и этап узнаётся по ключу
//! ([`Stage`]), а не по номеру в проверке — условный этап не сдвинет чужие места. Если поток этапа от прошлой
//! проверки ещё жив, этап сразу даёт `check_failed` своему компоненту и второй поток не запускает; остальные этапы
//! это не задевает. Живых потоков этапов не больше, чем ключей [`Stage`] (8). Отменённая проверка отчёта не заменяет.
//!
//! Перепроверка брандмауэра при смене сети (T-0100, `network_watch`) делает то же тем же механизмом, но со своими
//! местами ([`Recheck`], [`Rechecks`]): они не делятся с этапами проверки. Живых потоков перепроверки не больше
//! числа ключей [`Recheck`] (1): пока прежний поток висит, новая перепроверка его не дублирует, а прежний результат
//! брандмауэра перестаёт считаться свежим — вместо него `check_failed` ([`recheck_part`]).
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use crate::anonymize::Identity;
use crate::baseline::Baseline;
use crate::clock;
use crate::firewall::FirewallStatus;
use crate::history;
use crate::network::{self, Analysis};
use crate::owner::OwnedReport;
use crate::part::{self, ReportPart};
use crate::process::{self, ProcessInfo};
use crate::programs::{self, Inventory};
use crate::report_state::{LiveReport, Parts};
use crate::security_center::ThirdParty;
use crate::threat_data;
use crate::update_download::Updates;
use guardian_ipc::{ReportAnswer, ReportBackend};
use guardian_rules_engine::vulns;
use guardian_shared_types::{
    Component, Error, History, IncompleteGap, IncompleteReason, InstalledProgram, ReportState,
    ScanReport, UpdateStatus, VulnerabilityCheck,
};
use std::collections::HashSet;
use std::hash::Hash;
use std::io;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

/// Минимальный интервал между полными проверками по запросу: от окончания прошлой до старта следующей.
pub const MIN_INTERVAL: Duration = Duration::from_secs(60);

/// Предел этапа с запросами WMI (Центр безопасности, Defender, брандмауэр); обычно они идут секунды.
pub const WMI_TIMEOUT: Duration = Duration::from_secs(30);
/// Предел перепроверки брандмауэра при смене сети: два запроса WMI (брандмауэр и Центр безопасности).
pub const RECHECK_TIMEOUT: Duration = Duration::from_secs(60);
/// Предел остальных этапов (реестр, файлы задач, процессы, проверка подписей у соединений).
pub const STAGE_TIMEOUT: Duration = Duration::from_secs(300);
/// Как часто ожидание этапа смотрит на флаг отмены.
const POLL: Duration = Duration::from_millis(20);

/// Этапы полной проверки: ключ места потока этапа. Порядок вызовов в проверке на места не влияет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Stage {
    SecurityCenter,
    Defender,
    Firewall,
    Smartscreen,
    WindowsUpdate,
    Autostart,
    Programs,
    Processes,
    Network,
    Vulnerabilities,
}

/// Сколько этапов в проверке (для прогресса): ключи [`Stage`], все безусловные. Места потоков от этого числа и
/// порядка не зависят — они у каждого этапа по его ключу.
pub const STAGES: usize = 10;

/// Ключи мест перепроверки при смене сети — отдельный набор, не пересекающийся с [`Stage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Recheck {
    Firewall,
}

/// Ключи, чей поток ещё жив (в том числе брошенный зависшим). Этапы — общие для всех проверок одного [`Control`].
type Busy<K = Stage> = Arc<Mutex<HashSet<K>>>;

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    // Под этими замками ничего не паникует; отравленный — данные целы, берём как есть.
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Идущая проверка: флаг отмены и прогресс (0–100), общие с потоком проверки, и занятые места этапов.
#[derive(Clone, Default)]
pub struct Run {
    pub cancel: Arc<AtomicBool>,
    pub progress: Arc<AtomicU8>,
    busy: Busy,
}

impl Run {
    /// Сколько потоков этапов сейчас живо (включая брошенные зависшими).
    pub fn stage_threads(&self) -> usize {
        lock(&self.busy).len()
    }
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
    busy: Busy,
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
            busy: Busy::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        lock(&self.inner)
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
            busy: self.busy.clone(),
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

    /// Сколько потоков этапов сейчас живо (включая брошенные зависшими).
    pub fn stage_threads(&self) -> usize {
        lock(&self.busy).len()
    }
}

// Одно значение на проверку и сразу разбирается: упаковка в Box ничего не сбережёт.
#[allow(clippy::large_enum_variant)]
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

/// Место этапа: освобождается, когда его поток кончился (как угодно, в том числе паникой).
struct Slot<K: Hash + Eq + Copy>(Busy<K>, K);

impl<K: Hash + Eq + Copy> Drop for Slot<K> {
    fn drop(&mut self) {
        lock(&self.0).remove(&self.1);
    }
}

/// Итог работы в потоке с пределом: сделано, не удалось (ошибка, паника, предел, поток не запустился) или место
/// занято (поток прежнего вызова жив, `work` не запускался).
#[derive(Debug, PartialEq, Eq)]
pub enum Got<T> {
    Done(T),
    Failed,
    Busy,
}

/// Работа в своём потоке с пределом времени и одним местом на ключ: место занято — `Busy`, `work` не запускается.
/// Ошибка, паника или превышение `limit` — `Failed`; `Err(Canceled)` — отмена. Зависший поток не ждут и не убивают: он доработает сам и освободит место.
fn bounded<K: Hash + Eq + Copy + Send + 'static, T: Send + 'static>(
    busy: &Busy<K>,
    key: K,
    limit: Duration,
    cancel: &AtomicBool,
    work: impl FnOnce() -> Result<T, Error> + Send + 'static,
) -> Result<Got<T>, Stop> {
    if !lock(busy).insert(key) {
        return Ok(Got::Busy);
    }
    let slot = Slot(busy.clone(), key);
    let (tx, rx) = mpsc::sync_channel(1);
    // Не запустился — замыкание со `slot` уничтожено, место освобождено.
    let spawned = thread::Builder::new()
        .name("guardian-stage".into())
        .spawn(move || {
            // Паника — сбой этапа; её текст не сохраняется.
            let got = catch_unwind(AssertUnwindSafe(work))
                .ok()
                .and_then(Result::ok);
            // Место освобождается до отправки: кто получил результат, уже видит место свободным.
            drop(slot);
            // Проверка могла уйти — тогда отправка не нужна.
            let _ = tx.send(got);
        });
    if spawned.is_err() {
        return Ok(Got::Failed);
    }
    let deadline = Instant::now() + limit;
    loop {
        if cancel.load(Ordering::Relaxed) {
            return Err(Stop::Canceled);
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return Ok(Got::Failed);
        }
        match rx.recv_timeout(left.min(POLL)) {
            Ok(v) => return Ok(v.map_or(Got::Failed, Got::Done)),
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Ok(Got::Failed),
        }
    }
}

/// Места потоков перепроверки брандмауэра: свои, не делятся с этапами проверки. Предел — один живой поток на ключ
/// [`Recheck`]; зависший не убивается (прерывать системный вызов небезопасно), новый не запускается, пока он жив.
#[derive(Clone, Default)]
pub struct Rechecks(Busy<Recheck>);

impl Rechecks {
    /// `Failed` — перепроверка не уложилась в `limit` или упала; `Busy` — поток прежней ещё жив, эта не запускалась.
    pub fn run<T: Send + 'static>(
        &self,
        key: Recheck,
        limit: Duration,
        work: impl FnOnce() -> Result<T, Error> + Send + 'static,
    ) -> Got<T> {
        // Отмены у перепроверки нет: остановку службы ограничивает `network_watch` (STOP_WAIT).
        bounded(&self.0, key, limit, &AtomicBool::new(false), work).unwrap_or(Got::Failed)
    }

    /// Сколько потоков перепроверки сейчас живо (включая брошенные зависшими).
    pub fn threads(&self) -> usize {
        lock(&self.0).len()
    }
}

/// Вклад брандмауэра после перепроверки, с меткой свежести. `started` — метка момента начала попытки.
/// Сделано — вклад со своей меткой (взятой сразу после чтения). Не удалось (`Failed`) или место занято (`Busy`,
/// прежняя перепроверка ещё висит) — прежний результат больше не свежий: вместо него `check_failed` («неизвестно», а
/// не «здорово») с меткой начала попытки, а не отказа. Так «здорово», прочитанное до начала попытки, устаревает, а
/// более свежее чтение (метка позже `started`) остаётся; сборка отчёта снимает отметку «проверен».
pub fn recheck_part(
    got: Got<(u64, ReportPart)>,
    started: u64,
    now: &str,
    new_id: impl FnOnce() -> String,
) -> Result<(u64, ReportPart), Error> {
    match got {
        Got::Done(v) => Ok(v),
        Got::Failed | Got::Busy => {
            part::failed(Component::Firewall, now, new_id()).map(|p| (started, p))
        }
    }
}

/// Этапы одной проверки по порядку; перед каждым — флаг отмены и прогресс.
pub struct Steps<'a> {
    run: &'a Run,
    total: usize,
    done: usize,
}

impl Steps<'_> {
    /// Этап в своём потоке. `Ok(None)` — этап не удался: ошибка схемы, паника, не уложился в `limit` или поток
    /// этого же этапа от прошлой проверки ещё жив (тогда `work` не запускается). `Err(Canceled)` — отмена до или во
    /// время этапа. Зависший поток не ждут: он доработает сам и освободит место своего этапа.
    pub fn run<T: Send + 'static>(
        &mut self,
        stage: Stage,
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
        Ok(match bounded(&run.busy, stage, limit, &run.cancel, work)? {
            Got::Done(v) => Some(v),
            Got::Failed | Got::Busy => None,
        })
    }

    /// Этап одного компонента: не удался — `check_failed` этого компонента, а не «проверен» и не «чисто».
    pub fn part(
        &mut self,
        stage: Stage,
        c: Component,
        limit: Duration,
        now: &str,
        work: impl FnOnce() -> Result<ReportPart, Error> + Send + 'static,
    ) -> Result<ReportPart, Stop> {
        match self.run(stage, limit, work)? {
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
        foreign: vec![],
        events: status.to_events_with(third_party, now, new_id)?,
        checked: Some(Component::Firewall),
        incomplete: vec![],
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
    let programs = steps.part(
        Stage::Programs,
        Component::Program,
        STAGE_TIMEOUT,
        now,
        move || programs::report_part(collect_programs(), &t, new_id),
    )?;
    let t = now.to_owned();
    let procs = steps.run(Stage::Processes, STAGE_TIMEOUT, move || {
        let r = collect_procs();
        let list = r.as_ref().ok().cloned();
        Ok((process::report_part(r, &t, new_id)?, list))
    })?;
    let (process, list) = match procs {
        Some(v) => v,
        None => (part::failed(Component::Process, now, new_id())?, None),
    };
    let t = now.to_owned();
    let network = steps.part(
        Stage::Network,
        Component::Network,
        STAGE_TIMEOUT,
        now,
        move || {
            let net = match &list {
                Some(l) => scan(l, &mut HashSet::new()),
                None => Err(io::Error::other("нет списка процессов")),
            };
            // Пути процессов видны не у большинства (LocalService) — «чисто» по соединениям утверждать нельзя.
            let hidden = list.as_deref().is_some_and(process::is_incomplete);
            network::report_part(net, hidden, &t, &id, new_id)
        },
    )?;
    Ok(vec![programs, network, process])
}

/// Идентификатор отчёта. Источник случайных чисел недоступен — пустая строка не пройдёт схему, проверка упадёт
/// (fail closed), а не выдаст отчёт с предсказуемым идентификатором.
pub fn new_id() -> String {
    guardian_ipc::new_uuid().unwrap_or_default()
}

/// Сопоставление программ с загруженными данными (T-0155). `None` — согласия на загрузку нет, в отчёте поля не будет.
/// Перечня программ нет (или этап сбился) — источники «недоступны», а не «уязвимостей нет».
pub fn vulnerabilities(
    dir: &Path,
    programs: Option<&[InstalledProgram]>,
    now: u64,
) -> Result<Option<VulnerabilityCheck>, Error> {
    if !threat_data::consented(dir) {
        return Ok(None);
    }
    let Some(programs) = programs else {
        return vulns::check(&[], None, &[], now).map(Some);
    };
    threat_data::load(dir, programs)
        .map(|(kev, nvd)| vulns::check(programs, kev.as_ref(), &nvd, now))
        .transpose()
}

/// Этап «Уязвимости» полной проверки. Сбой `matching` (ошибка, паника, предел времени) портит только этот раздел:
/// при согласии источники «недоступны», без него поля нет. Отмена останавливает всю проверку, как на любом этапе.
pub fn vulnerability_stage(
    st: &mut Steps<'_>,
    dir: &Path,
    now: u64,
    matching: impl FnOnce() -> Result<Option<VulnerabilityCheck>, Error> + Send + 'static,
) -> Result<Option<VulnerabilityCheck>, Stop> {
    Ok(
        match st.run(Stage::Vulnerabilities, STAGE_TIMEOUT, matching)? {
            Some(v) => v,
            None => vulnerabilities(dir, None, now)?,
        },
    )
}

type Job = dyn Fn(&Run) -> Outcome + Send + Sync;
type OnReport = dyn Fn(&OwnedReport) + Send + Sync;

struct Shared {
    control: Control,
    live: Arc<LiveReport>,
    job: Box<Job>,
    on_report: Box<OnReport>,
    /// База мониторинга, чья отметка о сбросе снимается передачей отчёта приложению.
    baseline: OnceLock<Arc<Baseline>>,
    /// История по сохранённым отчётам (команда `history`).
    history: OnceLock<history::Reader>,
    /// Каталог данных об уязвимостях: по нему отвечает команда `threat_data`.
    threats: OnceLock<PathBuf>,
    /// Обновления программы (команда `update_status`).
    updates: OnceLock<Arc<Updates>>,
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
            baseline: OnceLock::new(),
            history: OnceLock::new(),
            threats: OnceLock::new(),
            updates: OnceLock::new(),
        }))
    }

    /// Повторный вызов ничего не меняет.
    pub fn watch_baseline(&self, baseline: Arc<Baseline>) {
        let _ = self.0.baseline.set(baseline);
    }

    /// Повторный вызов ничего не меняет.
    pub fn watch_history(&self, reader: history::Reader) {
        let _ = self.0.history.set(reader);
    }

    /// Повторный вызов ничего не меняет.
    pub fn watch_threats(&self, dir: PathBuf) {
        let _ = self.0.threats.set(dir);
    }

    /// Повторный вызов ничего не меняет.
    pub fn watch_updates(&self, updates: Arc<Updates>) {
        let _ = self.0.updates.set(updates);
    }

    pub fn live(&self) -> &Arc<LiveReport> {
        &self.0.live
    }

    /// Тело потока проверки. Что бы ни случилось (в том числе паника), проверка помечается оконченной.
    fn execute(&self, run: Run) {
        let sh = &self.0;
        drop(
            crate::cloud_client::CLOUD_BUSY
                .lock()
                .unwrap_or_else(|e| e.into_inner()),
        );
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

    /// Сколько потоков этапов сейчас живо (включая брошенные зависшими).
    pub fn stage_threads(&self) -> usize {
        self.0.control.stage_threads()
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
    fn delivered(&self, report: &ScanReport) {
        let reset = |g: &IncompleteGap| g.reason() == IncompleteReason::BaselineReset;
        if let Some(b) = self.0.baseline.get() {
            if report.incomplete_reasons().iter().any(reset) {
                b.reset_delivered();
            }
            b.events_delivered(report.events(), clock::now_secs());
        }
    }

    fn history(&self, client_sid: &str) -> History {
        match self.0.history.get() {
            Some(h) => h.history(client_sid),
            None => History::new(Vec::new(), Vec::new(), false, None).expect("пустая история"),
        }
    }

    fn updates(&self) -> Option<UpdateStatus> {
        self.0.updates.get().map(|u| u.status())
    }

    fn threat_data(&self) -> bool {
        let dir = self.0.threats.get();
        dir.is_some_and(|d| threat_data::consented(d))
    }

    fn latest_report(&self, client_sid: &str) -> ReportAnswer {
        let sh = &self.0;
        // Сначала состояние проверки, потом отчёт: `complete()` всегда раньше `end()`. Если проверка кончится между
        // чтениями, отчёт окажется новее состояния («идёт», с новым отчётом) — но не наоборот («report» со старым).
        let (progress, last) = (sh.control.progress(), sh.control.last());
        let report = sh.live.latest().map(|r| r.for_viewer(client_sid));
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
    use crate::baseline::Baseline;
    use crate::com::ComSecurity;
    use crate::owner::Owner;
    use crate::security_center::{self, Kind, SecurityCenter};
    use crate::{autostart, defender, firewall, smartscreen, windows_update};
    use guardian_shared_types::IncompleteReason;

    /// Причины `check_failed` Windows Update → журнал службы: только фиксированные имена полей, и только когда набор
    /// изменился с прошлой проверки (журнал не растёт от повторов).
    fn note_windows_update(fields: &[windows_update::UnknownField]) {
        static LAST: Mutex<Vec<windows_update::UnknownField>> = Mutex::new(Vec::new());
        let lines = windows_update::journal_lines(&mut lock(&LAST), fields);
        if !lines.is_empty() {
            let log = crate::log::Log::new(&crate::service::log_dir());
            lines.into_iter().for_each(|l| log.line(l));
        }
    }

    /// Читаются ли под токеном службы сеансы процессов (УГ-13) → журнал службы: фиксированная строка без номеров и
    /// только при изменении.
    fn note_sessions(read: bool) {
        static LAST: Mutex<Option<bool>> = Mutex::new(None);
        if lock(&LAST).replace(read) != Some(read) {
            crate::log::Log::new(&crate::service::log_dir()).line(if read {
                "process: sessions read"
            } else {
                "process: sessions not read"
            });
        }
    }

    /// Вид полей SmartScreen → журнал службы (без значений), только когда он изменился с прошлой проверки.
    fn note_smartscreen(raw: &smartscreen::RawSmartScreen) {
        static LAST: Mutex<Option<[&str; 3]>> = Mutex::new(None);
        let lines = smartscreen::journal_lines(raw);
        if lock(&LAST).replace(lines) != Some(lines) {
            let log = crate::log::Log::new(&crate::service::log_dir());
            lines.into_iter().for_each(|l| log.line(l));
        }
    }

    /// Полная проверка: те же сборщики и тот же порядок, что у CLI, но результат — вклады для `LiveReport`.
    /// Под службой HKCU не собирается (T-0080): пользовательская автозагрузка и программы — «не проверено».
    /// `&ComSecurity` — доказательство, что безопасность COM процесса уже задана (`com::init`); потоки этапов входят
    /// в MTA процесса неявно (счётчик MTA держит `com::init`).
    pub fn full_scan(
        com: &'static ComSecurity,
        live: &LiveReport,
        baseline: &Arc<Baseline>,
        threats: Option<&Path>,
        run: &Run,
    ) -> Outcome {
        let now = clock::now();
        let secs = clock::now_secs();
        let ident = Arc::new(Identity::from_system());
        // Чей это сеанс (УГ-13): номер и SID пользователя консоли до и после сбора.
        let console = || {
            let p = guardian_ipc::pipe::console_user().ok()?;
            Some((p.session, p.user_sid))
        };
        let before = console();
        let session = before.as_ref().map(|(n, _)| *n);
        run_stages(run, STAGES, |st| {
            let mut parts = Parts::default();
            // У Центра безопасности нет своего компонента: не прочитан — сторонние продукты «неизвестно» (строже).
            let id = ident.clone();
            let wsc = st
                .run(Stage::SecurityCenter, WMI_TIMEOUT, move || {
                    Ok(security_center::collect(com, &id))
                })?
                .unwrap_or(SecurityCenter::Unavailable);
            let (av, fw) = (
                wsc.third_party(Kind::Antivirus),
                wsc.third_party(Kind::Firewall),
            );

            // Этап отдаёт и вклад, и сводку (T-0137): оба — из одного чтения. Нет результата — «не удалось проверить»
            // и сводка «неизвестно», а не «выключено».
            let t = now.clone();
            let d = st.run(Stage::Defender, WMI_TIMEOUT, move || {
                let d = defender::collect(com);
                let summary = defender::summary_from_check(&d, av)?;
                let checked = d.is_ok().then_some(Component::Defender);
                let events = match d {
                    Ok(s) => s.to_events_with(av, security_center::host(), &t, new_id),
                    Err(e) => defender::events_from_check(Err(e), &t, new_id),
                }?;
                let part = ReportPart {
                    foreign: vec![],
                    events,
                    checked,
                    incomplete: vec![],
                };
                Ok((part, summary))
            })?;
            let (part, summary) = match d {
                Some(v) => v,
                None => (
                    part::failed(Component::Defender, &now, new_id())?,
                    defender::unknown_summary()?,
                ),
            };
            parts.other.push(part);
            parts.defender = Some(summary);

            let t = now.clone();
            let f = st.part(
                Stage::Firewall,
                Component::Firewall,
                WMI_TIMEOUT,
                &now,
                move || firewall_part(&firewall::collect(com), fw, &t, new_id),
            )?;
            parts.firewall = Some((live.stamp(), f));

            let t = now.clone();
            parts.other.push(st.part(
                Stage::Smartscreen,
                Component::Smartscreen,
                STAGE_TIMEOUT,
                &now,
                move || {
                    let raw = smartscreen::collect();
                    note_smartscreen(&raw);
                    smartscreen::report_part(&raw, &t, new_id)
                },
            )?);

            let t = now.clone();
            parts.other.push(st.part(
                Stage::WindowsUpdate,
                Component::WindowsUpdate,
                STAGE_TIMEOUT,
                &now,
                move || {
                    windows_update::report_part_noting(
                        windows_update::collect(),
                        &t,
                        new_id,
                        note_windows_update,
                    )
                },
            )?);

            let (id, base, who) = (
                ident.clone(),
                baseline.clone(),
                before.clone().map(|(_, sid)| sid),
            );
            parts.other.push(st.part(
                Stage::Autostart,
                Component::Autostart,
                STAGE_TIMEOUT,
                &now,
                move || {
                    autostart::report_part(
                        &base,
                        &autostart::collect(id.system_drive),
                        secs,
                        who.as_deref(),
                        &id,
                        new_id,
                    )
                },
            )?);

            // Перечень нужен и после этапа — для событий о новом ПО. Этап не уложился в предел — событий нет.
            let seen = Arc::new(Mutex::new(None));
            let keep = seen.clone();
            let id = ident.clone();
            let mut inventory = inventory_parts(
                st,
                move || {
                    let r = programs::collect();
                    *lock(&keep) = r.as_ref().ok().cloned();
                    r
                },
                move || process::collect(&id),
                move |list, seen| {
                    if let Some(n) = session {
                        note_sessions(list.iter().any(|p| p.mark.is_some_and(|m| m.session == n)));
                    }
                    network::scan(list, seen, session)
                },
                &now,
                ident.clone(),
            )?;
            let listed = lock(&seen).take();
            if let (Some(inv), Some(part)) = (&listed, inventory.first_mut()) {
                let (events, over) = programs::changes(baseline, inv, secs, &ident, new_id)?;
                part.events.extend(events);
                if over {
                    part.incomplete
                        .push((Component::Program, IncompleteReason::LimitReached));
                }
            }
            parts.other.extend(inventory);
            parts.other.push(baseline.reset_part());

            let clean = listed.map(|i| programs::redacted(&i.programs, &ident));
            if let Some(dir) = threats {
                let owned = dir.to_owned();
                parts.vulnerabilities = vulnerability_stage(st, dir, secs, move || {
                    vulnerabilities(&owned, clean.as_deref(), secs)
                })?;
            }
            let foreign = parts.other.iter().flat_map(|p| p.foreign.clone()).collect();
            parts.owner = Owner::new(Owner::of_session(before, console()), foreign);
            Ok(parts)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn t0() -> Instant {
        Instant::now()
    }

    /// Два PR, добавившие по этапу, сливаются без конфликта: число должно совпадать с перечнем, иначе прогресс врёт.
    #[test]
    fn stages_counts_every_stage() {
        let src = include_str!("scan.rs");
        let body = src.split("pub enum Stage {").nth(1).unwrap();
        let body = body.split('}').next().unwrap();
        let variants = body.lines().filter(|l| l.trim().ends_with(',')).count();
        assert_eq!(variants, STAGES, "{body}");
    }

    #[test]
    fn failed_matching_spoils_only_its_own_section() {
        let dir = std::env::temp_dir().join(format!("guardian-stage-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join(threat_data::CONSENT), threat_data::CONSENT_TEXT).unwrap();
        let mut found = None;
        let mut next = None;
        let outcome = run_stages(&Run::default(), 2, |st| {
            found = vulnerability_stage(st, &dir, 0, || panic!("сбой сопоставления"))?;
            next = st.run(Stage::Network, STAGE_TIMEOUT, || Ok(1))?;
            Ok(Parts::default())
        });
        let _ = std::fs::remove_dir_all(&dir);
        assert!(matches!(outcome, Outcome::Done(_)));
        assert_eq!(next, Some(1));
        let found = found.expect("раздел есть: согласие дано");
        assert!(found.items().is_empty());
        assert!(found
            .sources()
            .iter()
            .all(|s| s.state() == guardian_shared_types::ThreatSourceState::Unavailable));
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
    const ORDER: [Stage; 4] = [
        Stage::Defender,
        Stage::Firewall,
        Stage::Autostart,
        Stage::Programs,
    ];

    #[test]
    fn stages_run_in_order_and_cancel_stops_the_rest() {
        let run = Run::default();
        let seen = Arc::new(Mutex::new(vec![]));
        let out = run_stages(&run, 4, |st| {
            for (i, stage) in ORDER.into_iter().enumerate() {
                let (seen, cancel) = (seen.clone(), run.cancel.clone());
                st.run(stage, LONG, move || {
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
            st.run(Stage::Defender, LONG, || Ok(()))?;
            st.run(Stage::Firewall, LONG, || Ok(()))?;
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
            p.other.push(
                st.part(Stage::Defender, Component::Defender, LONG, NOW, || {
                    Err(schema_error())
                })?,
            );
            p.other.push(st.part(
                Stage::WindowsUpdate,
                Component::WindowsUpdate,
                LONG,
                NOW,
                || panic!("сборщик упал"),
            )?);
            p.other.push(
                st.part(Stage::Autostart, Component::Autostart, LONG, NOW, || {
                    ok(Component::Autostart)
                })?,
            );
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
        assert_eq!(run.stage_threads(), 0, "потоки этапов кончились");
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
            p.other.push(st.part(
                Stage::Firewall,
                Component::Firewall,
                Duration::from_millis(50),
                NOW,
                hang(),
            )?);
            p.other.push(
                st.part(Stage::Autostart, Component::Autostart, LONG, NOW, || {
                    ok(Component::Autostart)
                })?,
            );
            Ok(p)
        }) else {
            panic!("проверка не завершилась")
        };
        assert!(t.elapsed() < LONG, "не ждали зависший этап");
        assert_eq!(parts.other[0].checked, None);
        assert_eq!(parts.other[1].checked, Some(Component::Autostart));
        release.send(()).unwrap();
        wait_free(&run);

        // Отмена во время зависшего этапа (предел большой).
        let cancel = run.cancel.clone();
        let canceler = thread::spawn(move || {
            thread::sleep(Duration::from_millis(50));
            cancel.store(true, Ordering::Relaxed);
        });
        let t = Instant::now();
        let out = run_stages(&run, 1, |st| {
            st.part(Stage::Firewall, Component::Firewall, LONG, NOW, hang())?;
            Ok(Parts::default())
        });
        assert!(matches!(out, Outcome::Canceled));
        assert!(t.elapsed() < LONG, "отмена не ждала этап");
        canceler.join().unwrap();
        // Зависший доработал — место освобождено.
        release.send(()).unwrap();
        wait_free(&run);
    }

    fn wait_free(run: &Run) {
        let end = Instant::now() + LONG;
        while run.stage_threads() > 0 && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(run.stage_threads(), 0, "зависшие потоки не кончились");
    }

    /// WMI завис навсегда: этапы с WMI висят три проверки подряд, а этапы без WMI в каждой из них «проверены».
    /// Потоки не копятся: зависший этап не запускает второй поток, пока жив первый (живых — не больше числа этапов);
    /// когда зависшие кончились, этап снова работает.
    #[test]
    fn hung_wmi_stage_three_scans_in_a_row_fails_only_its_own_stages() {
        let (release, gate) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let hang = Arc::new(AtomicBool::new(true));
        let started = Arc::new(AtomicUsize::new(0));
        let wmi = || {
            let (gate, hang, started) = (gate.clone(), hang.clone(), started.clone());
            move || {
                if hang.load(Ordering::SeqCst) {
                    started.fetch_add(1, Ordering::SeqCst);
                    let _ = gate.lock().unwrap().recv_timeout(LONG);
                }
                ok(Component::Defender)
            }
        };
        let c = Control::new(Duration::ZERO);
        let scan = || {
            let Begin::Started(run) = c.begin(t0()) else {
                panic!("не запустилась")
            };
            // Короткий предел — только пока этап висит: быстрый этап под нагрузкой параллельных тестов не обязан
            // уложиться в 20 мс.
            let limit = if hang.load(Ordering::SeqCst) {
                Duration::from_millis(20)
            } else {
                LONG
            };
            let out = run_stages(&run, 4, |st| {
                let mut p = Parts::default();
                // Центр безопасности: своё место, сбой — сторонние продукты «неизвестно».
                let wsc = wmi();
                let read = st
                    .run(Stage::SecurityCenter, limit, move || wsc().map(|_| ()))?
                    .is_some();
                assert_eq!(read, !hang.load(Ordering::SeqCst));
                p.other
                    .push(st.part(Stage::Defender, Component::Defender, limit, NOW, wmi())?);
                p.other.push(
                    st.part(Stage::Autostart, Component::Autostart, LONG, NOW, || {
                        ok(Component::Autostart)
                    })?,
                );
                p.other
                    .push(st.part(Stage::Programs, Component::Program, LONG, NOW, || {
                        ok(Component::Program)
                    })?);
                Ok(p)
            });
            c.end(t0(), Last::Done);
            assert!(run.stage_threads() <= 4);
            match out {
                Outcome::Done(p) => (p, run),
                _ => panic!("проверка не завершилась"),
            }
        };
        for round in 1..=3 {
            let (p, run) = scan();
            assert_eq!(p.other[0].checked, None, "проверка {round}: Defender висит");
            assert_eq!(
                p.other[1].checked,
                Some(Component::Autostart),
                "проверка {round}"
            );
            assert_eq!(
                p.other[2].checked,
                Some(Component::Program),
                "проверка {round}"
            );
            assert_eq!(
                run.stage_threads(),
                2,
                "проверка {round}: по потоку на зависший этап"
            );
        }
        assert_started(&started, 2, "второй поток этапа не запускался");
        hang.store(false, Ordering::SeqCst);
        release.send(()).unwrap();
        release.send(()).unwrap();
        let end = Instant::now() + LONG;
        while c.stage_threads() > 0 && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(c.stage_threads(), 0, "зависшие потоки не кончились");
        let (p, _) = scan();
        assert_eq!(
            p.other[0].checked,
            Some(Component::Defender),
            "зависшие кончились — этап снова работает"
        );
    }

    /// Запущено ровно `want` зависших потоков. Брошенный поток мог ещё не дойти до счётчика (под нагрузкой его
    /// запускают с задержкой), поэтому ждём `want`, но не дольше `LONG`; больше `want` быть не может — второй поток
    /// этапа не запускается, пока жив первый (это отдельно проверяют счётчики мест).
    fn assert_started(started: &AtomicUsize, want: usize, msg: &str) {
        let end = Instant::now() + LONG;
        while started.load(Ordering::SeqCst) < want && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(started.load(Ordering::SeqCst), want, "{msg}");
    }

    /// Все проверки одного `Control` делят места этапов: предел — на службу, а не на проверку.
    #[test]
    fn stage_slots_are_shared_per_control_not_per_run() {
        let c = Control::new(Duration::ZERO);
        let Begin::Started(a) = c.begin(t0()) else {
            panic!("не запустилась")
        };
        c.end(t0(), Last::Done);
        let Begin::Started(b) = c.begin(t0()) else {
            panic!("не запустилась")
        };
        assert!(Arc::ptr_eq(&a.busy, &b.busy));
    }

    /// Зависший запрос перепроверки: она не ждёт дольше предела и даёт `None`, второй поток не запускается, пока
    /// жив первый (предел — один), места этапов проверки не заняты; когда зависший кончился — перепроверка снова
    /// работает.
    #[test]
    fn hung_recheck_times_out_keeps_one_thread_and_leaves_stage_slots_free() {
        let (release, gate) = mpsc::channel::<()>();
        let gate = Arc::new(Mutex::new(gate));
        let started = Arc::new(AtomicUsize::new(0));
        let c = Control::new(Duration::ZERO);
        let Begin::Started(run) = c.begin(t0()) else {
            panic!("не запустилась")
        };
        let places = Rechecks::default();
        let hang = || {
            let (gate, started) = (gate.clone(), started.clone());
            move || {
                started.fetch_add(1, Ordering::SeqCst);
                let _ = gate.lock().unwrap().recv_timeout(LONG);
                Ok(1)
            }
        };
        let limit = Duration::from_millis(20);
        for i in 0..3 {
            // Первый вызов упирается в предел, следующие видят занятое место: это разные исходы.
            let want = if i == 0 { Got::Failed } else { Got::Busy };
            assert_eq!(places.run(Recheck::Firewall, limit, hang()), want);
            assert_eq!(
                places.threads(),
                1,
                "живых потоков перепроверки не больше одного"
            );
        }
        assert_started(&started, 1, "второй поток не запускался");
        assert_eq!(run.stage_threads(), 0, "места этапов проверки не заняты");
        assert_eq!(c.stage_threads(), 0);
        release.send(()).unwrap();
        let end = Instant::now() + LONG;
        while places.threads() > 0 && Instant::now() < end {
            thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(places.threads(), 0, "зависший поток не кончился");
        assert_eq!(places.run(Recheck::Firewall, LONG, || Ok(7)), Got::Done(7));
    }

    /// Неизвестно ≠ здорово: перепроверка зависла — прежний «проверенный» брандмауэр в отчёте устаревает
    /// (`check_failed`, отметка «проверен» снята), а не остаётся свежим.
    #[test]
    fn hung_recheck_makes_previous_firewall_result_stale() {
        let live = LiveReport::new();
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        let checked = |r: &guardian_shared_types::ScanReport| {
            r.checked_components().contains(&Component::Firewall)
        };
        let healthy = Parts {
            firewall: Some((10, ok(Component::Firewall).unwrap())),
            other: vec![ok(Component::Defender).unwrap()],
            defender: None,
            vulnerabilities: None,
            owner: Default::default(),
        };
        assert!(checked(live.complete(healthy, NOW, id).unwrap().whole()));

        let (_release, gate) = mpsc::channel::<()>();
        let gate = Mutex::new(gate);
        let hung =
            Rechecks::default().run(Recheck::Firewall, Duration::from_millis(20), move || {
                let _ = gate.lock().unwrap().recv_timeout(LONG);
                ok(Component::Firewall).map(|p| (0, p))
            });
        assert!(matches!(hung, Got::Failed));
        // Метка — момент начала перепроверки (20), а не отказа.
        let (at, stale) = recheck_part(hung, 20, NOW, id).unwrap();
        assert_eq!(at, 20, "при отказе метка — начало перепроверки");
        assert_eq!(stale.checked, None);
        let report = live.publish_firewall(at, stale, id).unwrap().unwrap();
        assert!(
            !checked(report.whole()),
            "прежний результат не должен оставаться свежим"
        );
        assert!(!checked(live.latest().unwrap().whole()));
    }

    /// Откат «неизвестно → здорово» невозможен: R1 завис и опубликовал `check_failed`(10), полная проверка прочитала
    /// «здорово»(15), сеть сменилась (R2 — место занято, метка 20): «здорово» из до-смены читается как неизвестное.
    #[test]
    fn busy_recheck_makes_older_healthy_firewall_unknown_but_keeps_newer() {
        let live = LiveReport::new();
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        let checked = |r: &guardian_shared_types::ScanReport| {
            r.checked_components().contains(&Component::Firewall)
        };
        let (at, failed) = recheck_part(Got::Failed, 10, NOW, id).unwrap();
        live.publish_firewall(at, failed, id).unwrap();
        let healthy = |at| Parts {
            firewall: Some((at, ok(Component::Firewall).unwrap())),
            other: vec![ok(Component::Defender).unwrap()],
            defender: None,
            vulnerabilities: None,
            owner: Default::default(),
        };
        assert!(checked(
            live.complete(healthy(15), NOW, id).unwrap().whole()
        ));

        let (at, failed) = recheck_part(Got::Busy, 20, NOW, id).unwrap();
        assert_eq!(at, 20);
        let report = live.publish_firewall(at, failed, id).unwrap().unwrap();
        assert!(!checked(report.whole()), "«здорово»(15) старше попытки(20)");

        // Более свежее «здорово» (25) попытку(20) переживает.
        assert!(checked(
            live.complete(healthy(25), NOW, id).unwrap().whole()
        ));
        let (at, failed) = recheck_part(Got::Busy, 20, NOW, id).unwrap();
        assert!(live.publish_firewall(at, failed, id).unwrap().is_none());
        assert!(checked(live.latest().unwrap().whole()));
    }
}
