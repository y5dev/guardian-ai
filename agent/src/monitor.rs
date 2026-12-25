//! Расписание фонового мониторинга (T-0037): проверка после старта, затем раз в [`INTERVAL`] и вскоре после
//! пробуждения. Сама проверка — обычный `rescan` службы (`scan::Scanner`): те же этапы, изоляция сбоев и пределы.
//! Сети расписание не требует: все сборщики читают только этот компьютер.
//!
//! Время сверяется коротким шагом, а не одним долгим ожиданием: ожидание, пережившее сон, не обязано считать время
//! сна. Пропущенные за время сна интервалы не догоняются — проверка одна.

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::{Duration, Instant};

/// Между фоновыми проверками. Нагрузка — тест `tests/background_load.rs` и docs/PERF_BASELINE.md.
pub const INTERVAL: Duration = Duration::from_secs(30 * 60);
/// После запуска службы: не мешать загрузке Windows.
pub const START_DELAY: Duration = Duration::from_secs(2 * 60);
/// После пробуждения: дать службам защиты подняться.
pub const RESUME_DELAY: Duration = Duration::from_secs(60);
/// Проверка не началась (уже идёт или только что кончилась) — повторить.
pub const RETRY: Duration = crate::scan::MIN_INTERVAL;
/// Шаг сверки времени.
pub const TICK: Duration = Duration::from_secs(5);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Signal {
    Resumed,
    Stop,
}

#[derive(Debug, Clone, Copy)]
pub struct Timing {
    pub start: Duration,
    pub interval: Duration,
    pub resume: Duration,
    pub retry: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            start: START_DELAY,
            interval: INTERVAL,
            resume: RESUME_DELAY,
            retry: RETRY,
        }
    }
}

/// Когда следующая проверка. Время передаёт вызывающий — правила проверяются без ожидания.
pub struct Schedule {
    due: Instant,
    timing: Timing,
}

impl Schedule {
    pub fn new(now: Instant) -> Self {
        Self::with(now, Timing::default())
    }

    fn with(now: Instant, timing: Timing) -> Self {
        Self {
            due: now + timing.start,
            timing,
        }
    }

    pub fn due(&self, now: Instant) -> bool {
        now >= self.due
    }

    /// Пробуждение приближает проверку; повторные события того же пробуждения её не отодвигают.
    pub fn resumed(&mut self, now: Instant) {
        self.due = self.due.min(now + self.timing.resume);
    }

    pub fn started(&mut self, now: Instant) {
        self.due = now + self.timing.interval;
    }

    pub fn deferred(&mut self, now: Instant) {
        self.due = now + self.timing.retry;
    }
}

/// Цикл до [`Signal::Stop`] или закрытия канала. `trigger` запускает проверку и отвечает, началась ли она.
pub fn run(
    signals: &Receiver<Signal>,
    tick: Duration,
    timing: Timing,
    mut trigger: impl FnMut() -> bool,
) {
    let mut schedule = Schedule::with(Instant::now(), timing);
    loop {
        match signals.recv_timeout(tick) {
            Ok(Signal::Resumed) => schedule.resumed(Instant::now()),
            Err(RecvTimeoutError::Timeout) => {}
            Ok(Signal::Stop) | Err(RecvTimeoutError::Disconnected) => return,
        }
        if schedule.due(Instant::now()) {
            if trigger() {
                schedule.started(Instant::now());
            } else {
                schedule.deferred(Instant::now());
            }
        }
    }
}
