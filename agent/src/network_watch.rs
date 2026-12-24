//! Перепроверка брандмауэра при смене сети (T-0026). Профиль брандмауэра, действующий для сети, меняется вместе с
//! сетью (домашняя → публичная Wi-Fi), поэтому оценка «профиль неактивен / выключен» старее смены сети устаревает.
//!
//! Источник смены — Network List Manager (NLM), только чтение: раз в несколько секунд читается «отпечаток» подключённых
//! сетей (идентификатор, категория публичная/частная/доменная, связность). Имена сетей и адреса не читаются и дальше
//! отпечатка (и его сравнения в памяти) не идут. Отпечаток изменился — это «событие смены сети».
//!
//! Почему не push-подписка `INetworkEvents`: `com::init` пускает входящие COM-вызовы только от SYSTEM, а события
//! доставляет `netprofm` (LocalService) — на `Advise` NLM отвечает `E_ACCESSDENIED` (проверено в CI). Разрешить
//! входящие вызовы от `netprofm` значит ослабить безопасность COM всего процесса — это решение владельца и ревью
//! безопасности, не часть этой задачи. Опрос идёт исходящими вызовами под нашими параметрами COM и ничего не ослабляет.
//!
//! Реакция вынесена в чистые функции [`poll_loop`] и [`run_loop`]: тесты проверяют их без реальной сети (изменение
//! отпечатка → событие; серия событий сворачивается в одну перепроверку; без событий перепроверка идёт раз в
//! `max_age`). Живую смену сети проверит лаборатория (#95). Сбор — существующий `firewall::collect(&ComSecurity)`.
//!
//! Запрос WMI в перепроверке ограничен по времени ([`crate::scan::RECHECK_TIMEOUT`]) тем же механизмом, что этапы
//! полной проверки, но с отдельным местом ([`crate::scan::Rechecks`]): зависший запрос не занимает этапы проверки
//! службы. Зависший поток не убивается; пока он жив, новый не запускается — живых потоков перепроверки не больше
//! одного. Перепроверка не удалась — в `publish` приходит `Failed`: прежний результат больше не свежий; место занято — `Busy`, то же самое.
// data-inventory: DI-020 (docs/DATA_INVENTORY.md)

use std::sync::mpsc::{Receiver, RecvTimeoutError};
use std::time::Duration;

/// Цикл реакции: ждёт событие смены сети; серия событий в пределах `debounce` — одна перепроверка. Без событий
/// дольше `max_age` перепроверяет сама. Завершается, когда все отправители закрыты (после последней перепроверки,
/// если событие уже было получено).
pub fn run_loop<T>(
    rx: &Receiver<()>,
    debounce: Duration,
    max_age: Duration,
    mut recheck: impl FnMut() -> T,
    mut publish: impl FnMut(T),
) {
    loop {
        match rx.recv_timeout(max_age) {
            Ok(()) => {
                // Смена сети приходит пачкой (удаление, добавление, свойства): ждём, пока она затихнет.
                let mut closed = false;
                loop {
                    match rx.recv_timeout(debounce) {
                        Ok(()) => {}
                        Err(RecvTimeoutError::Timeout) => break,
                        Err(RecvTimeoutError::Disconnected) => {
                            closed = true;
                            break;
                        }
                    }
                }
                publish(recheck());
                if closed {
                    return;
                }
            }
            Err(RecvTimeoutError::Timeout) => publish(recheck()),
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Опрашивает источник отпечатка каждые `interval`; при изменении шлёт событие в `tx`. `read` вернул `None` (не
/// удалось прочитать) — тик пропускается, прежний отпечаток сохраняется. Первый отпечаток — база, не событие.
/// Завершается, когда `stop` закрыт или получил сообщение, либо закрыт `tx`.
pub fn poll_loop<T: PartialEq>(
    stop: &Receiver<()>,
    interval: Duration,
    mut read: impl FnMut() -> Option<T>,
    tx: &std::sync::mpsc::Sender<()>,
) {
    let mut prev = read();
    while let Err(RecvTimeoutError::Timeout) = stop.recv_timeout(interval) {
        let Some(cur) = read() else { continue };
        if prev.as_ref().is_some_and(|p| *p != cur) && tx.send(()).is_err() {
            return;
        }
        prev = Some(cur);
    }
}

#[cfg(windows)]
pub use win::{start, Watcher};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::com::ComSecurity;
    use crate::scan::{Got, Recheck, Rechecks, RECHECK_TIMEOUT};
    use guardian_shared_types::Error;
    use std::sync::mpsc::{self, Sender};
    use std::sync::Arc;
    use std::thread::{self, JoinHandle};
    use windows::Win32::Networking::NetworkListManager::{
        INetwork, INetworkListManager, NetworkListManager, NLM_ENUM_NETWORK_CONNECTED,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER,
    };

    /// Отпечаток подключённых сетей: (идентификатор, категория, связность), отсортирован. Без имён и адресов.
    type Fingerprint = Vec<(u128, i32, i32)>;

    fn fingerprint(nlm: &INetworkListManager) -> windows::core::Result<Fingerprint> {
        // SAFETY: обычные исходящие вызовы COM к живому объекту NLM; буфер Next — массив из одного Option<INetwork>.
        let list = unsafe { nlm.GetNetworks(NLM_ENUM_NETWORK_CONNECTED)? };
        let mut out = Vec::new();
        loop {
            let mut one: [Option<INetwork>; 1] = [None];
            let mut got = 0u32;
            // S_FALSE (меньше запрошенного) — не ошибка: смотрим на `got`.
            unsafe { list.Next(&mut one, Some(&mut got))? };
            let (1, Some(n)) = (got, one[0].take()) else {
                break;
            };
            let id = unsafe { n.GetNetworkId()? };
            let cat = unsafe { n.GetCategory()? };
            let con = unsafe { n.GetConnectivity()? };
            out.push((id.to_u128(), cat.0, con.0));
            if out.len() >= 256 {
                break; // защита от бесконечного перечисления
            }
        }
        out.sort_unstable();
        Ok(out)
    }

    /// Опрос NLM и поток перепроверки. Drop останавливает оба потока и ждёт их.
    pub struct Watcher {
        stop: Option<Sender<()>>,
        /// Держит канал событий открытым, даже если опрос не запустился: перепроверка по таймеру не должна гаснуть.
        keep: Option<Sender<()>>,
        /// HRESULT, если NLM создать не удалось: работает только перепроверка по таймеру (`max_age`).
        pub nlm_error: Option<i32>,
        threads: Vec<JoinHandle<()>>,
    }

    impl Drop for Watcher {
        fn drop(&mut self) {
            drop(self.keep.take());
            drop(self.stop.take()); // опрос завершится → закроется канал событий → завершится перепроверка
            join_within(self.threads.drain(..), STOP_WAIT);
        }
    }

    /// Сколько остановка службы ждёт потоки: поток перепроверки ждёт запрос WMI до `RECHECK_TIMEOUT` (дольше
    /// остановки), и зависший вызов не должен срывать остановку и удаление через MSI. Не дождавшийся поток
    /// отпускается (процесс службы всё равно завершается).
    const STOP_WAIT: Duration = Duration::from_secs(8);

    fn join_within(threads: impl Iterator<Item = JoinHandle<()>>, limit: Duration) {
        let end = std::time::Instant::now() + limit;
        for t in threads {
            while !t.is_finished() && std::time::Instant::now() < end {
                thread::sleep(Duration::from_millis(20));
            }
            if t.is_finished() {
                let _ = t.join();
            }
        }
    }

    /// Запускает опрос NLM каждые `interval`; при смене сети (а также раз в `max_age`) вызывает `recheck` (сбор
    /// брандмауэра) в потоке с пределом [`RECHECK_TIMEOUT`] и передаёт результат в `publish`; `Failed` — сбор завис
    /// или упал, `Busy` — поток прежнего сбора ещё жив (публикуется так же, как `Failed`) (`publish` получает и метку начала перепроверки). Если NLM не создался, перепроверка по таймеру всё равно работает,
    /// причина — в `Watcher::nlm_error`. `&ComSecurity` гарантирует, что безопасность COM процесса уже задана
    /// (`com::init`), до первого COM-вызова отсюда.
    pub fn start<T: Send + 'static>(
        _com: &'static ComSecurity,
        interval: Duration,
        debounce: Duration,
        max_age: Duration,
        recheck: impl Fn() -> Result<T, Error> + Send + Sync + 'static,
        stamp: impl Fn() -> u64 + Send + 'static,
        mut publish: impl FnMut(u64, Got<T>) + Send + 'static,
    ) -> Watcher {
        let (tx, rx) = mpsc::channel::<()>();
        let keep = tx.clone();
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let (ready_tx, ready_rx) = mpsc::channel::<Result<(), i32>>();
        // NLM создаётся в потоке опроса (COM-объект не передаётся между потоками); результат создания — сюда.
        let poller = thread::spawn(move || {
            // SAFETY: активация COM-класса в процессе, где COM уже инициализирован (MTA, `com::init`).
            let nlm: INetworkListManager = match unsafe {
                CoCreateInstance(
                    &NetworkListManager,
                    None,
                    CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER,
                )
            } {
                Ok(n) => n,
                Err(e) => {
                    let _ = ready_tx.send(Err(e.code().0));
                    return;
                }
            };
            let _ = ready_tx.send(Ok(()));
            poll_loop(&stop_rx, interval, || fingerprint(&nlm).ok(), &tx);
        });
        let nlm_error = match ready_rx.recv() {
            Ok(Ok(())) => None,
            Ok(Err(hr)) => Some(hr),
            Err(_) => Some(-1),
        };
        let worker = thread::spawn(move || {
            let (recheck, places) = (Arc::new(recheck), Rechecks::default());
            let bounded = || {
                let recheck = recheck.clone();
                // Метка — начало перепроверки: при отказе свежесть считается от неё, а не от момента отказа.
                let started = stamp();
                (
                    started,
                    places.run(Recheck::Firewall, RECHECK_TIMEOUT, move || recheck()),
                )
            };
            run_loop(&rx, debounce, max_age, bounded, |(at, got)| {
                publish(at, got)
            })
        });
        Watcher {
            stop: Some(stop_tx),
            keep: Some(keep),
            nlm_error,
            threads: vec![poller, worker],
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn stuck_thread_does_not_hold_up_the_stop() {
            let stuck = thread::spawn(|| thread::sleep(Duration::from_secs(30)));
            let quick = thread::spawn(|| {});
            let t = std::time::Instant::now();
            join_within([stuck, quick].into_iter(), Duration::from_millis(300));
            assert!(t.elapsed() < Duration::from_secs(5));
        }

        /// Опрос стартует, отпечаток читается, остановка не виснет (смену сети в CI не вызвать — лаборатория #95).
        #[test]
        fn nlm_poll_starts_reads_and_stops() {
            let com = crate::com::init().expect("COM");
            let nlm: INetworkListManager = unsafe {
                CoCreateInstance(
                    &NetworkListManager,
                    None,
                    CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER,
                )
            }
            .expect("NLM");
            let fp = fingerprint(&nlm).expect("отпечаток сетей");
            assert!(fp.len() < 256);
            let w = start(
                com,
                Duration::from_millis(20),
                Duration::from_millis(10),
                Duration::from_secs(3600),
                || Ok(()),
                || 0,
                |_, _| {},
            );
            assert_eq!(w.nlm_error, None, "NLM создан");
            std::thread::sleep(Duration::from_millis(100));
            drop(w);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;
    use std::thread;

    const D: Duration = Duration::from_millis(40);
    const FOREVER: Duration = Duration::from_secs(3600);

    #[test]
    fn burst_of_network_events_gives_one_recheck() {
        let (tx, rx) = mpsc::channel();
        for _ in 0..5 {
            tx.send(()).unwrap();
        }
        drop(tx);
        let (mut calls, mut got) = (0, vec![]);
        run_loop(
            &rx,
            D,
            FOREVER,
            || {
                calls += 1;
                calls
            },
            |v| got.push(v),
        );
        assert_eq!((calls, got), (1, vec![1]));
    }

    #[test]
    fn each_separate_change_rechecks_with_fresh_result() {
        let (tx, rx) = mpsc::channel();
        let (out_tx, out_rx) = mpsc::channel();
        let h = thread::spawn(move || {
            let mut n = 0;
            run_loop(
                &rx,
                D,
                FOREVER,
                || {
                    n += 1;
                    n
                },
                |v| out_tx.send(v).unwrap(),
            )
        });
        tx.send(()).unwrap();
        assert_eq!(out_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 1);
        tx.send(()).unwrap();
        assert_eq!(out_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 2);
        drop(tx);
        h.join().unwrap();
        assert!(out_rx.try_recv().is_err());
    }

    #[test]
    fn no_events_means_no_recheck_until_max_age() {
        let (tx, rx) = mpsc::channel::<()>();
        let (out_tx, out_rx) = mpsc::channel();
        let h = thread::spawn(move || {
            run_loop(
                &rx,
                D,
                Duration::from_millis(60),
                || 7,
                |v| out_tx.send(v).unwrap(),
            )
        });
        // События не приходят (например, COM отклонил вызовы NLM): оценка всё равно обновляется по сроку.
        assert_eq!(out_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 7);
        assert_eq!(out_rx.recv_timeout(Duration::from_secs(5)).unwrap(), 7);
        drop(tx);
        h.join().unwrap();
    }

    #[test]
    fn closed_channel_without_events_ends_without_recheck() {
        let (tx, rx) = mpsc::channel::<()>();
        drop(tx);
        run_loop(&rx, D, FOREVER, || panic!("перепроверка не нужна"), |()| ());
    }

    #[test]
    fn changed_fingerprint_is_an_event_first_read_is_baseline() {
        let (stop_tx, stop_rx) = mpsc::channel::<()>();
        let (tx, rx) = mpsc::channel();
        let mut reads = vec![Some(1), Some(1), None, Some(2), Some(2), Some(3)].into_iter();
        let h = thread::spawn(move || {
            poll_loop(
                &stop_rx,
                Duration::from_millis(5),
                || reads.next().unwrap_or(Some(3)),
                &tx,
            )
        });
        // Изменения 1→2 и 2→3 — два события; пропущенное чтение (None) и повтор значения событий не дают.
        assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok());
        assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok());
        thread::sleep(Duration::from_millis(40));
        drop(stop_tx);
        h.join().unwrap();
        assert!(rx.try_recv().is_err());
    }
}
