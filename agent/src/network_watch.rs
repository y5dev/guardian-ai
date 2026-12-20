//! Перепроверка брандмауэра при смене сети (T-0026). Профиль брандмауэра, действующий для сети, меняется вместе с
//! сетью (домашняя → публичная Wi-Fi), поэтому оценка «профиль неактивен / выключен» старее смены сети устаревает.
//! Источник событий — Network List Manager (`INetworkEvents`: сеть добавлена, удалена, изменилась связность или
//! свойства), только чтение: службе нужны сами факты смены, её содержимое (имена сетей, адаптеры) не читается.
//!
//! Реакция вынесена в [`run_loop`] — чистая функция над каналом: тест проверяет её без реальной сети (серия событий
//! сворачивается в одну перепроверку; смена после паузы — новая; сторож без событий всё равно перепроверяет раз в
//! `max_age`). Живую подписку (`start`) можно проверить только на настоящей смене сети — это лаборатория (#95).
//! Сбор — существующий `firewall::collect(&ComSecurity)`, без дублирования.
//!
//! Риск, который проверяет лаборатория: `com::init` пускает входящие COM-вызовы только от SYSTEM, а события NLM
//! приходят от службы `netprofm` (LocalService). Если COM их отклонит, события не дойдут — для этого и есть
//! перепроверка раз в `max_age`: оценка не устаревает дольше этого срока в любом случае.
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

#[cfg(windows)]
pub use win::{start, Watcher};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::com::ComSecurity;
    use crate::firewall::{self, FirewallStatus};
    use std::sync::mpsc::{self, Sender};
    use std::thread::{self, JoinHandle};
    use windows::core::{implement, Interface, GUID};
    use windows::Win32::Networking::NetworkListManager::{
        INetworkEvents, INetworkEvents_Impl, INetworkListManager, NetworkListManager,
        NLM_CONNECTIVITY, NLM_NETWORK_PROPERTY_CHANGE,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, IConnectionPoint, IConnectionPointContainer, CLSCTX_ALL,
    };

    /// Приёмник событий NLM: содержимое события отбрасывается, наружу уходит только факт смены.
    #[implement(INetworkEvents)]
    struct Sink(Sender<()>);

    impl Sink {
        fn changed(&self) -> windows::core::Result<()> {
            let _ = self.0.send(());
            Ok(())
        }
    }

    #[allow(non_snake_case)]
    impl INetworkEvents_Impl for Sink_Impl {
        fn NetworkAdded(&self, _: &GUID) -> windows::core::Result<()> {
            self.changed()
        }
        fn NetworkDeleted(&self, _: &GUID) -> windows::core::Result<()> {
            self.changed()
        }
        fn NetworkConnectivityChanged(
            &self,
            _: &GUID,
            _: NLM_CONNECTIVITY,
        ) -> windows::core::Result<()> {
            self.changed()
        }
        fn NetworkPropertyChanged(
            &self,
            _: &GUID,
            _: NLM_NETWORK_PROPERTY_CHANGE,
        ) -> windows::core::Result<()> {
            self.changed()
        }
    }

    /// Подписка и поток перепроверки. Drop отписывается и ждёт завершения потока.
    pub struct Watcher {
        point: IConnectionPoint,
        cookie: u32,
        thread: Option<JoinHandle<()>>,
    }

    impl Drop for Watcher {
        fn drop(&mut self) {
            // SAFETY: cookie получен от Advise этой же точки подключения и ещё не отозван.
            let _ = unsafe { self.point.Unadvise(self.cookie) };
            // Приёмник освобождён NLM после Unadvise → отправитель закрыт → цикл завершится.
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }

    /// Подписывается на события NLM и при каждой смене сети (а также раз в `max_age`) вызывает
    /// `firewall::collect(com)`, передавая результат в `publish`. Ошибка — HRESULT подписки. `&ComSecurity`
    /// гарантирует, что безопасность COM процесса уже задана (`com::init`), до первого COM-вызова отсюда.
    pub fn start(
        com: &'static ComSecurity,
        debounce: Duration,
        max_age: Duration,
        publish: impl FnMut(FirewallStatus) + Send + 'static,
    ) -> Result<Watcher, i32> {
        let (tx, rx) = mpsc::channel::<()>();
        let sink: INetworkEvents = Sink(tx).into();
        let sub = (|| -> windows::core::Result<(IConnectionPoint, u32)> {
            // SAFETY: обычная активация COM-класса в процессе, где COM уже инициализирован (MTA, `com::init`).
            let nlm: INetworkListManager =
                unsafe { CoCreateInstance(&NetworkListManager, None, CLSCTX_ALL)? };
            let container: IConnectionPointContainer = nlm.cast()?;
            // SAFETY: IID — константа типа; sink — живой COM-объект.
            let point = unsafe { container.FindConnectionPoint(&INetworkEvents::IID)? };
            let cookie = unsafe { point.Advise(&sink)? };
            Ok((point, cookie))
        })()
        .map_err(|e| e.code().0)?;
        // Отправитель остался только внутри приёмника (его держит NLM); у нас копии нет.
        drop(sink);
        let thread = thread::spawn(move || {
            run_loop(&rx, debounce, max_age, || firewall::collect(com), publish)
        });
        Ok(Watcher {
            point: sub.0,
            cookie: sub.1,
            thread: Some(thread),
        })
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Подписка создаётся и отзывается без событий (смену сети в CI не вызвать; живая смена — лаборатория #95).
        #[test]
        fn subscribe_and_unsubscribe() {
            let com = crate::com::init().expect("COM");
            let w = start(
                com,
                Duration::from_millis(10),
                Duration::from_secs(3600),
                |_| {},
            )
            .expect("подписка на NLM");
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
}
