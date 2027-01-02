//! Согласие на облако и удаление устройства из него (T-0159, [ADR 0004](../../docs/adr/0004-device-auth.md)).
//! data-inventory: DI-013, DI-014
//!
//! Один владелец состояния — [`Device`]: поток облака и команда `forget_device` меняют файлы только под его
//! блокировкой. Сеть — вне блокировки (запрос длится десятки секунд, а IPC ждать не может), поэтому результат
//! регистрации или ротации сохраняется, только если согласие под блокировкой всё ещё есть; иначе новые учётные
//! данные сразу становятся в очередь на отзыв. Нет файла согласия — согласия нет.

use crate::cloud_auth::{Credentials, TTL_SEC};
use guardian_ipc::{CloudDeviceState, CloudState};
use std::io;
use std::sync::{mpsc, Mutex, MutexGuard};

/// Согласие пользователя на обращения к облаку. «Отзыв не завершён» и «согласие дано» одновременно невозможны.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Consent {
    /// Не давал или отозвал.
    None,
    Given,
    /// Согласие отозвано, облако об этом ещё не знает. `until` — местное время, после которого учётные данные
    /// истекли сами (срок у облака — [`TTL_SEC`] от выдачи, то есть не позже часа после удаления).
    Revoking {
        until: u64,
        creds: Credentials,
    },
}

impl Consent {
    #[cfg(any(windows, test))]
    pub(crate) fn to_plain(&self) -> Option<String> {
        match self {
            Self::None => None,
            Self::Given => Some("v1\ngiven".into()),
            Self::Revoking { until, creds } => {
                Some(format!("v1\nrevoking\n{until}\n{}", creds.to_plain()))
            }
        }
    }

    #[cfg(any(windows, test))]
    pub(crate) fn from_plain(s: &str) -> Option<Self> {
        if s == "v1\ngiven" {
            return Some(Self::Given);
        }
        let (until, creds) = s.strip_prefix("v1\nrevoking\n")?.split_once('\n')?;
        Some(Self::Revoking {
            until: until.parse().ok()?,
            creds: Credentials::from_plain(creds)?,
        })
    }
}

/// Где служба держит учётные данные и согласие. В службе — `cloud_auth::store::CredentialStore`.
pub trait Vault {
    fn load(&self) -> io::Result<Option<Credentials>>;
    fn save(&self, c: &Credentials) -> io::Result<()>;
    /// `true` — учётные данные были.
    fn delete(&self) -> io::Result<bool>;
    fn load_consent(&self) -> io::Result<Consent>;
    fn save_consent(&self, c: &Consent) -> io::Result<()>;
}

/// Что делать потоку облака в этом круге.
pub(crate) enum Work {
    /// Сети не касаться; строка — для журнала.
    Idle(&'static str),
    /// Согласие есть: проверить, ротировать или зарегистрировать.
    Issue(Option<Credentials>),
    Revoke(Credentials),
}

/// Сигнал потоку облака.
pub(crate) enum Signal {
    Wake,
    Stop,
}

struct Inner<V> {
    vault: V,
    /// Поток облака ждёт ответа сети: удаление в этот момент ещё не окончательно.
    busy: bool,
    /// Есть, пока поток облака работает: облако действительно включено.
    worker: Option<mpsc::Sender<Signal>>,
    /// Согласие сняли, а файл не поддался ни записи, ни удалению: до перезапуска службы или нового согласия верим
    /// этому флагу, а не файлу.
    denied: bool,
}

impl<V: Vault> Inner<V> {
    fn load_consent(&self) -> io::Result<Consent> {
        match self.vault.load_consent()? {
            Consent::Given if self.denied => Ok(Consent::None),
            c => Ok(c),
        }
    }
}

pub struct Device<V> {
    inner: Mutex<Inner<V>>,
    now: fn() -> u64,
}

impl<V: Vault> Device<V> {
    pub fn new(vault: V) -> Self {
        Self::with_clock(vault, crate::clock::now_secs)
    }

    pub fn with_clock(vault: V, now: fn() -> u64) -> Self {
        Self {
            inner: Mutex::new(Inner {
                vault,
                busy: false,
                worker: None,
                denied: false,
            }),
            now,
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner<V>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Согласие с диска; истёкшая очередь на отзыв удаляется вместе с секретом.
    fn consent(&self, g: &Inner<V>) -> io::Result<Consent> {
        match g.load_consent()? {
            Consent::Revoking { until, .. } if (self.now)() >= until => {
                g.vault.save_consent(&Consent::None)?;
                Ok(Consent::None)
            }
            c => Ok(c),
        }
    }

    fn revoking(&self, creds: Credentials) -> Consent {
        Consent::Revoking {
            until: (self.now)() + TTL_SEC,
            creds,
        }
    }

    /// Можно ли обращаться к облаку сейчас. Не прочиталось — нельзя.
    pub fn allowed(&self) -> bool {
        matches!(self.lock().load_consent(), Ok(Consent::Given))
    }

    /// Записать согласие пользователя. `false` — прежнее удаление ещё не завершено, согласие не записано.
    /// Команды IPC для этого нет: до неё служба сама в облаке не регистрируется.
    pub fn give_consent(&self) -> io::Result<bool> {
        let mut g = self.lock();
        if g.busy || matches!(self.consent(&g)?, Consent::Revoking { .. }) {
            return Ok(false);
        }
        g.vault.save_consent(&Consent::Given)?;
        g.denied = false;
        wake(&g);
        Ok(true)
    }

    /// Удаление устройства: снять согласие, убрать учётные данные и поставить их в очередь на отзыв. Сети не ждёт —
    /// отзыв отправляет поток облака.
    pub fn forget(&self) -> CloudDeviceState {
        let mut g = self.lock();
        let r = self.withdraw(&mut g);
        wake(&g);
        r
    }

    fn withdraw(&self, g: &mut Inner<V>) -> CloudDeviceState {
        let (consent, had) = match (self.consent(g), g.vault.load()) {
            // Уже в очереди: остаётся убрать файл, если прошлое удаление прервалось.
            (Ok(c @ Consent::Revoking { .. }), _) => (c, true),
            (_, Ok(Some(creds))) => (self.revoking(creds), true),
            // Учётных данных нет или файл испорчен (отзывать нечем): просто убираем.
            _ => (Consent::None, false),
        };
        // Сначала очередь на отзыв и снятое согласие, потом файл: обрыв между ними не теряет отзыв.
        if g.vault.save_consent(&consent).is_err() {
            // Согласие снимаем в любом случае; учётные данные оставляем, чтобы отозвать их со следующей попытки.
            g.denied = g.vault.save_consent(&Consent::None).is_err();
            return CloudDeviceState::Failed;
        }
        match g.vault.delete() {
            Err(_) => CloudDeviceState::Failed,
            Ok(_) if had || g.busy => CloudDeviceState::RevokePending,
            Ok(true) => CloudDeviceState::Forgotten,
            Ok(false) => CloudDeviceState::None,
        }
    }

    /// Фактическое состояние облака для экрана «Приватность».
    pub fn status(&self) -> CloudState {
        let g = self.lock();
        match self.consent(&g) {
            Err(_) => CloudState::Unknown,
            Ok(Consent::Revoking { .. }) => CloudState::RevokePending,
            Ok(Consent::None) if g.busy => CloudState::RevokePending,
            Ok(_) if g.worker.is_none() => CloudState::Off,
            Ok(Consent::None) => CloudState::NoConsent,
            Ok(Consent::Given) => CloudState::On,
        }
    }

    pub(crate) fn set_worker(&self, worker: Option<mpsc::Sender<Signal>>) {
        self.lock().worker = worker;
    }

    /// Начало круга потока облака. После `Issue` и `Revoke` обязателен [`Self::issued`] или [`Self::revoked`].
    pub(crate) fn begin(&self) -> Work {
        let mut g = self.lock();
        let mut consent = self.consent(&g);
        if matches!(consent, Ok(Consent::None)) && !matches!(g.vault.load(), Ok(None)) {
            // Согласия нет, а учётные данные остались (прерванное удаление): довести до отзыва.
            self.withdraw(&mut g);
            consent = self.consent(&g);
        }
        match consent {
            Err(_) => Work::Idle("cloud: consent unreadable"),
            Ok(Consent::None) => Work::Idle("cloud: no consent"),
            Ok(Consent::Given) => {
                g.busy = true;
                // Испорченный файл — как «нет данных»: регистрируемся заново, новый файл его заменит.
                Work::Issue(g.vault.load().unwrap_or_default())
            }
            Ok(Consent::Revoking { creds, .. }) => {
                let _ = g.vault.delete();
                g.busy = true;
                Work::Revoke(creds)
            }
        }
    }

    /// Регистрация или ротация закончилась; `new` — выданные учётные данные. Согласие за это время сняли — они не
    /// сохраняются, а встают в очередь на отзыв вместо прежних (те облако заменило или не признало).
    pub(crate) fn issued(&self, new: Option<&Credentials>) -> Option<&'static str> {
        let mut g = self.lock();
        g.busy = false;
        let new = new?;
        let saved = if matches!(g.load_consent(), Ok(Consent::Given)) {
            g.vault.save(new).map(|()| "cloud: credentials updated")
        } else {
            g.vault
                .save_consent(&self.revoking(new.clone()))
                .map(|()| "cloud: consent withdrawn, revoke queued")
        };
        Some(saved.unwrap_or("cloud: credentials not saved"))
    }

    /// Отзыв закончился: `done` — учётные данные в облаке больше не действуют.
    pub(crate) fn revoked(&self, done: bool) -> &'static str {
        let mut g = self.lock();
        g.busy = false;
        if done && g.vault.save_consent(&Consent::None).is_ok() {
            "cloud: device revoked"
        } else {
            "cloud: revoke not finished, will retry"
        }
    }
}

fn wake<V>(g: &Inner<V>) {
    if let Some(w) = &g.worker {
        let _ = w.send(Signal::Wake);
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::sync::Arc;

    const T0: u64 = 1_800_000_000;

    fn creds(key: char) -> Credentials {
        let json = format!(
            r#"{{"keyId":"{}","secret":"{}","expiresAt":{}}}"#,
            key.to_string().repeat(32),
            "b".repeat(64),
            T0 + 3600
        );
        Credentials::from_response(json.as_bytes()).unwrap()
    }

    /// Хранилище в памяти: клон видит те же данные — «перезапуск службы» в тестах. `broken` — запись не удаётся,
    /// `stuck` — файл согласия нельзя и удалить.
    #[derive(Clone)]
    pub(crate) struct Mem {
        pub creds: Arc<Mutex<Option<Credentials>>>,
        pub consent: Arc<Mutex<Consent>>,
        pub broken: Arc<Mutex<bool>>,
        pub stuck: Arc<Mutex<bool>>,
    }
    impl Mem {
        pub(crate) fn new(creds: Option<Credentials>, consent: Consent) -> Self {
            Self {
                creds: Arc::new(Mutex::new(creds)),
                consent: Arc::new(Mutex::new(consent)),
                broken: Arc::default(),
                stuck: Arc::default(),
            }
        }
    }
    impl Vault for Mem {
        fn load(&self) -> io::Result<Option<Credentials>> {
            Ok(self.creds.lock().unwrap().clone())
        }
        fn save(&self, c: &Credentials) -> io::Result<()> {
            *self.creds.lock().unwrap() = Some(c.clone());
            Ok(())
        }
        fn delete(&self) -> io::Result<bool> {
            Ok(self.creds.lock().unwrap().take().is_some())
        }
        fn load_consent(&self) -> io::Result<Consent> {
            Ok(self.consent.lock().unwrap().clone())
        }
        fn save_consent(&self, c: &Consent) -> io::Result<()> {
            let broken = *self.broken.lock().unwrap() && *c != Consent::None;
            if broken || *self.stuck.lock().unwrap() {
                return Err(io::Error::other("диск"));
            }
            *self.consent.lock().unwrap() = c.clone();
            Ok(())
        }
    }

    fn device(creds: Option<Credentials>, consent: Consent) -> (Device<Mem>, Mem) {
        let m = Mem::new(creds, consent);
        (Device::with_clock(m.clone(), || T0), m)
    }

    #[test]
    fn consent_plain_roundtrip_and_rejects() {
        for c in [
            Consent::Given,
            Consent::Revoking {
                until: 7,
                creds: creds('a'),
            },
        ] {
            assert_eq!(Consent::from_plain(&c.to_plain().unwrap()), Some(c));
        }
        assert_eq!(Consent::None.to_plain(), None);
        for bad in ["", "v1", "v2\ngiven", "v1\ngiven\n", "v1\nrevoking\n1\nx"] {
            assert_eq!(Consent::from_plain(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn forget_reports_what_happened() {
        // Не регистрировались: удалять нечего, а согласие снято.
        let (d, m) = device(None, Consent::Given);
        assert_eq!(d.forget(), CloudDeviceState::None);
        assert_eq!(*m.consent.lock().unwrap(), Consent::None);
        // Учётные данные были: их нет, отзыв в очереди; повторное удаление ничего не теряет.
        let (d, m) = device(Some(creds('a')), Consent::Given);
        for _ in 0..2 {
            assert_eq!(d.forget(), CloudDeviceState::RevokePending);
            assert_eq!(d.status(), CloudState::RevokePending);
            assert_eq!(*m.creds.lock().unwrap(), None);
            let want = Consent::Revoking {
                until: T0 + TTL_SEC,
                creds: creds('a'),
            };
            assert_eq!(*m.consent.lock().unwrap(), want);
        }
        assert!(!d.allowed());
        assert!(!d.give_consent().unwrap(), "сначала завершить удаление");
    }

    #[test]
    fn forget_that_cannot_queue_revoke_still_withdraws_consent() {
        let (d, m) = device(Some(creds('a')), Consent::Given);
        *m.broken.lock().unwrap() = true;
        assert_eq!(d.forget(), CloudDeviceState::Failed);
        assert!(!d.allowed());
        // Диск ожил: поток сам доводит удаление до отзыва, а не регистрируется.
        *m.broken.lock().unwrap() = false;
        assert!(matches!(d.begin(), Work::Revoke(c) if c == creds('a')));
        assert_eq!(*m.creds.lock().unwrap(), None);
    }

    #[test]
    fn consent_file_that_cannot_be_changed_is_not_trusted_after_forget() {
        for old in [Some(creds('a')), None] {
            let (d, m) = device(old.clone(), Consent::Given);
            *m.stuck.lock().unwrap() = true;
            assert_eq!(d.forget(), CloudDeviceState::Failed);
            assert_eq!(*m.consent.lock().unwrap(), Consent::Given, "файл прежний");
            assert!(!d.allowed());
            assert!(matches!(d.begin(), Work::Idle(_)));
            // Файл отпустило: поток сам доводит удаление до конца; новое согласие снова действует.
            *m.stuck.lock().unwrap() = false;
            match (old, d.begin()) {
                (Some(c), Work::Revoke(got)) => {
                    assert_eq!(got, c);
                    d.revoked(true);
                }
                (None, Work::Idle(_)) => assert_eq!(d.forget(), CloudDeviceState::None),
                _ => panic!("удаление не доведено"),
            }
            assert_eq!(*m.consent.lock().unwrap(), Consent::None);
            assert!(d.give_consent().unwrap() && d.allowed());
        }
    }

    #[test]
    fn credentials_issued_during_forget_are_revoked_not_saved() {
        for old in [None, Some(creds('a'))] {
            let (d, m) = device(old.clone(), Consent::Given);
            assert!(matches!(d.begin(), Work::Issue(c) if c == old));
            // Ответ облака ещё в пути — удаление не может сказать «удалять нечего».
            assert_eq!(d.forget(), CloudDeviceState::RevokePending);
            assert_eq!(d.status(), CloudState::RevokePending);
            assert!(!d.give_consent().unwrap());
            d.issued(Some(&creds('c')));
            assert_eq!(*m.creds.lock().unwrap(), None, "файл не появился снова");
            assert!(matches!(d.begin(), Work::Revoke(c) if c == creds('c')));
        }
    }

    #[test]
    fn expired_revoke_is_dropped_with_its_secret() {
        let m = Mem::new(
            None,
            Consent::Revoking {
                until: T0,
                creds: creds('a'),
            },
        );
        let d = Device::with_clock(m.clone(), || T0);
        assert_eq!(d.status(), CloudState::Off);
        assert_eq!(*m.consent.lock().unwrap(), Consent::None);
    }

    #[test]
    fn status_is_the_actual_state() {
        let (d, _) = device(None, Consent::Given);
        assert_eq!(d.status(), CloudState::Off, "поток облака не запущен");
        let (tx, _rx) = mpsc::channel();
        d.set_worker(Some(tx));
        assert_eq!(d.status(), CloudState::On);
        d.forget();
        assert_eq!(d.status(), CloudState::NoConsent);
        assert!(d.give_consent().unwrap());
        assert_eq!(d.status(), CloudState::On);
    }
}
