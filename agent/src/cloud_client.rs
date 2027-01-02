//! Клиент службы к облаку (T-0146, [ADR 0004](../../docs/adr/0004-device-auth.md), раздел «Транспорт»).
//! data-inventory: DI-014
//!
//! Здесь — политика: адрес только `https://`, ограниченное число попыток, ответы 401/426/429 по ADR 0004, поправка
//! часов не больше суток и только в памяти. Сам HTTPS — [`crate::winhttp`] (Windows: системная проверка сертификата
//! и системный прокси). Облако выключено по умолчанию ([`CONFIG`]): тогда поток не запускается и транспорт не
//! создаётся — ни одного сетевого запроса. Включено — каждый запрос, кроме отзыва, требует согласия пользователя
//! ([`crate::cloud_device`], T-0159): оно проверяется перед каждой попыткой.
//!
//! В журнал идут только фиксированные строки (`&'static str`): ни секрета, ни подписи, ни тела запроса или ответа.

use crate::cloud_auth::{self, Credentials};
use crate::cloud_device::{Device, Signal, Vault, Work};
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::Duration;

/// Настройки облака (DI-013). Адрес — заглушка в зарезервированной зоне `.invalid` (RFC 2606): настоящего домена
/// нет, облако включает владелец отдельным решением.
pub struct Config {
    pub enabled: bool,
    pub url: &'static str,
}

pub const CONFIG: Config = Config {
    enabled: false,
    url: "https://cloud.guardian.invalid",
};

/// Предел тела ответа облака. Ответы облака — короткий JSON; 64 КБ — как `MAX_BODY_BYTES` запроса.
pub const MAX_RESPONSE_BYTES: usize = 65_536;
/// Всего попыток одного запроса (первая и повторы).
pub const MAX_ATTEMPTS: u32 = 3;
/// Общий срок одной попытки: имя, соединение, TLS, заголовки и тело вместе. Тайм-ауты транспорта — на шаг, и ответ по
/// байту держал бы запрос сколько угодно.
pub const REQUEST_LIMIT: Duration = Duration::from_secs(30);
/// Пауза перед повтором: 1 с, затем 2 с.
const BACKOFF: Duration = Duration::from_secs(1);
/// Как часто поток проверяет учётные данные. Срок — 1 час, ротация — за полчаса; 5 минут больше окна лимита 429.
pub const CHECK_INTERVAL: Duration = Duration::from_secs(300);

const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Адрес облака: `https://хост[:порт]`, без пути, query, учётных данных в адресе. `http://` не принимается.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
}

impl Endpoint {
    pub fn parse(url: &str) -> Option<Self> {
        let rest = url.strip_prefix("https://")?;
        let (host, port) = match rest.rsplit_once(':') {
            Some((h, p)) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                (h, p.parse().ok().filter(|&p| p != 0)?)
            }
            Some(_) => return None,
            None => (rest, 443),
        };
        let label_ok = |l: &str| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        };
        (host.len() <= 253 && host.split('.').all(label_ok)).then(|| Self {
            host: host.to_owned(),
            port,
        })
    }
}

/// Ответ облака, уже прочитанный транспортом (тело не больше [`MAX_RESPONSE_BYTES`]).
pub struct Response {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Сбой транспорта. Значений из ответа и текста ошибки ОС здесь нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetError {
    /// Сертификат не прошёл системную проверку или TLS не установлен. Не повторяется.
    Tls,
    /// Ответ — перенаправление (3xx). Не следуем и не повторяем.
    Redirect,
    /// Тело ответа больше [`MAX_RESPONSE_BYTES`]. Не повторяется.
    TooLarge,
    /// Время ожидания вышло. Повторяется.
    Timeout,
    /// Нет сети, отказ соединения, обрыв. Повторяется.
    Network,
}

/// HTTPS-запрос `POST` к облаку. Реализация — [`crate::winhttp::WinHttp`]; в тестах — подделка.
pub trait Transport {
    fn post(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Response, NetError>;
}

/// Транспорт с общим сроком попытки: запрос идёт в своём потоке. Срок вышел — [`NetError::Timeout`]; синхронный WinHTTP
/// прервать нельзя, поэтому брошенный запрос доработает сам, но пока он жив, новый не начинается: потоки не копятся.
/// Учётные данные из его запоздалого ответа никуда не попадают и истекают у облака сами.
pub struct Bounded<T> {
    inner: Arc<T>,
    limit: Duration,
}

impl<T> Bounded<T> {
    pub fn new(inner: T, limit: Duration) -> Self {
        Self {
            inner: Arc::new(inner),
            limit,
        }
    }
}

impl<T: Transport + Send + Sync + 'static> Transport for Bounded<T> {
    fn post(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Response, NetError> {
        // Вторая ссылка есть только у потока прежнего запроса.
        if Arc::strong_count(&self.inner) > 1 {
            return Err(NetError::Timeout);
        }
        let inner = self.inner.clone();
        let (path, body) = (path.to_owned(), body.to_vec());
        let headers: Vec<(String, String)> = headers
            .iter()
            .map(|(k, v)| ((*k).to_owned(), v.clone()))
            .collect();
        let (tx, rx) = mpsc::sync_channel(1);
        thread::Builder::new()
            .name("guardian-cloud-request".into())
            .spawn(move || {
                let headers: Vec<(&str, String)> = headers
                    .iter()
                    .map(|(k, v)| (k.as_str(), v.clone()))
                    .collect();
                let r = inner.post(&path, &headers, &body);
                drop(inner); // до отправки: кто получил ответ, уже может начать следующий запрос
                let _ = tx.send(r);
            })
            .map_err(|_| NetError::Network)?;
        rx.recv_timeout(self.limit)
            .unwrap_or(Err(NetError::Timeout))
    }
}

/// Чтение тела с пределом: больше `limit` — [`NetError::TooLarge`], дальше не читаем. `read` возвращает 0 в конце.
pub fn read_limited(
    mut read: impl FnMut(&mut [u8]) -> Result<usize, NetError>,
    limit: usize,
) -> Result<Vec<u8>, NetError> {
    let (mut out, mut buf) = (Vec::new(), [0u8; 8192]);
    loop {
        match read(&mut buf)? {
            0 => return Ok(out),
            n if out.len() + n > limit => return Err(NetError::TooLarge),
            n => out.extend_from_slice(&buf[..n]),
        }
    }
}

/// Почему запрос к облаку не удался. Без значений из ответа.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloudError {
    Net(NetError),
    /// Попытки кончились (сеть, 5xx, `replay`).
    Unavailable,
    /// 401 `unauthorized`: учётные данные неизвестны, истекли или отозваны — регистрироваться заново.
    Unauthorized,
    /// 401 `stale_timestamp`, а поправка часов больше суток или уже не помогла.
    ClockSkew,
    /// 426: версия агента ниже минимальной — до обновления в облако не ходим.
    UpgradeRequired,
    /// 429: лимит частоты — ждём следующего круга, без повторов.
    RateLimited,
    /// Другой код (400, 404, 413…) или ответ не по схеме.
    Rejected(u16),
    /// Нет одноразового значения из генератора ОС.
    Random,
    /// Согласия пользователя нет или его сняли между попытками: запрос не отправлен.
    NoConsent,
}

fn error_code(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    Some(v.get("error")?.as_str()?.to_owned())
}

/// Единственный запрос, который уходит без согласия: он и есть следствие его отзыва.
const REVOKE: &str = "/v1/devices/revoke";

/// Есть ли согласие пользователя прямо сейчас.
pub type Allowed = Box<dyn Fn() -> bool + Send>;

/// Клиент: транспорт, согласие, поправка часов (в памяти) и часы/пауза (подменяются в тестах).
pub struct Client<T> {
    transport: T,
    allowed: Allowed,
    /// Облако ответило 426: до перезапуска службы (обновления) — только отзыв.
    upgrade_required: bool,
    offset: i64,
    now: fn() -> u64,
    sleep: fn(Duration),
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T, allowed: Allowed) -> Self {
        Self::with_clock(transport, allowed, crate::clock::now_secs, thread::sleep)
    }

    pub fn with_clock(
        transport: T,
        allowed: Allowed,
        now: fn() -> u64,
        sleep: fn(Duration),
    ) -> Self {
        Self {
            transport,
            allowed,
            upgrade_required: false,
            offset: 0,
            now,
            sleep,
        }
    }

    /// Поправка часов по ответу облака (секунды). Системные часы не меняются.
    pub fn clock_offset(&self) -> i64 {
        self.offset
    }

    fn now(&self) -> u64 {
        (self.now)().saturating_add_signed(self.offset)
    }

    /// Запрос с повторами: сеть и 5xx — до [`MAX_ATTEMPTS`] попыток с паузой; TLS, перенаправление, большой ответ,
    /// 401, 426, 429 и 4xx не повторяются. `stale_timestamp` поправляет часы один раз и повторяет запрос.
    fn call(
        &mut self,
        path: &str,
        creds: Option<&Credentials>,
        body: &[u8],
    ) -> Result<Response, CloudError> {
        let mut clock_fixed = false;
        for attempt in 0..MAX_ATTEMPTS {
            if attempt > 0 {
                (self.sleep)(BACKOFF * attempt);
            }
            if path != REVOKE {
                if self.upgrade_required {
                    return Err(CloudError::UpgradeRequired);
                }
                if !(self.allowed)() {
                    return Err(CloudError::NoConsent);
                }
            }
            let mut headers = vec![("x-guardian-agent-version", VERSION.to_owned())];
            if let Some(c) = creds {
                let nonce = cloud_auth::new_nonce().map_err(|_| CloudError::Random)?;
                headers.extend(c.signed_headers("POST", path, body, self.now(), nonce));
            }
            let r = match self.transport.post(path, &headers, body) {
                Ok(r) => r,
                Err(NetError::Timeout | NetError::Network) => continue,
                Err(e) => return Err(CloudError::Net(e)),
            };
            match (r.status, error_code(&r.body).as_deref()) {
                (200..=299, _) => return Ok(r),
                (401, Some("stale_timestamp")) if !clock_fixed => {
                    // Поправка — только из ответа, полученного по проверенному TLS (другого транспорт не отдаёт).
                    self.offset = cloud_auth::server_offset(&r.body, (self.now)())
                        .ok_or(CloudError::ClockSkew)?;
                    clock_fixed = true;
                }
                (401, Some("stale_timestamp")) => return Err(CloudError::ClockSkew),
                (401, Some("replay")) => {} // новое одноразовое значение в следующей попытке
                // Только ответ самого облака: 401 без этого кода мог дать прокси, об учётных данных он не говорит.
                (401, Some("unauthorized")) => return Err(CloudError::Unauthorized),
                (426, _) => {
                    self.upgrade_required = true;
                    return Err(CloudError::UpgradeRequired);
                }
                (429, _) => return Err(CloudError::RateLimited),
                (500..=599, _) => {}
                (s, _) => return Err(CloudError::Rejected(s)),
            }
        }
        Err(CloudError::Unavailable)
    }

    fn issue(
        &mut self,
        path: &str,
        creds: Option<&Credentials>,
    ) -> Result<Credentials, CloudError> {
        let r = self.call(path, creds, b"")?;
        Credentials::from_response(&r.body).map_err(|_| CloudError::Rejected(r.status))
    }

    pub fn register(&mut self) -> Result<Credentials, CloudError> {
        self.issue("/v1/devices/register", None)
    }

    pub fn rotate(&mut self, c: &Credentials) -> Result<Credentials, CloudError> {
        self.issue("/v1/devices/rotate", Some(c))
    }

    pub fn revoke(&mut self, c: &Credentials) -> Result<(), CloudError> {
        match self.call(REVOKE, Some(c), b"")?.status {
            204 => Ok(()),
            s => Err(CloudError::Rejected(s)),
        }
    }

    /// Учётные данные в силе: `Ok(None)` — текущие годятся; `Ok(Some)` — новые (сохранить). Пора — ротация; нет,
    /// истекли или ротация получила 401 — регистрация заново (ADR 0004).
    pub fn ensure(
        &mut self,
        current: Option<&Credentials>,
    ) -> Result<Option<Credentials>, CloudError> {
        let now = self.now();
        match current {
            Some(c) if !c.expired(now) && !c.needs_rotation(now) => Ok(None),
            Some(c) if !c.expired(now) => match self.rotate(c) {
                Err(CloudError::Unauthorized) => self.register().map(Some),
                r => r.map(Some),
            },
            _ => self.register().map(Some),
        }
    }
}

/// Один круг потока облака: строка журнала, только фиксированный текст. Состояние и файлы — у [`Device`].
pub fn tick<T: Transport>(client: &mut Client<T>, device: &Device<impl Vault>) -> &'static str {
    let current = match device.begin() {
        Work::Idle(line) => return line,
        Work::Revoke(c) => {
            // `unauthorized` — облако эти учётные данные уже не признаёт: отзывать больше нечего.
            let r = client.revoke(&c);
            return device.revoked(matches!(r, Ok(()) | Err(CloudError::Unauthorized)));
        }
        Work::Issue(c) => c,
    };
    let r = client.ensure(current.as_ref());
    if let Some(line) = device.issued(r.as_ref().ok().and_then(Option::as_ref)) {
        return line;
    }
    match r {
        Ok(_) => "cloud: credentials valid",
        Err(CloudError::UpgradeRequired) => "cloud: agent upgrade required, cloud paused",
        Err(CloudError::RateLimited) => "cloud: rate limited",
        Err(CloudError::ClockSkew) => "cloud: clock skew too large",
        Err(CloudError::Net(NetError::Tls)) => "cloud: tls rejected",
        Err(CloudError::Net(_)) => "cloud: bad response",
        Err(CloudError::Unavailable) => "cloud: unavailable",
        Err(CloudError::Unauthorized | CloudError::Rejected(_)) => "cloud: request rejected",
        Err(CloudError::Random) => "cloud: no random",
        Err(CloudError::NoConsent) => "cloud: no consent",
    }
}

/// Поток облака. Остановка — `drop`: поток выходит на ближайшем ожидании (не ждём его: запрос ограничен по времени,
/// а служба остановится и без него).
pub struct Worker {
    signal: mpsc::Sender<Signal>,
}

impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.signal.send(Signal::Stop);
    }
}

/// Запускает поток облака. Облако выключено или адрес не `https://` — `None`: ни потока, ни транспорта, ни запроса.
/// `transport` вызывается уже в потоке; `None` — транспорт не открылся. Повторяющаяся строка журнала не пишется.
pub fn start<T, V>(
    config: &Config,
    transport: impl FnOnce(&Endpoint) -> Option<T> + Send + 'static,
    device: Arc<Device<V>>,
    log: impl Fn(&'static str) + Send + 'static,
) -> Option<Worker>
where
    T: Transport + Send + Sync + 'static,
    V: Vault + Send + 'static,
{
    if !config.enabled {
        return None;
    }
    let Some(ep) = Endpoint::parse(config.url) else {
        log("cloud: bad endpoint, cloud off");
        return None;
    };
    let (signal, signals) = mpsc::channel();
    device.set_worker(Some(signal.clone()));
    thread::spawn(move || {
        if let Some(t) = transport(&ep) {
            let gate = device.clone();
            let t = Bounded::new(t, REQUEST_LIMIT);
            let mut client = Client::new(t, Box::new(move || gate.allowed()));
            let mut last = "";
            loop {
                let line = tick(&mut client, &device);
                if line != last {
                    log(line);
                    last = line;
                }
                match signals.recv_timeout(CHECK_INTERVAL) {
                    Ok(Signal::Wake) | Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Ok(Signal::Stop) | Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }
            }
        } else {
            log("cloud: transport unavailable, cloud off");
        }
        device.set_worker(None);
    });
    Some(Worker { signal })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_device::{tests::Mem, Consent};
    use guardian_ipc::{CloudDeviceState, CloudState};
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    const T0: u64 = 1_800_000_000;
    const KEY: &str = "0123456789abcdef0123456789abcdef";
    const SECRET: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn creds_json(key: &str, secret: &str, exp: u64) -> Vec<u8> {
        format!(r#"{{"keyId":"{key}","secret":"{secret}","expiresAt":{exp}}}"#).into_bytes()
    }
    fn creds(exp: u64) -> Credentials {
        Credentials::from_response(&creds_json(KEY, SECRET, exp)).unwrap()
    }

    type Sent = (String, Vec<(String, String)>, Vec<u8>);

    /// Поддельный транспорт: заранее заданные ответы по очереди, запись отправленного.
    #[derive(Default)]
    struct Fake {
        replies: RefCell<VecDeque<Result<Response, NetError>>>,
        sent: RefCell<Vec<Sent>>,
    }
    impl Fake {
        fn with(replies: Vec<Result<(u16, &str), NetError>>) -> Self {
            let f = Fake::default();
            for r in replies {
                f.replies
                    .borrow_mut()
                    .push_back(r.map(|(status, b)| Response {
                        status,
                        body: b.as_bytes().to_vec(),
                    }));
            }
            f
        }
    }
    impl Transport for Fake {
        fn post(
            &self,
            path: &str,
            h: &[(&str, String)],
            body: &[u8],
        ) -> Result<Response, NetError> {
            let h = h.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
            self.sent.borrow_mut().push((path.into(), h, body.to_vec()));
            self.replies
                .borrow_mut()
                .pop_front()
                .unwrap_or(Err(NetError::Network))
        }
    }
    impl Transport for &Fake {
        fn post(&self, p: &str, h: &[(&str, String)], b: &[u8]) -> Result<Response, NetError> {
            (*self).post(p, h, b)
        }
    }

    /// Транспорт, до которого дело не доходит.
    struct Nothing;
    impl Transport for Nothing {
        fn post(&self, _: &str, _: &[(&str, String)], _: &[u8]) -> Result<Response, NetError> {
            unreachable!()
        }
    }

    fn client(f: &Fake) -> Client<&Fake> {
        Client::with_clock(f, Box::new(|| true), || T0, |_| {})
    }
    fn header<'a>(s: &'a Sent, name: &str) -> Option<&'a str> {
        s.1.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }

    #[test]
    fn config_is_off_by_default_with_placeholder_address() {
        const { assert!(!CONFIG.enabled) };
        let ep = Endpoint::parse(CONFIG.url).unwrap();
        assert!(ep.host.ends_with(".invalid") && ep.port == 443, "{ep:?}");
    }

    #[test]
    fn endpoint_accepts_only_https_host() {
        assert_eq!(
            Endpoint::parse("https://api.example.test:8443"),
            Some(Endpoint {
                host: "api.example.test".into(),
                port: 8443
            })
        );
        for bad in [
            "http://cloud.guardian.invalid",
            "HTTPS://cloud.guardian.invalid",
            "https://cloud.guardian.invalid/",
            "https://cloud.guardian.invalid/v1",
            "https://cloud.guardian.invalid?x=1",
            "https://user@cloud.guardian.invalid",
            "https://cloud.guardian.invalid:0",
            "https://cloud.guardian.invalid:99999",
            "https://cloud.guardian.invalid:",
            "https://Cloud.guardian.invalid",
            "https://-a.invalid",
            "https://a..invalid",
            "https://",
            "cloud.guardian.invalid",
        ] {
            assert_eq!(Endpoint::parse(bad), None, "{bad}");
        }
    }

    #[test]
    fn disabled_cloud_makes_no_requests() {
        let calls = Arc::new(Mutex::new(0));
        let c = calls.clone();
        let vault = Mem::new(None, Consent::Given);
        let device = Arc::new(Device::new(vault.clone()));
        let w = start(
            &CONFIG,
            move |_: &Endpoint| -> Option<Nothing> {
                *c.lock().unwrap() += 1;
                None
            },
            device.clone(),
            |_| {},
        );
        assert!(w.is_none());
        thread::sleep(Duration::from_millis(50));
        assert_eq!(*calls.lock().unwrap(), 0, "транспорт не создаётся");
        assert_eq!(device.status(), CloudState::Off);
        // Адрес http:// при включённом облаке — тоже ни потока, ни транспорта.
        let http = Config {
            enabled: true,
            url: "http://cloud.guardian.invalid",
        };
        assert!(start(
            &http,
            |_: &Endpoint| -> Option<Nothing> { panic!("транспорт") },
            device.clone(),
            |_| {}
        )
        .is_none());
        assert_eq!(device.status(), CloudState::Off);
    }

    #[test]
    fn register_sends_no_credentials_and_parses_strictly() {
        let body = String::from_utf8(creds_json(KEY, SECRET, T0 + 3600)).unwrap();
        let f = Fake::with(vec![Ok((201, &body))]);
        let c = client(&f).register().unwrap();
        assert_eq!(c.expires_at(), T0 + 3600);
        let sent = f.sent.borrow();
        assert_eq!(sent[0].0, "/v1/devices/register");
        assert_eq!(header(&sent[0], "x-guardian-agent-version"), Some(VERSION));
        assert_eq!(header(&sent[0], "x-guardian-key-id"), None);
        let f = Fake::with(vec![Ok((201, r#"{"keyId":"x"}"#))]);
        assert_eq!(client(&f).register(), Err(CloudError::Rejected(201)));
    }

    #[test]
    fn signed_request_matches_cloud_signature() {
        let f = Fake::with(vec![Ok((204, ""))]);
        client(&f).revoke(&creds(T0 + 3600)).unwrap();
        let s = &f.sent.borrow()[0];
        let (ts, nonce) = (
            header(s, "x-guardian-timestamp").unwrap(),
            header(s, "x-guardian-nonce").unwrap(),
        );
        assert_eq!(ts, T0.to_string());
        assert_eq!(header(s, "x-guardian-key-id"), Some(KEY));
        assert_eq!(
            header(s, "x-guardian-signature").unwrap(),
            cloud_auth::sign(SECRET, "POST", "/v1/devices/revoke", T0, nonce, b"")
        );
        assert!(
            s.1.iter().all(|(_, v)| !v.contains(SECRET)),
            "секрет не в заголовках"
        );
    }

    #[test]
    fn retries_are_limited_and_only_for_transient_failures() {
        // Сеть, тайм-аут и 5xx — повторяются, но не больше MAX_ATTEMPTS.
        for fail in [
            Err(NetError::Network),
            Err(NetError::Timeout),
            Ok((503, "{}")),
        ] {
            let f = Fake::with(vec![fail; 4]);
            assert_eq!(client(&f).register(), Err(CloudError::Unavailable));
            assert_eq!(f.sent.borrow().len(), MAX_ATTEMPTS as usize);
        }
        // TLS, перенаправление, большой ответ — сразу отказ, без повторов.
        for e in [NetError::Tls, NetError::Redirect, NetError::TooLarge] {
            let f = Fake::with(vec![Err(e)]);
            assert_eq!(client(&f).register(), Err(CloudError::Net(e)));
            assert_eq!(f.sent.borrow().len(), 1);
        }
        // Повтор после сбоя — успех.
        let ok = String::from_utf8(creds_json(KEY, SECRET, T0 + 3600)).unwrap();
        let f = Fake::with(vec![Err(NetError::Network), Ok((201, &ok))]);
        assert!(client(&f).register().is_ok());
    }

    #[test]
    fn backoff_pauses_between_attempts() {
        static PAUSES: Mutex<Vec<Duration>> = Mutex::new(Vec::new());
        let f = Fake::default();
        let mut c = Client::with_clock(
            &f,
            Box::new(|| true),
            || T0,
            |d| PAUSES.lock().unwrap().push(d),
        );
        assert_eq!(c.register(), Err(CloudError::Unavailable));
        assert_eq!(*PAUSES.lock().unwrap(), [BACKOFF, BACKOFF * 2]);
    }

    #[test]
    fn statuses_401_426_429_follow_adr_0004() {
        let c = creds(T0 + 3600);
        for (reply, want) in [
            (
                (401, r#"{"error":"unauthorized"}"#),
                CloudError::Unauthorized,
            ),
            (
                (426, r#"{"error":"upgrade_required","minVersion":"9.0.0"}"#),
                CloudError::UpgradeRequired,
            ),
            (
                (429, r#"{"error":"rate_limited"}"#),
                CloudError::RateLimited,
            ),
            (
                (400, r#"{"error":"bad_version"}"#),
                CloudError::Rejected(400),
            ),
        ] {
            let f = Fake::with(vec![Ok(reply)]);
            assert_eq!(client(&f).revoke(&c), Err(want));
            assert_eq!(f.sent.borrow().len(), 1, "{want:?} не повторяется");
        }
        // replay — повтор с новым одноразовым значением.
        let f = Fake::with(vec![Ok((401, r#"{"error":"replay"}"#)), Ok((204, ""))]);
        assert!(client(&f).revoke(&c).is_ok());
        let sent = f.sent.borrow();
        assert_ne!(
            header(&sent[0], "x-guardian-nonce"),
            header(&sent[1], "x-guardian-nonce")
        );
    }

    #[test]
    fn stale_timestamp_corrects_clock_within_a_day() {
        let c = creds(T0 + 3600);
        let stale = format!(r#"{{"error":"stale_timestamp","serverTime":{}}}"#, T0 + 600);
        let f = Fake::with(vec![Ok((401, &stale)), Ok((204, ""))]);
        let mut cl = client(&f);
        assert!(cl.revoke(&c).is_ok());
        assert_eq!(cl.clock_offset(), 600);
        assert_eq!(
            header(&f.sent.borrow()[1], "x-guardian-timestamp"),
            Some((T0 + 600).to_string().as_str())
        );
        // Второй stale подряд — отказ, а не бесконечная подстройка.
        let f = Fake::with(vec![Ok((401, &stale)), Ok((401, &stale))]);
        assert_eq!(client(&f).revoke(&c), Err(CloudError::ClockSkew));
    }

    #[test]
    fn clock_correction_over_a_day_is_rejected_and_system_clock_untouched() {
        let c = creds(T0 + 3600);
        for server in [T0 + 86_401, T0 - 86_401, u64::MAX] {
            let stale = format!(r#"{{"error":"stale_timestamp","serverTime":{server}}}"#);
            let f = Fake::with(vec![Ok((401, &stale)), Ok((204, ""))]);
            let mut cl = client(&f);
            assert_eq!(cl.revoke(&c), Err(CloudError::ClockSkew));
            assert_eq!(cl.clock_offset(), 0, "поправка не принята");
            assert_eq!(f.sent.borrow().len(), 1);
        }
        // Системные часы служба не меняет нигде: в коде агента нет вызовов, которые их ставят.
        let src = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        for e in std::fs::read_dir(&src).unwrap().flatten() {
            let text = std::fs::read_to_string(e.path()).unwrap_or_default();
            for f in ["SetSystemTime", "SetLocalTime", "SetSystemTimeAdjustment"] {
                let call = format!("{f}(");
                assert!(!text.contains(&call), "{:?}: {f}", e.path());
            }
        }
    }

    #[test]
    fn ensure_rotates_early_and_reregisters_when_needed() {
        let fresh = String::from_utf8(creds_json(KEY, SECRET, T0 + 3600)).unwrap();
        // В силе и рано ротировать — запросов нет.
        let f = Fake::default();
        assert_eq!(client(&f).ensure(Some(&creds(T0 + 3000))), Ok(None));
        assert!(f.sent.borrow().is_empty());
        // Пора ротировать.
        let f = Fake::with(vec![Ok((200, &fresh))]);
        assert!(client(&f)
            .ensure(Some(&creds(T0 + 1000)))
            .unwrap()
            .is_some());
        assert_eq!(f.sent.borrow()[0].0, "/v1/devices/rotate");
        // Ротация 401 (украли и ротировали первыми) — регистрация заново.
        let f = Fake::with(vec![
            Ok((401, r#"{"error":"unauthorized"}"#)),
            Ok((201, &fresh)),
        ]);
        assert!(client(&f)
            .ensure(Some(&creds(T0 + 1000)))
            .unwrap()
            .is_some());
        assert_eq!(f.sent.borrow()[1].0, "/v1/devices/register");
        // Истекли или нет — регистрация.
        for cur in [Some(creds(T0)), None] {
            let f = Fake::with(vec![Ok((201, &fresh))]);
            assert!(client(&f).ensure(cur.as_ref()).unwrap().is_some());
            assert_eq!(f.sent.borrow()[0].0, "/v1/devices/register");
        }
    }

    #[test]
    fn read_limited_stops_at_limit() {
        let chunks = |sizes: Vec<usize>| {
            let mut it = sizes.into_iter();
            move |buf: &mut [u8]| Ok(it.next().map_or(0, |n| n.min(buf.len())))
        };
        assert_eq!(read_limited(chunks(vec![100, 50]), 150).unwrap().len(), 150);
        assert_eq!(
            read_limited(chunks(vec![100, 51]), 150),
            Err(NetError::TooLarge)
        );
        assert_eq!(
            read_limited(chunks(vec![8192; 100]), MAX_RESPONSE_BYTES),
            Err(NetError::TooLarge)
        );
        assert_eq!(
            read_limited(|_: &mut [u8]| Err(NetError::Timeout), 10),
            Err(NetError::Timeout)
        );
    }

    /// Транспорт, у которого во время каждого запроса происходит `during` — так воспроизводятся гонки без сна.
    struct During<'a, F>(&'a Fake, F);
    impl<F: Fn(&str)> Transport for During<'_, F> {
        fn post(&self, p: &str, h: &[(&str, String)], b: &[u8]) -> Result<Response, NetError> {
            (self.1)(p);
            self.0.post(p, h, b)
        }
    }
    fn paths(f: &Fake) -> Vec<String> {
        f.sent.borrow().iter().map(|s| s.0.clone()).collect()
    }
    fn gated<T: Transport>(t: T, d: &Arc<Device<Mem>>) -> Client<T> {
        let gate = d.clone();
        Client::with_clock(t, Box::new(move || gate.allowed()), || T0, |_| {})
    }
    fn setup(creds: Option<Credentials>, consent: Consent) -> (Arc<Device<Mem>>, Mem) {
        let m = Mem::new(creds, consent);
        (Arc::new(Device::with_clock(m.clone(), || T0)), m)
    }

    #[test]
    fn forget_sends_revoke_and_nothing_is_registered_until_new_consent() {
        let fresh = String::from_utf8(creds_json(KEY, SECRET, T0 + 3600)).unwrap();
        let (d, m) = setup(Some(creds(T0 + 3600)), Consent::Given);
        assert_eq!(d.forget(), CloudDeviceState::RevokePending);
        let f = Fake::with(vec![Ok((204, "")), Ok((201, &fresh))]);
        assert_eq!(tick(&mut gated(&f, &d), &d), "cloud: device revoked");
        assert_eq!(header(&f.sent.borrow()[0], "x-guardian-key-id"), Some(KEY));
        // Перезапуск службы: новое состояние над теми же файлами.
        let d = Arc::new(Device::with_clock(m.clone(), || T0));
        for _ in 0..3 {
            assert_eq!(tick(&mut gated(&f, &d), &d), "cloud: no consent");
        }
        assert_eq!(paths(&f), [REVOKE]);
        assert!(d.give_consent().unwrap());
        assert_eq!(tick(&mut gated(&f, &d), &d), "cloud: credentials updated");
        assert_eq!(paths(&f), [REVOKE, "/v1/devices/register"]);
        assert!(m.creds.lock().unwrap().is_some());
    }

    #[test]
    fn without_consent_only_revoke_reaches_the_network() {
        let c = creds(T0 + 3600);
        let f = Fake::with(vec![Ok((204, ""))]);
        let mut cl = Client::with_clock(&f, Box::new(|| false), || T0, |_| {});
        assert_eq!(cl.register(), Err(CloudError::NoConsent));
        assert_eq!(cl.rotate(&c), Err(CloudError::NoConsent));
        assert!(f.sent.borrow().is_empty());
        assert!(cl.revoke(&c).is_ok());
        assert_eq!(paths(&f), [REVOKE]);
    }

    #[test]
    fn consent_is_checked_before_every_attempt() {
        // Удаление во время первого запроса: ни повтора, ни регистрации после 401 на ротацию.
        for reply in [
            Err(NetError::Network),
            Ok((401, r#"{"error":"unauthorized"}"#)),
        ] {
            let (d, m) = setup(Some(creds(T0 + 1000)), Consent::Given);
            let f = Fake::with(vec![reply]);
            let t = During(&f, |_: &str| {
                d.forget();
            });
            assert_eq!(tick(&mut gated(t, &d), &d), "cloud: no consent");
            assert_eq!(paths(&f), ["/v1/devices/rotate"]);
            assert_eq!(*m.creds.lock().unwrap(), None);
        }
    }

    #[test]
    fn forget_during_rotation_or_registration_leaves_no_credentials() {
        const NEW: &str = "11111111111111111111111111111111";
        let fresh = String::from_utf8(creds_json(NEW, SECRET, T0 + 3600)).unwrap();
        for old in [Some(creds(T0 + 1000)), None] {
            let (d, m) = setup(old, Consent::Given);
            let f = Fake::with(vec![Ok((200, &fresh)), Ok((204, ""))]);
            let t = During(&f, |p: &str| {
                if p != REVOKE {
                    assert_eq!(d.forget(), CloudDeviceState::RevokePending);
                }
            });
            let mut cl = gated(t, &d);
            let line = tick(&mut cl, &d);
            assert_eq!(line, "cloud: consent withdrawn, revoke queued");
            assert_eq!(*m.creds.lock().unwrap(), None, "файл не появился снова");
            // Отзываются именно выданные во время удаления учётные данные.
            assert_eq!(tick(&mut cl, &d), "cloud: device revoked");
            let sent = f.sent.borrow();
            assert_eq!(header(&sent[1], "x-guardian-key-id"), Some(NEW));
            assert_eq!(*m.consent.lock().unwrap(), Consent::None);
        }
    }

    #[test]
    fn failed_revoke_is_repeated_and_shown_as_pending() {
        let (d, _) = setup(Some(creds(T0 + 3600)), Consent::Given);
        d.forget();
        let f = Fake::default(); // сети нет
        for _ in 0..2 {
            let line = tick(&mut gated(&f, &d), &d);
            assert_eq!(line, "cloud: revoke not finished, will retry");
            assert_eq!(d.status(), CloudState::RevokePending);
        }
        assert!(paths(&f).iter().all(|p| p == REVOKE));
        // Сеть вернулась; 401 — облако учётных данных уже не знает, это тоже конец.
        let f = Fake::with(vec![Ok((401, r#"{"error":"unauthorized"}"#))]);
        assert_eq!(tick(&mut gated(&f, &d), &d), "cloud: device revoked");
        assert_eq!(d.status(), CloudState::Off);
    }

    /// Отзыв подтверждает только облако: 204 или 401 `unauthorized`. Чужой ответ (прокси, заглушка) очередь не снимает.
    #[test]
    fn foreign_answer_does_not_finish_revoke() {
        let (d, m) = setup(Some(creds(T0 + 3600)), Consent::Given);
        d.forget();
        let queued = m.consent.lock().unwrap().clone();
        for (status, body) in [
            (401, ""),
            (401, "<html>Proxy login</html>"),
            (401, r#"{"error":"login_required"}"#),
            (200, "<html>Welcome</html>"),
            (403, r#"{"error":"unauthorized"}"#),
        ] {
            let f = Fake::with(vec![Ok((status, body))]);
            let line = tick(&mut gated(&f, &d), &d);
            assert_eq!(line, "cloud: revoke not finished, will retry", "{body}");
            assert_eq!(d.status(), CloudState::RevokePending, "{status} {body}");
            assert_eq!(*m.consent.lock().unwrap(), queued);
        }
        // И ротацию такой 401 не превращает в новую регистрацию.
        let (d, _) = setup(Some(creds(T0 + 1000)), Consent::Given);
        let f = Fake::with(vec![Ok((401, ""))]);
        assert_eq!(tick(&mut gated(&f, &d), &d), "cloud: request rejected");
        assert_eq!(paths(&f), ["/v1/devices/rotate"]);
    }

    #[test]
    fn upgrade_required_stops_everything_but_revoke() {
        let (d, _) = setup(None, Consent::Given);
        let f = Fake::with(vec![
            Ok((426, r#"{"error":"upgrade_required"}"#)),
            Ok((204, "")),
        ]);
        let mut cl = gated(&f, &d);
        for _ in 0..3 {
            let line = tick(&mut cl, &d);
            assert_eq!(line, "cloud: agent upgrade required, cloud paused");
        }
        assert_eq!(f.sent.borrow().len(), 1);
        assert!(cl.revoke(&creds(T0 + 3600)).is_ok());
    }

    #[test]
    fn hung_request_is_abandoned_and_not_piled_up() {
        struct Hung(Arc<Mutex<usize>>, Mutex<mpsc::Receiver<()>>);
        impl Transport for Hung {
            fn post(&self, _: &str, _: &[(&str, String)], _: &[u8]) -> Result<Response, NetError> {
                *self.0.lock().unwrap() += 1;
                let _ = self.1.lock().unwrap().recv();
                Ok(Response {
                    status: 200,
                    body: vec![],
                })
            }
        }
        let calls = Arc::new(Mutex::new(0));
        let (release, hold) = mpsc::channel();
        let b = Bounded::new(
            Hung(calls.clone(), Mutex::new(hold)),
            Duration::from_millis(300),
        );
        let post = || b.post("/x", &[], b"").map(|r| r.status);
        assert_eq!(post(), Err(NetError::Timeout));
        assert_eq!(post(), Err(NetError::Timeout), "прежний ещё жив");
        assert_eq!(*calls.lock().unwrap(), 1);
        drop(release); // завис — отпустило
        let t = std::time::Instant::now();
        while post() != Ok(200) {
            assert!(t.elapsed() < Duration::from_secs(10));
            thread::sleep(Duration::from_millis(5));
        }
    }

    /// Настоящий поток: удаление будит его сразу, не дожидаясь пяти минут.
    #[test]
    fn worker_revokes_right_after_forget() {
        struct Net(mpsc::Sender<String>);
        impl Transport for Net {
            fn post(&self, p: &str, _: &[(&str, String)], _: &[u8]) -> Result<Response, NetError> {
                self.0.send(p.to_owned()).unwrap();
                let (status, body) = match p {
                    REVOKE => (204, vec![]),
                    _ => {
                        let exp = crate::clock::now_secs() + 3600;
                        (201, creds_json(KEY, SECRET, exp))
                    }
                };
                Ok(Response { status, body })
            }
        }
        let on = Config {
            enabled: true,
            url: CONFIG.url,
        };
        let device = Arc::new(Device::new(Mem::new(None, Consent::Given)));
        let (tx, rx) = mpsc::channel();
        let wait = Duration::from_secs(10);
        let worker = start(
            &on,
            move |_: &Endpoint| Some(Net(tx)),
            device.clone(),
            |_| {},
        );
        assert_eq!(rx.recv_timeout(wait).unwrap(), "/v1/devices/register");
        assert_eq!(device.forget(), CloudDeviceState::RevokePending);
        assert_eq!(rx.recv_timeout(wait).unwrap(), REVOKE);
        drop(worker);
        // Поток вышел — облако честно «не работает».
        let t = std::time::Instant::now();
        while device.status() != CloudState::Off {
            assert!(t.elapsed() < wait, "{:?}", device.status());
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[test]
    fn log_has_no_secret_signature_or_body() {
        let fresh = String::from_utf8(creds_json(KEY, SECRET, T0 + 3600)).unwrap();
        let vault = Mem::new(None, Consent::Given);
        let device = Device::with_clock(vault.clone(), || T0);
        let mut lines = vec![];
        let f = Fake::with(vec![
            Ok((201, &fresh)),                        // регистрация
            Ok((401, r#"{"error":"unauthorized"}"#)), // ротация отвергнута
            Ok((500, &fresh)),                        // регистрация: 5xx с секретом в теле
            Err(NetError::Tls),
            Ok((429, r#"{"error":"rate_limited"}"#)),
            Ok((426, r#"{"error":"upgrade_required"}"#)),
        ]);
        let mut cl = client(&f);
        lines.push(tick(&mut cl, &device));
        *vault.creds.lock().unwrap() = Some(creds(T0 + 1000)); // пора ротировать
        for _ in 0..2 {
            lines.push(tick(&mut cl, &device)); // ротация 401 → регистрация 500 → TLS; затем 429
        }
        assert_eq!(
            tick(&mut cl, &device),
            "cloud: agent upgrade required, cloud paused"
        );
        let sent = f.sent.borrow();
        let sigs: Vec<&str> = sent
            .iter()
            .filter_map(|s| header(s, "x-guardian-signature"))
            .collect();
        assert!(!sigs.is_empty());
        for l in &lines {
            assert!(l.starts_with("cloud: "), "{l}");
            assert!(
                !l.contains(SECRET) && !l.contains(KEY) && !l.contains(&fresh),
                "{l}"
            );
            assert!(sigs.iter().all(|s| !l.contains(s)), "{l}");
        }
        // Ошибки не несут значений ответа.
        let e = format!(
            "{:?}",
            client(&Fake::with(vec![Ok((401, &fresh))])).register()
        );
        assert!(!e.contains(SECRET), "{e}");
    }
}
