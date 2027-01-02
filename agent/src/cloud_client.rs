//! Клиент службы к облаку (T-0146, [ADR 0004](../../docs/adr/0004-device-auth.md), раздел «Транспорт»).
//! data-inventory: DI-014
//!
//! Здесь — политика: адрес только `https://`, ограниченное число попыток, ответы 401/426/429 по ADR 0004, поправка
//! часов не больше суток и только в памяти. Сам HTTPS — [`crate::winhttp`] (Windows: системная проверка сертификата
//! и системный прокси). Облако выключено по умолчанию ([`CONFIG`]): тогда поток не запускается и транспорт не
//! создаётся — ни одного сетевого запроса.
//!
//! В журнал идут только фиксированные строки (`&'static str`): ни секрета, ни подписи, ни тела запроса или ответа.

use crate::cloud_auth::{self, Credentials};
use std::io;
use std::sync::mpsc;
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
}

fn error_code(body: &[u8]) -> Option<String> {
    let v: serde_json::Value = serde_json::from_slice(body).ok()?;
    Some(v.get("error")?.as_str()?.to_owned())
}

/// Клиент: транспорт, поправка часов (в памяти) и часы/пауза (подменяются в тестах).
pub struct Client<T> {
    transport: T,
    offset: i64,
    now: fn() -> u64,
    sleep: fn(Duration),
}

impl<T: Transport> Client<T> {
    pub fn new(transport: T) -> Self {
        Self::with_clock(transport, crate::clock::now_secs, thread::sleep)
    }

    pub fn with_clock(transport: T, now: fn() -> u64, sleep: fn(Duration)) -> Self {
        Self {
            transport,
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
                (401, _) => return Err(CloudError::Unauthorized),
                (426, _) => return Err(CloudError::UpgradeRequired),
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
        self.call("/v1/devices/revoke", Some(c), b"").map(drop)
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

/// Где служба держит учётные данные. В службе — `cloud_auth::store::CredentialStore`.
pub trait Vault {
    fn load(&self) -> io::Result<Option<Credentials>>;
    fn save(&self, c: &Credentials) -> io::Result<()>;
}

#[cfg(windows)]
impl Vault for cloud_auth::store::CredentialStore {
    fn load(&self) -> io::Result<Option<Credentials>> {
        cloud_auth::store::CredentialStore::load(self)
    }
    fn save(&self, c: &Credentials) -> io::Result<()> {
        cloud_auth::store::CredentialStore::save(self, c)
    }
}

/// ВРЕМЕННО (T-0237).
pub static CLOUD_BUSY: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Один круг потока: строка журнала и продолжать ли. Только фиксированный текст.
pub fn tick<T: Transport>(client: &mut Client<T>, vault: &impl Vault) -> (&'static str, bool) {
    // Испорченный файл — как «нет данных»: регистрируемся заново, новый файл его заменит.
    let current = vault.load().unwrap_or_default();
    let _busy = CLOUD_BUSY.lock().unwrap_or_else(|e| e.into_inner());
    match client.ensure(current.as_ref()) {
        Ok(None) => ("cloud: credentials valid", true),
        Ok(Some(c)) => match vault.save(&c) {
            Ok(()) => ("cloud: credentials updated", true),
            Err(_) => ("cloud: credentials not saved", true),
        },
        Err(CloudError::UpgradeRequired) => ("cloud: agent upgrade required, cloud paused", false),
        Err(CloudError::RateLimited) => ("cloud: rate limited", true),
        Err(CloudError::ClockSkew) => ("cloud: clock skew too large", true),
        Err(CloudError::Net(NetError::Tls)) => ("cloud: tls rejected", true),
        Err(CloudError::Net(_)) => ("cloud: bad response", true),
        Err(CloudError::Unavailable) => ("cloud: unavailable", true),
        Err(CloudError::Unauthorized | CloudError::Rejected(_)) => {
            ("cloud: request rejected", true)
        }
        Err(CloudError::Random) => ("cloud: no random", true),
    }
}

/// Поток облака. Остановка — `drop`: поток выходит на ближайшем ожидании (не ждём его: запрос ограничен по времени,
/// а служба остановится и без него).
pub struct Worker {
    _stop: mpsc::Sender<()>,
}

/// Запускает поток облака. Облако выключено или адрес не `https://` — `None`: ни потока, ни транспорта, ни запроса.
/// `transport` вызывается уже в потоке; `None` — транспорт не открылся.
pub fn start<T, V>(
    config: &Config,
    transport: impl FnOnce(&Endpoint) -> Option<T> + Send + 'static,
    vault: V,
    log: impl Fn(&'static str) + Send + 'static,
) -> Option<Worker>
where
    T: Transport,
    V: Vault + Send + 'static,
{
    if !config.enabled {
        return None;
    }
    let Some(ep) = Endpoint::parse(config.url) else {
        log("cloud: bad endpoint, cloud off");
        return None;
    };
    let (stop, stopped) = mpsc::channel::<()>();
    thread::spawn(move || {
        let Some(t) = transport(&ep) else {
            return log("cloud: transport unavailable, cloud off");
        };
        let mut client = Client::new(t);
        loop {
            let (line, more) = tick(&mut client, &vault);
            log(line);
            if !more || stopped.recv_timeout(CHECK_INTERVAL) != Err(mpsc::RecvTimeoutError::Timeout)
            {
                return;
            }
        }
    });
    Some(Worker { _stop: stop })
}

#[cfg(test)]
mod tests {
    use super::*;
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

    fn client(f: &Fake) -> Client<&Fake> {
        Client::with_clock(f, || T0, |_| {})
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
        let vault = Mem::default();
        let w = start(
            &CONFIG,
            move |_: &Endpoint| -> Option<Fake> {
                *c.lock().unwrap() += 1;
                None
            },
            vault.clone(),
            |_| {},
        );
        assert!(w.is_none());
        thread::sleep(Duration::from_millis(50));
        assert_eq!(*calls.lock().unwrap(), 0, "транспорт не создаётся");
        assert_eq!(*vault.loads.lock().unwrap(), 0, "хранилище не читается");
        // Адрес http:// при включённом облаке — тоже ни потока, ни транспорта.
        let http = Config {
            enabled: true,
            url: "http://cloud.guardian.invalid",
        };
        assert!(start(
            &http,
            |_: &Endpoint| -> Option<Fake> { panic!("транспорт") },
            Mem::default(),
            |_| {}
        )
        .is_none());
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
        let mut c = Client::with_clock(&f, || T0, |d| PAUSES.lock().unwrap().push(d));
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

    /// Хранилище в памяти.
    #[derive(Clone, Default)]
    struct Mem {
        c: Arc<Mutex<Option<Credentials>>>,
        loads: Arc<Mutex<usize>>,
    }
    impl Vault for Mem {
        fn load(&self) -> io::Result<Option<Credentials>> {
            *self.loads.lock().unwrap() += 1;
            Ok(self.c.lock().unwrap().clone())
        }
        fn save(&self, c: &Credentials) -> io::Result<()> {
            *self.c.lock().unwrap() = Some(c.clone());
            Ok(())
        }
    }

    #[test]
    fn log_has_no_secret_signature_or_body() {
        let fresh = String::from_utf8(creds_json(KEY, SECRET, T0 + 3600)).unwrap();
        let vault = Mem::default();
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
        lines.push(tick(&mut cl, &vault).0);
        *vault.c.lock().unwrap() = Some(creds(T0 + 1000)); // пора ротировать
        for _ in 0..2 {
            lines.push(tick(&mut cl, &vault).0); // ротация 401 → регистрация 500 → TLS; затем 429
        }
        assert_eq!(
            tick(&mut cl, &vault),
            ("cloud: agent upgrade required, cloud paused", false)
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
