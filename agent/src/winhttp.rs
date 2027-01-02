//! HTTPS к облаку через WinHTTP (T-0146): системная проверка сертификата (цепочка до доверенного корня Windows,
//! срок, имя, отзыв) и системный прокси (`WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY`: настройка WinHTTP и WPAD — то, что
//! видит служба, а не настройки браузера пользователя). Ключ сервера не закрепляется — решение владельца в ADR 0004.
//!
//! Флагов «игнорировать ошибку сертификата» в рабочем коде нет: они ставятся только в тестах (`ignore`), чтобы
//! локальный тестовый сервер с самоподписанным сертификатом проверялся по остальным признакам (срок, имя).
//! Перенаправления выключены, ответ 3xx — отказ; cookies выключены; тело ответа ограничено.

use crate::cloud_client::{
    read_limited, Endpoint, NetError, Response, Transport, MAX_RESPONSE_BYTES,
};
use std::ffi::c_void;
use std::time::Duration;
use windows_sys::Win32::Foundation::GetLastError;
use windows_sys::Win32::Networking::WinHttp::*;
use windows_sys::Win32::Security::Cryptography::{CertFreeCertificateContext, CERT_CONTEXT};

/// Ожидание: разрешение имени, соединение, отправка и каждый приём.
pub const TIMEOUT: Duration = Duration::from_secs(15);

struct Handle(*mut c_void);

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: дескриптор открыт WinHTTP и закрывается ровно один раз.
        unsafe { WinHttpCloseHandle(self.0) };
    }
}

fn open(h: *mut c_void) -> Result<Handle, NetError> {
    if h.is_null() {
        Err(last_error())
    } else {
        Ok(Handle(h))
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn last_error() -> NetError {
    // SAFETY: без аргументов.
    match unsafe { GetLastError() } {
        ERROR_WINHTTP_SECURE_FAILURE | ERROR_WINHTTP_SECURE_FAILURE_PROXY => NetError::Tls,
        ERROR_WINHTTP_TIMEOUT => NetError::Timeout,
        _ => NetError::Network,
    }
}

/// Ответ пришёл по TLS. Отказ прокси построить туннель (407 — нужен вход, 502 и т. п.) WinHTTP отдаёт как обычный ответ
/// с кодом, но сертификата сервера у такого запроса нет: за ответ сайта его принимать нельзя.
fn has_server_cert(req: &Handle) -> bool {
    let mut cert: *const CERT_CONTEXT = std::ptr::null();
    let mut len = std::mem::size_of_val(&cert) as u32;
    // SAFETY: буфер — указатель на стеке, длина его; полученный контекст освобождается один раз (null допустим).
    unsafe {
        let ok = WinHttpQueryOption(
            req.0,
            WINHTTP_OPTION_SERVER_CERT_CONTEXT,
            (&mut cert as *mut *const CERT_CONTEXT).cast(),
            &mut len,
        );
        let found = ok != 0 && !cert.is_null();
        CertFreeCertificateContext(cert);
        found
    }
}

fn set_u32(h: &Handle, option: u32, value: u32) -> bool {
    // SAFETY: буфер — u32 на стеке, длина его.
    unsafe { WinHttpSetOption(h.0, option, (&value as *const u32).cast(), 4) != 0 }
}

pub struct WinHttp {
    _session: Handle,
    connect: Handle,
    /// Только тесты: исключения проверки сертификата для локального сервера (в рабочем коде их нет).
    #[cfg(test)]
    ignore: u32,
}

impl WinHttp {
    pub fn new(ep: &Endpoint) -> Option<Self> {
        Self::open(ep, TIMEOUT).ok()
    }

    fn open(ep: &Endpoint, timeout: Duration) -> Result<Self, NetError> {
        let agent = wide("GuardianAI");
        // SAFETY: строки живут до конца вызова; прокси — системный (null для имени и исключений).
        let session = open(unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        })?;
        Self::with_session(session, ep, timeout)
    }

    /// Только тесты: прокси-заглушка вместо системного.
    #[cfg(test)]
    fn open_via(ep: &Endpoint, timeout: Duration, proxy: &str) -> Result<Self, NetError> {
        let (agent, proxy) = (wide("GuardianAI"), wide(proxy));
        // SAFETY: строки живут до конца вызова.
        let session = open(unsafe {
            WinHttpOpen(
                agent.as_ptr(),
                WINHTTP_ACCESS_TYPE_NAMED_PROXY,
                proxy.as_ptr(),
                std::ptr::null(),
                0,
            )
        })?;
        Self::with_session(session, ep, timeout)
    }

    fn with_session(session: Handle, ep: &Endpoint, timeout: Duration) -> Result<Self, NetError> {
        let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        // SAFETY: дескриптор сессии открыт.
        if unsafe { WinHttpSetTimeouts(session.0, ms, ms, ms, ms) } == 0 {
            return Err(last_error());
        }
        // TLS 1.2 и 1.3; где WinHTTP не знает 1.3 (старые сборки Windows 10) — только 1.2.
        let tls12 = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if !set_u32(
            &session,
            WINHTTP_OPTION_SECURE_PROTOCOLS,
            tls12 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3,
        ) && !set_u32(&session, WINHTTP_OPTION_SECURE_PROTOCOLS, tls12)
        {
            return Err(last_error());
        }
        if !set_u32(
            &session,
            WINHTTP_OPTION_REDIRECT_POLICY,
            WINHTTP_OPTION_REDIRECT_POLICY_NEVER,
        ) {
            return Err(last_error());
        }
        let host = wide(&ep.host);
        // SAFETY: сессия открыта, строка хоста живёт до конца вызова.
        let connect = open(unsafe { WinHttpConnect(session.0, host.as_ptr(), ep.port, 0) })?;
        Ok(Self {
            _session: session,
            connect,
            #[cfg(test)]
            ignore: 0,
        })
    }

    #[cfg(test)]
    fn security_flags(&self) -> u32 {
        self.ignore
    }

    #[cfg(not(test))]
    fn security_flags(&self) -> u32 {
        0
    }
}

impl WinHttp {
    /// Один запрос и код ответа; тело ответа ещё не прочитано. Перенаправление — ошибка.
    fn request(
        &self,
        verb: &str,
        path: &str,
        headers: &str,
        body: &[u8],
    ) -> Result<(Handle, u16), NetError> {
        let (verb, object) = (wide(verb), wide(path));
        // SAFETY: строки живут до конца вызова; типы ответа — по умолчанию (null); только HTTPS.
        let req = open(unsafe {
            WinHttpOpenRequest(
                self.connect.0,
                verb.as_ptr(),
                object.as_ptr(),
                std::ptr::null(),
                std::ptr::null(),
                std::ptr::null(),
                WINHTTP_FLAG_SECURE,
            )
        })?;
        // Проверка отзыва — всегда в рабочем коде. Тест с разрешённым неизвестным корнем её не включает: у тестового
        // сертификата нет адреса списка отзыва, а флага «игнорировать сбой проверки отзыва» у WinHTTP нет.
        let flags = self.security_flags();
        let ok = set_u32(
            &req,
            WINHTTP_OPTION_DISABLE_FEATURE,
            WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS | WINHTTP_DISABLE_AUTHENTICATION,
        ) && set_u32(
            // Сервер или прокси просит вход — учётная запись службы не отправляется никому. Одной этой политики мало: на
            // запрос NTLM уходит первое сообщение с именем компьютера, поэтому вход ещё и выключен целиком (выше).
            &req,
            WINHTTP_OPTION_AUTOLOGON_POLICY,
            WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH,
        ) && (flags != 0
            || set_u32(
                &req,
                WINHTTP_OPTION_ENABLE_FEATURE,
                WINHTTP_ENABLE_SSL_REVOCATION,
            ))
            && (flags == 0 || set_u32(&req, WINHTTP_OPTION_SECURITY_FLAGS, flags));
        if !ok {
            return Err(last_error());
        }
        let text: Vec<u16> = headers.encode_utf16().collect();
        let len = u32::try_from(body.len()).map_err(|_| NetError::TooLarge)?;
        // У пустого среза указатель ненулевой, но висячий, и WinHTTP по нему читает: пустое передаётся как null.
        let head = if text.is_empty() {
            std::ptr::null()
        } else {
            text.as_ptr()
        };
        let data = if body.is_empty() {
            std::ptr::null()
        } else {
            body.as_ptr()
        };
        // SAFETY: заголовки и тело живут до конца синхронного вызова.
        let sent = unsafe {
            WinHttpSendRequest(req.0, head, text.len() as u32, data.cast(), len, len, 0) != 0
                && WinHttpReceiveResponse(req.0, std::ptr::null_mut()) != 0
        };
        if !sent {
            return Err(last_error());
        }
        if !has_server_cert(&req) {
            return Err(NetError::Network);
        }
        let status = query_number(&req, WINHTTP_QUERY_STATUS_CODE).ok_or_else(last_error)?;
        let status = u16::try_from(status).map_err(|_| NetError::Network)?;
        if (300..400).contains(&status) {
            return Err(NetError::Redirect);
        }
        Ok((req, status))
    }

    /// `GET` без тела и своих заголовков (T-0155): ни параметров, ни идентификатора устройства, ни cookies. Тело
    /// ответа 200 уходит в `sink` частями; больше `limit` — [`NetError::TooLarge`], меньше объявленной длины — обрыв.
    /// Другой код ответа возвращается без тела.
    pub fn get(
        &self,
        path: &str,
        limit: u64,
        sink: &mut dyn FnMut(&[u8]) -> Result<(), NetError>,
    ) -> Result<u16, NetError> {
        let (req, status) = self.request("GET", path, "", &[])?;
        if status != 200 {
            return Ok(status);
        }
        let declared = query_number(&req, WINHTTP_QUERY_CONTENT_LENGTH).map(u64::from);
        if declared.is_some_and(|n| n > limit) {
            return Err(NetError::TooLarge);
        }
        let (mut buf, mut total) = (vec![0u8; 1 << 16], 0u64);
        loop {
            let n = read(&req, &mut buf)?;
            if n == 0 {
                break;
            }
            total += n as u64;
            if total > limit {
                return Err(NetError::TooLarge);
            }
            sink(&buf[..n])?;
        }
        if declared.is_some_and(|n| n != total) {
            return Err(NetError::Network);
        }
        Ok(status)
    }
}

/// Числовой заголовок ответа; нет его или не число — `None`.
fn query_number(req: &Handle, what: u32) -> Option<u32> {
    let (mut value, mut size) = (0u32, 4u32);
    // SAFETY: число в u32 на стеке; имя заголовка — по индексу (null).
    let got = unsafe {
        WinHttpQueryHeaders(
            req.0,
            what | WINHTTP_QUERY_FLAG_NUMBER,
            std::ptr::null(),
            (&mut value as *mut u32).cast(),
            &mut size,
            std::ptr::null_mut(),
        )
    };
    (got != 0).then_some(value)
}

fn read(req: &Handle, buf: &mut [u8]) -> Result<usize, NetError> {
    let mut n = 0u32;
    // SAFETY: буфер вызывающего, длина его.
    let ok = unsafe { WinHttpReadData(req.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n) };
    if ok == 0 {
        Err(last_error())
    } else {
        Ok(n as usize)
    }
}

impl Transport for WinHttp {
    fn post(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Response, NetError> {
        let mut text = String::new();
        for (k, v) in headers {
            text += &format!("{k}: {v}\r\n");
        }
        if !body.is_empty() {
            text += "content-type: application/json\r\n";
        }
        let (req, status) = self.request("POST", path, &text, body)?;
        let body = read_limited(|buf| read(&req, buf), MAX_RESPONSE_BYTES)?;
        Ok(Response { status, body })
    }
}

#[cfg(test)]
mod tests {
    //! Локальный тестовый TLS-сервер (rustls) на 127.0.0.1 с сертификатом, созданным в тесте (rcgen). Наружу —
    //! ни одного запроса. Сертификат самоподписанный, поэтому для проверки срока и имени тесты разрешают только
    //! «неизвестный корень» (и тогда не включают проверку отзыва); без этого тот же сертификат отвергается.
    use super::*;
    use rcgen::{date_time_ymd, CertificateParams, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};
    use std::thread;

    const TEST_CA: u32 = SECURITY_FLAG_IGNORE_UNKNOWN_CA;

    #[derive(Clone, Copy)]
    enum Cert {
        Good,
        Expired,
        OtherName,
    }

    fn tls_config(kind: Cert) -> Arc<rustls::ServerConfig> {
        let name = match kind {
            Cert::OtherName => "other.example.test",
            _ => "127.0.0.1",
        };
        let mut p = CertificateParams::new(vec![name.to_owned()]).unwrap();
        if let Cert::Expired = kind {
            p.not_before = date_time_ymd(2020, 1, 1);
            p.not_after = date_time_ymd(2021, 1, 1);
        }
        let key = KeyPair::generate().unwrap();
        let cert = p.self_signed(&key).unwrap();
        // Тестовый сервер: постквантовый обмен ключами не нужен, а aws-lc-rs тянул бы сборку C/CMake.
        #[allow(deprecated)]
        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(cert.der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
            )
            .unwrap();
        Arc::new(cfg)
    }

    /// Что сервер получил: число запросов (дошедших до HTTP) и их сырые байты.
    type Seen = Arc<Mutex<Vec<Vec<u8>>>>;

    fn read_request(s: &mut (impl Read + ?Sized)) -> Option<Vec<u8>> {
        let mut data = vec![];
        let mut buf = [0u8; 4096];
        loop {
            let n = s.read(&mut buf).ok().filter(|&n| n > 0)?;
            data.extend_from_slice(&buf[..n]);
            if let Some(end) = data.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = String::from_utf8_lossy(&data[..end]).to_lowercase();
                let len: usize = head
                    .lines()
                    .find_map(|l| l.strip_prefix("content-length:"))
                    .and_then(|v| v.trim().parse().ok())
                    .unwrap_or(0);
                if data.len() >= end + 4 + len {
                    return Some(data);
                }
            }
        }
    }

    /// Сервер: `tls` — None означает обычный HTTP без TLS; `reply` — ответ целиком (None — молчать).
    fn server(tls: Option<Cert>, reply: Option<Vec<u8>>) -> (Endpoint, Seen) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen: Seen = Arc::default();
        let s2 = seen.clone();
        let cfg = tls.map(tls_config);
        thread::spawn(move || {
            for tcp in l.incoming().flatten() {
                let (cfg, reply, seen) = (cfg.clone(), reply.clone(), s2.clone());
                thread::spawn(move || {
                    let mut tcp = tcp;
                    let serve = |s: &mut dyn ReadWrite| {
                        if let Some(req) = read_request(s) {
                            seen.lock().unwrap().push(req);
                            match &reply {
                                Some(r) => {
                                    let _ = s.write_all(r);
                                    let _ = s.flush();
                                }
                                None => thread::sleep(Duration::from_secs(10)),
                            }
                        }
                    };
                    match cfg {
                        Some(cfg) => {
                            let conn = rustls::ServerConnection::new(cfg).unwrap();
                            let mut s = rustls::StreamOwned::new(conn, tcp);
                            serve(&mut s);
                            s.conn.send_close_notify();
                            let _ = s.flush();
                        }
                        None => serve(&mut tcp),
                    }
                });
            }
        });
        (
            Endpoint {
                host: "127.0.0.1".into(),
                port,
            },
            seen,
        )
    }

    trait ReadWrite: Read + Write {}
    impl<T: Read + Write> ReadWrite for T {}

    fn http(status: &str, extra: &str, body: &[u8]) -> Vec<u8> {
        let mut r = format!(
            "HTTP/1.1 {status}\r\ncontent-length: {}\r\nconnection: close\r\n{extra}\r\n",
            body.len()
        )
        .into_bytes();
        r.extend_from_slice(body);
        r
    }

    fn client(ep: &Endpoint, ignore: u32, timeout: Duration) -> WinHttp {
        let mut c = WinHttp::open(ep, timeout).unwrap();
        c.ignore = ignore;
        c
    }

    fn post(c: &WinHttp) -> Result<Response, NetError> {
        c.post(
            "/v1/devices/revoke",
            &[("x-guardian-agent-version", "0.1.0".into())],
            b"{}",
        )
    }

    #[test]
    fn valid_test_certificate_gives_response() {
        let (ep, seen) = server(
            Some(Cert::Good),
            Some(http("200 OK", "", br#"{"ok":true}"#)),
        );
        let r = post(&client(&ep, TEST_CA, TIMEOUT)).unwrap();
        assert_eq!(
            (r.status, r.body.as_slice()),
            (200, br#"{"ok":true}"#.as_slice())
        );
        let req = String::from_utf8(seen.lock().unwrap()[0].clone()).unwrap();
        assert!(
            req.starts_with("POST /v1/devices/revoke HTTP/1.1\r\n"),
            "{req}"
        );
        assert!(
            req.contains("x-guardian-agent-version: 0.1.0\r\n") && req.ends_with("\r\n\r\n{}"),
            "{req}"
        );
        assert!(!req.to_lowercase().contains("cookie"), "{req}");
    }

    #[test]
    fn untrusted_expired_or_wrong_name_certificate_is_rejected() {
        // Неизвестный корень: системная проверка без исключений — отказ.
        let (ep, seen) = server(Some(Cert::Good), Some(http("200 OK", "", b"{}")));
        assert_eq!(post(&client(&ep, 0, TIMEOUT)).err(), Some(NetError::Tls));
        // Просрочен или выдан другому имени — отказ, даже когда неизвестный корень разрешён.
        let (ep2, seen2) = server(Some(Cert::Expired), Some(http("200 OK", "", b"{}")));
        assert_eq!(
            post(&client(&ep2, TEST_CA, TIMEOUT)).err(),
            Some(NetError::Tls)
        );
        let (ep3, seen3) = server(Some(Cert::OtherName), Some(http("200 OK", "", b"{}")));
        assert_eq!(
            post(&client(&ep3, TEST_CA, TIMEOUT)).err(),
            Some(NetError::Tls)
        );
        for s in [seen, seen2, seen3] {
            assert!(
                s.lock().unwrap().is_empty(),
                "запрос не ушёл до проверки сертификата"
            );
        }
    }

    #[test]
    fn plain_http_is_not_accepted() {
        let (ep, seen) = server(None, Some(http("200 OK", "", b"{}")));
        assert!(post(&client(&ep, TEST_CA, Duration::from_secs(3))).is_err());
        assert!(
            seen.lock().unwrap().is_empty(),
            "по HTTP тело не отправляется"
        );
    }

    #[test]
    fn redirect_is_not_followed() {
        for code in [
            "301 Moved Permanently",
            "302 Found",
            "307 Temporary Redirect",
            "308 Permanent Redirect",
        ] {
            let (target, target_seen) = server(Some(Cert::Good), Some(http("200 OK", "", b"{}")));
            let loc = format!(
                "location: https://127.0.0.1:{}/v1/devices/revoke\r\n",
                target.port
            );
            let (ep, seen) = server(Some(Cert::Good), Some(http(code, &loc, b"")));
            assert_eq!(
                post(&client(&ep, TEST_CA, TIMEOUT)).err(),
                Some(NetError::Redirect),
                "{code}"
            );
            assert_eq!(seen.lock().unwrap().len(), 1);
            assert!(
                target_seen.lock().unwrap().is_empty(),
                "{code}: по перенаправлению не пошли"
            );
        }
    }

    #[test]
    fn large_response_is_cut_off() {
        let big = vec![b'x'; MAX_RESPONSE_BYTES + 1];
        let (ep, _) = server(Some(Cert::Good), Some(http("200 OK", "", &big)));
        assert_eq!(
            post(&client(&ep, TEST_CA, TIMEOUT)).err(),
            Some(NetError::TooLarge)
        );
        let fits = vec![b'x'; MAX_RESPONSE_BYTES];
        let (ep, _) = server(Some(Cert::Good), Some(http("200 OK", "", &fits)));
        assert_eq!(
            post(&client(&ep, TEST_CA, TIMEOUT)).unwrap().body.len(),
            MAX_RESPONSE_BYTES
        );
    }

    #[test]
    fn silent_server_times_out() {
        let (ep, _) = server(Some(Cert::Good), None);
        let t = std::time::Instant::now();
        assert_eq!(
            post(&client(&ep, TEST_CA, Duration::from_secs(1))).err(),
            Some(NetError::Timeout)
        );
        assert!(t.elapsed() < Duration::from_secs(8), "{:?}", t.elapsed());
    }

    fn get(c: &WinHttp, limit: u64) -> Result<(u16, Vec<u8>), NetError> {
        let mut out = vec![];
        let status = c.get("/feeds/kev.json", limit, &mut |b| {
            out.extend_from_slice(b);
            Ok(())
        })?;
        Ok((status, out))
    }

    /// T-0155: наружу — только строка запроса и то, без чего HTTP не работает; присланная cookie не возвращается.
    #[test]
    fn get_sends_nothing_but_the_request_line() {
        let cookie = "set-cookie: id=1; path=/\r\n";
        let (ep, seen) = server(Some(Cert::Good), Some(http("200 OK", cookie, b"data")));
        let c = client(&ep, TEST_CA, TIMEOUT);
        for _ in 0..2 {
            assert_eq!(get(&c, 4).unwrap(), (200, b"data".to_vec()));
        }
        let expected = format!(
            "GET /feeds/kev.json HTTP/1.1\r\nConnection: Keep-Alive\r\nUser-Agent: GuardianAI\r\nHost: 127.0.0.1:{}\r\n\r\n",
            ep.port
        );
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        for req in seen.iter() {
            assert_eq!(String::from_utf8_lossy(req), expected);
        }
    }

    /// Сервер просит NTLM: учётная запись службы наружу не уходит, повторного запроса нет, 401 — просто код ответа.
    #[test]
    fn windows_credentials_are_never_sent() {
        let ask = "www-authenticate: NTLM\r\nwww-authenticate: Negotiate\r\n";
        let (ep, seen) = server(Some(Cert::Good), Some(http("401 Unauthorized", ask, b"")));
        let c = client(&ep, TEST_CA, TIMEOUT);
        assert_eq!(get(&c, 9), Ok((401, vec![])));
        let seen = seen.lock().unwrap().clone();
        assert_eq!(seen.len(), 1, "повторного запроса нет");
        let req = String::from_utf8_lossy(&seen[0]).to_lowercase();
        assert!(!req.contains("authorization"), "{req}");
        // Политика задана явно, а не по умолчанию (там вход разрешён узлам интрасети).
        let (req, _) = c.request("GET", "/", "", &[]).unwrap();
        let (mut policy, mut size) = (0u32, 4u32);
        // SAFETY: буфер — u32 на стеке, длина его.
        let ok = unsafe {
            WinHttpQueryOption(
                req.0,
                WINHTTP_OPTION_AUTOLOGON_POLICY,
                (&mut policy as *mut u32).cast(),
                &mut size,
            )
        };
        assert_eq!((ok, policy), (1, WINHTTP_AUTOLOGON_SECURITY_LEVEL_HIGH));
    }

    /// Клиент через заданный прокси (в рабочем коде прокси только системный).
    fn through_proxy(proxy: &Endpoint) -> WinHttp {
        let site = Endpoint {
            host: "site.invalid".into(),
            port: 443,
        };
        let proxy = format!("{}:{}", proxy.host, proxy.port);
        WinHttp::open_via(&site, TIMEOUT, &proxy).unwrap()
    }

    /// Прокси требует вход (407) или не строит туннель: связи нет, учётная запись не уходит, а ответ прокси не выдаётся
    /// за ответ сайта — он пришёл без проверенного TLS (по `Date` облака поправляются часы).
    #[test]
    fn proxy_asking_for_login_means_no_connection_and_no_credentials() {
        let ask = "proxy-authenticate: NTLM\r\nproxy-authenticate: Negotiate\r\ndate: Fri, 01 Jan 2027 00:00:00 GMT\r\n";
        for status in ["407 Proxy Authentication Required", "502 Bad Gateway"] {
            let (proxy, seen) = server(None, Some(http(status, ask, b"{}")));
            let c = through_proxy(&proxy);
            assert_eq!(get(&c, 9), Err(NetError::Network), "{status}");
            assert!(post(&c).is_err(), "{status}");
            let seen = seen.lock().unwrap().clone();
            assert_eq!(seen.len(), 2, "{status}: по одному запросу, без повтора");
            for req in seen {
                let req = String::from_utf8_lossy(&req).to_lowercase();
                assert!(req.starts_with("connect site.invalid:443 "), "{req}");
                assert!(!req.contains("authorization"), "{req}");
            }
        }
    }

    #[test]
    fn get_rejects_bad_certificate_plain_http_and_redirect() {
        let ok = || Some(http("200 OK", "", b"data"));
        for (cert, ignore) in [
            (Cert::Good, 0),
            (Cert::Expired, TEST_CA),
            (Cert::OtherName, TEST_CA),
        ] {
            let (ep, seen) = server(Some(cert), ok());
            assert_eq!(get(&client(&ep, ignore, TIMEOUT), 9), Err(NetError::Tls));
            assert!(seen.lock().unwrap().is_empty());
        }
        let (ep, seen) = server(None, ok());
        assert!(get(&client(&ep, TEST_CA, Duration::from_secs(3)), 9).is_err());
        assert!(seen.lock().unwrap().is_empty());

        let (other, other_seen) = server(Some(Cert::Good), ok());
        let loc = format!(
            "location: https://127.0.0.1:{}/feeds/kev.json\r\n",
            other.port
        );
        let (ep, _) = server(Some(Cert::Good), Some(http("302 Found", &loc, b"")));
        let r = get(&client(&ep, TEST_CA, TIMEOUT), 9);
        assert_eq!(r, Err(NetError::Redirect));
        assert!(other_seen.lock().unwrap().is_empty());
    }

    #[test]
    fn get_rejects_truncated_and_too_large_body() {
        let run = |reply: Vec<u8>, limit| {
            let (ep, _) = server(Some(Cert::Good), Some(reply));
            get(&client(&ep, TEST_CA, TIMEOUT), limit)
        };
        let full = http("200 OK", "", &[b'x'; 100_000]);
        assert_eq!(run(full.clone(), 100_000).unwrap().1.len(), 100_000);
        assert_eq!(run(full.clone(), 99_999), Err(NetError::TooLarge));
        assert_eq!(
            run(full[..90_000].to_vec(), 100_000),
            Err(NetError::Network)
        );
        // Длина не объявлена: предел считается по прочитанному.
        let mut open_end = b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\n".to_vec();
        open_end.extend([b'x'; 100_000]);
        assert_eq!(run(open_end, 99_999), Err(NetError::TooLarge));
        // Не 200 — код без тела.
        assert_eq!(
            run(http("404 Not Found", "", b"page"), 9),
            Ok((404, vec![]))
        );
    }

    #[test]
    fn production_code_sets_no_certificate_exceptions() {
        assert_eq!(
            WinHttp::open(
                &Endpoint {
                    host: "127.0.0.1".into(),
                    port: 1
                },
                TIMEOUT
            )
            .unwrap()
            .ignore,
            0
        );
        // Флаги SECURITY_FLAG_IGNORE_* упоминаются только в тестовом модуле этого файла.
        let src = include_str!("winhttp.rs");
        let (code, tests) = src.split_once("#[cfg(test)]\nmod tests").unwrap();
        assert!(
            !code.contains("SECURITY_FLAG_IGNORE"),
            "исключения проверки — только в тестах"
        );
        assert!(tests.contains("SECURITY_FLAG_IGNORE_UNKNOWN_CA"));
    }
}
