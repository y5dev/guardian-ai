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

/// Ожидание: разрешение имени, соединение, отправка и каждый приём.
pub const TIMEOUT: Duration = Duration::from_secs(15);

struct Handle(*mut c_void);

// SAFETY: дескрипторы WinHTTP не привязаны к потоку; сессией и соединением можно пользоваться из разных потоков.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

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
    classify(unsafe { GetLastError() })
}

/// Код ошибки WinHTTP. Сбой защищённого канала (рукопожатие TLS не состоялось) — тоже ошибка TLS, а не «нет сети».
fn classify(code: u32) -> NetError {
    match code {
        ERROR_WINHTTP_SECURE_FAILURE
        | ERROR_WINHTTP_SECURE_FAILURE_PROXY
        | ERROR_WINHTTP_SECURE_CHANNEL_ERROR
        | ERROR_WINHTTP_CLIENT_AUTH_CERT_NEEDED => NetError::Tls,
        ERROR_WINHTTP_TIMEOUT => NetError::Timeout,
        _ => NetError::Network,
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

impl Transport for WinHttp {
    fn post(
        &self,
        path: &str,
        headers: &[(&str, String)],
        body: &[u8],
    ) -> Result<Response, NetError> {
        let (verb, object) = (wide("POST"), wide(path));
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
        let mut text = String::new();
        for (k, v) in headers {
            text += &format!("{k}: {v}\r\n");
        }
        if !body.is_empty() {
            text += "content-type: application/json\r\n";
        }
        let text: Vec<u16> = text.encode_utf16().collect();
        let len = u32::try_from(body.len()).map_err(|_| NetError::TooLarge)?;
        // SAFETY: заголовки и тело живут до конца синхронного вызова.
        let sent = unsafe {
            WinHttpSendRequest(
                req.0,
                text.as_ptr(),
                text.len() as u32,
                body.as_ptr().cast(),
                len,
                len,
                0,
            ) != 0
                && WinHttpReceiveResponse(req.0, std::ptr::null_mut()) != 0
        };
        if !sent {
            return Err(last_error());
        }
        let (mut status, mut size) = (0u32, 4u32);
        // SAFETY: число в u32 на стеке; имя заголовка — по индексу (null).
        let got = unsafe {
            WinHttpQueryHeaders(
                req.0,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                std::ptr::null(),
                (&mut status as *mut u32).cast(),
                &mut size,
                std::ptr::null_mut(),
            )
        };
        if got == 0 {
            return Err(last_error());
        }
        let status = u16::try_from(status).map_err(|_| NetError::Network)?;
        if (300..400).contains(&status) {
            return Err(NetError::Redirect);
        }
        let body = read_limited(
            |buf| {
                let mut n = 0u32;
                // SAFETY: буфер на стеке вызывающего, длина его.
                let ok = unsafe {
                    WinHttpReadData(req.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n)
                };
                if ok == 0 {
                    Err(last_error())
                } else {
                    Ok(n as usize)
                }
            },
            MAX_RESPONSE_BYTES,
        )?;
        Ok(Response { status, body })
    }
}

#[cfg(test)]
mod tests {
    //! Локальный тестовый TLS-сервер (rustls) на 127.0.0.1 с сертификатом, созданным в тесте (rcgen). Наружу —
    //! ни одного запроса. Сертификат самоподписанный, поэтому для проверки срока и имени тесты разрешают только
    //! «неизвестный корень» (и тогда не включают проверку отзыва); без этого тот же сертификат отвергается.
    use super::*;
    use crate::cloud_client::Bounded;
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
        serve(tls, reply, false)
    }

    fn serve(tls: Option<Cert>, reply: Option<Vec<u8>>, drip: bool) -> (Endpoint, Seen) {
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
                                    // `drip` — по байту каждые 20 мс: каждый шаг быстрый, весь ответ — нет.
                                    let (chunk, pause) =
                                        if drip { (1, 20) } else { (r.len().max(1), 0) };
                                    for part in r.chunks(chunk) {
                                        if s.write_all(part).and_then(|()| s.flush()).is_err() {
                                            break;
                                        }
                                        thread::sleep(Duration::from_millis(pause));
                                    }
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

    fn post(c: &impl Transport) -> Result<Response, NetError> {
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

    #[test]
    fn slow_response_is_cut_by_the_total_deadline() {
        // 400 байт по 20 мс — не меньше 8 с, а каждый шаг быстрее своего тайм-аута. Медленные и заголовки, и тело.
        let pad = format!("x-pad: {}\r\n", "p".repeat(400));
        for (extra, body) in [(pad.as_str(), &[][..]), ("", &[b'x'; 400][..])] {
            let reply = http("200 OK", extra, body);
            let (ep, seen) = serve(Some(Cert::Good), Some(reply), true);
            let c = client(&ep, TEST_CA, Duration::from_secs(2));
            let c = Bounded::new(c, Duration::from_secs(3));
            let t = std::time::Instant::now();
            assert_eq!(post(&c).err(), Some(NetError::Timeout), "{extra}");
            let t = t.elapsed();
            assert!(
                t < Duration::from_secs(7),
                "{t:?}, заголовок: {}",
                extra.len()
            );
            assert_eq!(seen.lock().unwrap().len(), 1);
        }
    }

    /// Сервер просит NTLM: учётная запись службы наружу не уходит, повторного запроса нет.
    #[test]
    fn post_never_sends_windows_credentials() {
        let ask = "www-authenticate: NTLM\r\nwww-authenticate: Negotiate\r\n";
        let (ep, seen) = server(Some(Cert::Good), Some(http("401 Unauthorized", ask, b"{}")));
        assert_eq!(post(&client(&ep, TEST_CA, TIMEOUT)).unwrap().status, 401);
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1, "повторного запроса нет");
        let req = String::from_utf8_lossy(&seen[0]).to_lowercase();
        assert!(!req.contains("authorization"), "{req}");
    }

    #[test]
    fn broken_tls_channel_is_a_tls_error() {
        assert_eq!(classify(ERROR_WINHTTP_SECURE_CHANNEL_ERROR), NetError::Tls);
        assert_eq!(classify(ERROR_WINHTTP_SECURE_FAILURE), NetError::Tls);
        assert_eq!(classify(ERROR_WINHTTP_CANNOT_CONNECT), NetError::Network);
        assert_eq!(classify(ERROR_WINHTTP_TIMEOUT), NetError::Timeout);
        // Вместо рукопожатия TLS сервер отвечает мусором.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        thread::spawn(move || {
            for mut s in l.incoming().flatten() {
                let _ = s.read(&mut [0u8; 4096]);
                let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\n\r\n");
            }
        });
        let ep = Endpoint {
            host: "127.0.0.1".into(),
            port,
        };
        let r = post(&client(&ep, TEST_CA, Duration::from_secs(3)));
        assert_eq!(r.err(), Some(NetError::Tls));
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
