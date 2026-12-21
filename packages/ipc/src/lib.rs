//! IPC десктоп ↔ служба (граница Г2 в docs/THREAT_MODEL.md, УГ-01/02/06).
//!
//! Одно соединение — одна команда: служба шлёт `IpcHello` (одноразовый токен + снимок), клиент отвечает `IpcRequest`
//! с этим токеном, снимком и командой из закрытого перечня, служба — `IpcResponse`. Все сообщения проходят
//! `parse_*`/`validate()` из shared-types; размер сообщения ограничен `MAX_MESSAGE`, каждое чтение и запись — `IO_TIMEOUT`.
//! Канал Windows (DACL, проверка сторон, таймауты) — модуль [`pipe`].

use guardian_shared_types::{
    parse_ipc_request, Error, IpcCommand, IpcError, IpcHello, IpcResponse, ReportState,
    SchemaVersion, ServiceState,
};
use std::io;
use std::time::{Duration, Instant};

#[cfg(windows)]
pub mod pipe;

/// Имя службы в SCM: по нему клиент проверяет, что сервер канала — наша служба.
pub const SERVICE_NAME: &str = "GuardianAI";
/// Версия протокола — в имени канала и в `schema_version` каждого сообщения.
pub const PIPE_NAME: &str = r"\\.\pipe\GuardianAI.ipc.v1";
/// Предел размера одного сообщения (байт); больше — соединение разрывается без ответа.
pub const MAX_MESSAGE: usize = 4096;
/// Таймаут каждой операции чтения/записи.
pub const IO_TIMEOUT: Duration = Duration::from_secs(3);
/// Срок жизни токена от `IpcHello` до `IpcRequest`.
pub const TOKEN_TTL: Duration = Duration::from_secs(5);

/// Серверная сторона одного соединения. Токен одноразовый по построению: [`Session::answer`] поглощает `self`,
/// а токен действителен только в своём соединении — перехваченный запрос нельзя повторить ни здесь, ни в другом.
pub struct Session {
    token: String,
    snapshot: String,
    issued: Instant,
}

impl Session {
    /// `snapshot_id` — идентификатор текущего снимка состояния службы (UUID из [`new_uuid`]).
    pub fn new(snapshot_id: &str) -> io::Result<(Self, IpcHello)> {
        let mut b = [0u8; 16];
        random(&mut b)?;
        let token: String = b.iter().map(|x| format!("{x:02x}")).collect();
        let hello = IpcHello::new(SchemaVersion::V20, token.clone(), snapshot_id.to_owned())
            .map_err(invalid)?;
        let s = Self {
            token,
            snapshot: snapshot_id.to_owned(),
            issued: Instant::now(),
        };
        Ok((s, hello))
    }

    /// Ответ на запрос клиента. `current_snapshot` — снимок службы на момент исполнения: если состояние изменилось
    /// после `IpcHello`, команда отклоняется. Ошибки — фиксированные коды, без входных данных.
    pub fn answer(self, request: &[u8], current_snapshot: &str) -> IpcResponse {
        let reply = |state, report, error| {
            IpcResponse::new(
                SchemaVersion::V20,
                current_snapshot.to_owned(),
                state,
                report,
                error,
            )
            .expect("снимок службы — валидный UUID")
        };
        let req = match std::str::from_utf8(request) {
            Ok(s) if s.len() <= MAX_MESSAGE => parse_ipc_request(s),
            _ => return reply(None, None, Some(IpcError::BadRequest)),
        };
        let Ok(req) = req else {
            return reply(None, None, Some(IpcError::BadRequest));
        };
        if self.issued.elapsed() > TOKEN_TTL || !same(req.token(), &self.token) {
            return reply(None, None, Some(IpcError::BadToken));
        }
        if req.snapshot_id() != self.snapshot || self.snapshot != current_snapshot {
            return reply(None, None, Some(IpcError::StaleSnapshot));
        }
        match req.command() {
            IpcCommand::ServiceStatus => reply(Some(ServiceState::Running), None, None),
            // ponytail: службе пока нечего отдавать — сборка отчёта появится в T-0022; тогда ответ понесёт отчёт.
            IpcCommand::LatestReport | IpcCommand::Rescan => {
                reply(None, Some(ReportState::NoReport), None)
            }
        }
    }
}

/// Сравнение токенов без раннего выхода по первому различию.
fn same(a: &str, b: &str) -> bool {
    a.len() == b.len() && a.bytes().zip(b.bytes()).fold(0, |d, (x, y)| d | (x ^ y)) == 0
}

fn invalid(e: Error) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Случайный UUID v4 (нижний регистр) — идентификатор снимка состояния.
pub fn new_uuid() -> io::Result<String> {
    let mut b = [0u8; 16];
    random(&mut b)?;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h: String = b.iter().map(|x| format!("{x:02x}")).collect();
    Ok(format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    ))
}

#[cfg(windows)]
fn random(buf: &mut [u8]) -> io::Result<()> {
    use windows_sys::Win32::Security::Cryptography::{
        BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG,
    };
    let st = unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    if st == 0 {
        Ok(())
    } else {
        Err(io::Error::other("BCryptGenRandom"))
    }
}

// ponytail: не-Windows — только для тестов протокола в Linux-джобе CI; продукт работает на Windows.
#[cfg(not(windows))]
fn random(buf: &mut [u8]) -> io::Result<()> {
    use std::io::Read;
    std::fs::File::open("/dev/urandom")?.read_exact(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::{parse_ipc_response, IpcRequest};

    fn snap() -> String {
        new_uuid().unwrap()
    }

    fn request(token: &str, snapshot: &str, command: &str) -> Vec<u8> {
        format!(r#"{{"schema_version":"2.0","token":"{token}","snapshot_id":"{snapshot}","command":"{command}"}}"#)
            .into_bytes()
    }

    fn valid(hello: &IpcHello) -> Vec<u8> {
        let r = IpcRequest::new(
            SchemaVersion::V20,
            hello.token().into(),
            hello.snapshot_id().into(),
            IpcCommand::ServiceStatus,
        )
        .unwrap();
        serde_json::to_vec(&r).unwrap()
    }

    #[test]
    fn uuid_and_token_are_well_formed_and_random() {
        let (a, b) = (snap(), snap());
        assert_ne!(a, b);
        let (_, h1) = Session::new(&a).unwrap();
        let (_, h2) = Session::new(&a).unwrap();
        assert_ne!(h1.token(), h2.token());
        assert_eq!(h1.snapshot_id(), a);
    }

    #[test]
    fn valid_request_is_answered() {
        let s = snap();
        let (session, hello) = Session::new(&s).unwrap();
        let r = session.answer(&valid(&hello), &s);
        assert_eq!(r.service_state(), Some(ServiceState::Running));
        assert_eq!(r.error(), None);
        assert_eq!(r.snapshot_id(), s);
        // Ответ сериализуется и проходит разбор клиента.
        assert_eq!(
            parse_ipc_response(&serde_json::to_string(&r).unwrap()).unwrap(),
            r
        );
    }

    #[test]
    fn report_commands_say_no_report_not_ok() {
        let s = snap();
        for c in [IpcCommand::LatestReport, IpcCommand::Rescan] {
            let (session, hello) = Session::new(&s).unwrap();
            let req = IpcRequest::new(
                SchemaVersion::V20,
                hello.token().into(),
                hello.snapshot_id().into(),
                c,
            )
            .unwrap();
            let r = session.answer(&serde_json::to_vec(&req).unwrap(), &s);
            assert_eq!(r.report_state(), Some(ReportState::NoReport));
            assert_eq!(r.service_state(), None);
            assert_eq!(r.error(), None);
        }
    }

    #[test]
    fn replay_from_another_connection_is_rejected() {
        let s = snap();
        let (first, hello1) = Session::new(&s).unwrap();
        let captured = valid(&hello1);
        assert_eq!(first.answer(&captured, &s).error(), None);
        let (second, _) = Session::new(&s).unwrap();
        assert_eq!(
            second.answer(&captured, &s).error(),
            Some(IpcError::BadToken)
        );
    }

    #[test]
    fn forged_or_expired_token_is_rejected() {
        let s = snap();
        let (session, hello) = Session::new(&s).unwrap();
        let mut t = hello.token().to_owned();
        t.replace_range(..1, if t.starts_with('0') { "1" } else { "0" });
        assert_eq!(
            session
                .answer(&request(&t, &s, "service_status"), &s)
                .error(),
            Some(IpcError::BadToken)
        );

        let (mut session, hello) = Session::new(&s).unwrap();
        session.issued -= TOKEN_TTL + Duration::from_secs(1);
        assert_eq!(
            session.answer(&valid(&hello), &s).error(),
            Some(IpcError::BadToken)
        );
    }

    #[test]
    fn stale_or_foreign_snapshot_is_rejected() {
        let (s, other) = (snap(), snap());
        let (session, hello) = Session::new(&s).unwrap();
        // Состояние изменилось после IpcHello.
        let r = session.answer(&valid(&hello), &other);
        assert_eq!(r.error(), Some(IpcError::StaleSnapshot));
        assert_eq!(r.snapshot_id(), other);
        // Клиент подставил чужой снимок.
        let (session, hello) = Session::new(&s).unwrap();
        let r = session.answer(&request(hello.token(), &other, "service_status"), &s);
        assert_eq!(r.error(), Some(IpcError::StaleSnapshot));
    }

    #[test]
    fn malformed_messages_are_rejected_without_quoting_input() {
        let s = snap();
        let tok = "0123456789abcdef0123456789abcdef";
        let cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"\xff\xfe SECRET".to_vec(),
            b"SECRET not json".to_vec(),
            request(tok, &s, "run_shell; SECRET"),
            format!(r#"{{"schema_version":"2.0","token":"{tok}","snapshot_id":"{s}","command":"service_status","args":"SECRET"}}"#).into_bytes(),
            format!(r#"{{"schema_version":"3.0","token":"{tok}","snapshot_id":"{s}","command":"service_status"}}"#).into_bytes(),
            format!(r#"{{"token":"{tok}","snapshot_id":"{s}","command":"service_status"}}"#).into_bytes(),
            vec![b' '; MAX_MESSAGE + 1],
        ];
        for c in cases {
            let (session, _) = Session::new(&s).unwrap();
            let r = session.answer(&c, &s);
            assert_eq!(r.error(), Some(IpcError::BadRequest));
            assert_eq!(r.service_state(), None);
            assert!(!serde_json::to_string(&r).unwrap().contains("SECRET"));
        }
    }

    #[test]
    fn token_compare_is_exact() {
        assert!(same("abc", "abc"));
        assert!(!same("abc", "abd"));
        assert!(!same("abc", "abcd"));
    }
}
