//! Учётные данные устройства для облака (T-0030, [ADR 0004](../../docs/adr/0004-device-auth.md)).
//! data-inventory: DI-014
//!
//! Облако выдаёт устройству `keyId` и секрет со сроком. Секрет по сети больше не ходит: запросы несут `keyId`,
//! отметку времени, одноразовое значение и подпись HMAC-SHA256 (контрольный пример —
//! `services/cloud/test/vectors/signature.json`). Здесь — подпись, разбор выдачи, решение о ротации, поправка часов
//! по ответу облака и хранилище на диске под DPAPI машинной области. Транспорт — [`crate::cloud_client`] (T-0146);
//! облако выключено по умолчанию.
//!
//! Секрет не попадает в журнал, отчёт и IPC: у [`Credentials`] нет `Serialize` и `Display`, `Debug` скрывает поля,
//! в IPC и отчёт модуль не подключён.

use sha2::{Digest, Sha256};
use std::fmt;

/// Срок учётных данных у облака (`TOKEN_TTL_SEC`); ротация — когда осталось меньше половины.
pub const TTL_SEC: u64 = 3600;

/// Учётные данные устройства. Создаются только разбором ответа облака или чтением своего хранилища.
#[derive(Clone, PartialEq, Eq)]
pub struct Credentials {
    key_id: String,
    secret: String,
    expires_at: u64,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("key_id", &"<скрыт>")
            .field("secret", &"<скрыт>")
            .field("expires_at", &self.expires_at)
            .finish()
    }
}

fn is_hex(s: &str, len: usize) -> bool {
    s.len() == len && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// HMAC-SHA256 (RFC 2104) поверх уже подключённого `sha2` — без новой зависимости.
fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 64];
    if key.len() > 64 {
        k[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let pad = |b: u8| k.map(|x| x ^ b);
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(data)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .into()
}

/// Подпись запроса: ключ — строка секрета, данные — `method\npath\nts\nnonce\nsha256(body)`.
pub fn sign(secret: &str, method: &str, path: &str, ts: u64, nonce: &str, body: &[u8]) -> String {
    let data = format!(
        "{method}\n{path}\n{ts}\n{nonce}\n{}",
        hex(&Sha256::digest(body))
    );
    hex(&hmac_sha256(secret.as_bytes(), data.as_bytes()))
}

/// Почему ответ облака с учётными данными отвергнут. Значений из ответа в ошибке нет.
#[derive(Debug, PartialEq, Eq)]
pub enum CredError {
    BadJson,
    BadShape,
}

impl Credentials {
    /// Ответ `register`/`rotate`: ровно `{keyId, secret, expiresAt}` в строгом формате, иначе — отказ.
    pub fn from_response(json: &[u8]) -> Result<Self, CredError> {
        let v: serde_json::Value = serde_json::from_slice(json).map_err(|_| CredError::BadJson)?;
        let o = v.as_object().ok_or(CredError::BadShape)?;
        if o.len() != 3 {
            return Err(CredError::BadShape);
        }
        let s = |k: &str| o.get(k).and_then(|x| x.as_str()).map(str::to_owned);
        let (Some(key_id), Some(secret), Some(expires_at)) = (
            s("keyId"),
            s("secret"),
            o.get("expiresAt").and_then(|x| x.as_u64()),
        ) else {
            return Err(CredError::BadShape);
        };
        Self::checked(key_id, secret, expires_at).ok_or(CredError::BadShape)
    }

    fn checked(key_id: String, secret: String, expires_at: u64) -> Option<Self> {
        (is_hex(&key_id, 32) && is_hex(&secret, 64)).then_some(Self {
            key_id,
            secret,
            expires_at,
        })
    }

    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    pub fn expired(&self, now: u64) -> bool {
        now >= self.expires_at
    }

    /// Пора ротировать: осталось меньше половины срока. Истёкшие не ротируют — регистрируются заново.
    pub fn needs_rotation(&self, now: u64) -> bool {
        !self.expired(now) && self.expires_at - now < TTL_SEC / 2
    }

    /// Заголовки подписанного запроса. `now` — время с поправкой ([`server_offset`]), `nonce` — 16 случайных байт.
    pub fn signed_headers(
        &self,
        method: &str,
        path: &str,
        body: &[u8],
        now: u64,
        nonce: [u8; 16],
    ) -> [(&'static str, String); 4] {
        let nonce = hex(&nonce);
        let sig = sign(&self.secret, method, path, now, &nonce, body);
        [
            ("x-guardian-key-id", self.key_id.clone()),
            ("x-guardian-timestamp", now.to_string()),
            ("x-guardian-nonce", nonce),
            ("x-guardian-signature", sig),
        ]
    }

    /// Только для своего хранилища: строки, которые шифрует DPAPI.
    #[cfg(any(windows, test))]
    pub(crate) fn to_plain(&self) -> String {
        format!("v1\n{}\n{}\n{}", self.key_id, self.secret, self.expires_at)
    }

    #[cfg(any(windows, test))]
    pub(crate) fn from_plain(s: &str) -> Option<Self> {
        let mut it = s.split('\n');
        let (Some("v1"), Some(id), Some(sec), Some(exp), None) =
            (it.next(), it.next(), it.next(), it.next(), it.next())
        else {
            return None;
        };
        Self::checked(id.to_owned(), sec.to_owned(), exp.parse().ok()?)
    }
}

/// Одноразовое значение запроса: 128 бит из генератора ОС.
pub fn new_nonce() -> std::io::Result<[u8; 16]> {
    let mut n = [0u8; 16];
    guardian_ipc::random(&mut n)?;
    Ok(n)
}

/// Предел поправки часов по ответу облака: сутки в любую сторону (T-0146). Больше — ответ отвергается.
pub const MAX_CLOCK_SKEW_SEC: i64 = 86_400;

/// Ответ 401 `stale_timestamp` несёт `serverTime`: поправка часов = время облака − локальное. Поправка больше
/// [`MAX_CLOCK_SKEW_SEC`] — `None`. Поправка живёт только в памяти клиента: системные часы служба не меняет.
pub fn server_offset(json: &[u8], local_now: u64) -> Option<i64> {
    let v: serde_json::Value = serde_json::from_slice(json).ok()?;
    if v.get("error")?.as_str()? != "stale_timestamp" {
        return None;
    }
    let server = i64::try_from(v.get("serverTime")?.as_u64()?).ok()?;
    let offset = server - i64::try_from(local_now).ok()?;
    (offset.abs() <= MAX_CLOCK_SKEW_SEC).then_some(offset)
}

/// Хранилище учётных данных службы: один файл в каталоге данных службы под DPAPI машинной области.
#[cfg(windows)]
pub mod store {
    use super::Credentials;
    use crate::cloud_device::{Consent, Vault};
    use std::fs::{self, OpenOptions};
    use std::io::{self, Write};
    use std::path::{Path, PathBuf};

    pub const FILE: &str = "cloud-device.bin";
    /// Согласие на облако и очередь на отзыв (T-0159). Отдельно от [`FILE`]: переживает удаление учётных данных.
    pub const CONSENT_FILE: &str = "cloud-consent.bin";

    /// Не секрет: разделяет назначение блоба, чтобы чужой вызов DPAPI без этой метки его не расшифровал.
    const ENTROPY: &[u8] = b"GuardianAI cloud device credentials v1";
    const CONSENT_ENTROPY: &[u8] = b"GuardianAI cloud consent v1";

    pub struct CredentialStore {
        dir: PathBuf,
    }

    fn bad(msg: &'static str) -> io::Error {
        io::Error::new(io::ErrorKind::InvalidData, msg)
    }

    impl CredentialStore {
        /// `dir` должен уже существовать: каталог создаёт установщик с ACL «SYSTEM, администраторы, SID службы».
        pub fn new(dir: impl Into<PathBuf>) -> Self {
            Self { dir: dir.into() }
        }

        /// `%ProgramData%\GuardianAI` по известной папке Windows (`SHGetKnownFolderPath`), как в установщике и
        /// `update.rs`, а не по переменной окружения: её может подменить тот, кто запускает процесс. `None` — папку
        /// узнать не удалось (догадки вроде `C:\ProgramData` нет).
        pub fn default_dir() -> Option<PathBuf> {
            use windows_sys::Win32::UI::Shell::FOLDERID_ProgramData;
            Some(crate::update::known_folder(&FOLDERID_ProgramData)?.join("GuardianAI"))
        }

        pub fn save(&self, c: &Credentials) -> io::Result<()> {
            write_protected(&self.dir, FILE, c.to_plain().as_bytes(), ENTROPY)
        }

        /// `None` — файла нет (устройство ещё не регистрировалось). Испорченный файл — ошибка.
        pub fn load(&self) -> io::Result<Option<Credentials>> {
            let Some(plain) = read_protected(&self.dir, FILE, ENTROPY)? else {
                return Ok(None);
            };
            let s = std::str::from_utf8(&plain).map_err(|_| bad("учётные данные"))?;
            Credentials::from_plain(s)
                .map(Some)
                .ok_or_else(|| bad("учётные данные"))
        }

        /// Удаляет учётные данные и остаток прерванной записи (отзыв, смена ключа облака, удаление приложения,
        /// «удалить устройство» на экране «Приватность» — T-0044). `true` — файл учётных данных был.
        pub fn delete(&self) -> io::Result<bool> {
            self.remove(FILE)
        }

        fn remove(&self, file: &str) -> io::Result<bool> {
            let _ = fs::remove_file(self.dir.join(format!("{file}.tmp")));
            match fs::remove_file(self.dir.join(file)) {
                Ok(()) => Ok(true),
                Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
                Err(e) => Err(e),
            }
        }

        pub fn dir(&self) -> &Path {
            &self.dir
        }
    }

    impl Vault for CredentialStore {
        fn load(&self) -> io::Result<Option<Credentials>> {
            CredentialStore::load(self)
        }
        fn save(&self, c: &Credentials) -> io::Result<()> {
            CredentialStore::save(self, c)
        }
        fn delete(&self) -> io::Result<bool> {
            CredentialStore::delete(self)
        }
        /// Файла нет — согласия нет. Испорченный файл — ошибка: тоже не согласие.
        fn load_consent(&self) -> io::Result<Consent> {
            let Some(plain) = read_protected(&self.dir, CONSENT_FILE, CONSENT_ENTROPY)? else {
                return Ok(Consent::None);
            };
            std::str::from_utf8(&plain)
                .ok()
                .and_then(Consent::from_plain)
                .ok_or_else(|| bad("согласие на облако"))
        }
        fn save_consent(&self, c: &Consent) -> io::Result<()> {
            match c.to_plain() {
                Some(s) => write_protected(&self.dir, CONSENT_FILE, s.as_bytes(), CONSENT_ENTROPY),
                None => self.remove(CONSENT_FILE).map(drop),
            }
        }
    }

    /// Каталог не создаём: созданный службой унаследовал бы права %ProgramData% (чтение для всех пользователей).
    fn check_dir(dir: &Path) -> io::Result<()> {
        let m = fs::symlink_metadata(dir)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(bad("каталог данных не каталог или ссылка"));
        }
        Ok(())
    }

    /// Атомарно записать `plain` под DPAPI в `dir\file` (общее для учётных данных и статуса доступа, `access.rs`).
    pub(crate) fn write_protected(
        dir: &Path,
        file: &str,
        plain: &[u8],
        entropy: &[u8],
    ) -> io::Result<()> {
        check_dir(dir)?;
        let blob = dpapi::protect(plain, entropy)?;
        let (dest, tmp) = (dir.join(file), dir.join(format!("{file}.tmp")));
        let _ = fs::remove_file(&tmp); // остаток прерванной записи; каталог пишут только служба и администраторы
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let done = f
            .write_all(&blob)
            .and_then(|()| f.sync_all())
            .and_then(|()| {
                drop(f);
                fs::rename(&tmp, &dest)
            });
        if done.is_err() {
            let _ = fs::remove_file(&tmp);
        }
        done
    }

    /// Прочитать и расшифровать `dir\file`. `None` — файла нет; ссылка, не файл или чужой блоб — ошибка.
    pub(crate) fn read_protected(
        dir: &Path,
        file: &str,
        entropy: &[u8],
    ) -> io::Result<Option<Vec<u8>>> {
        check_dir(dir)?;
        let path = dir.join(file);
        // Ссылку не читаем: файл подменили бы ссылкой на чужой блоб. Права файла чинит установщик (удаляет его).
        match fs::symlink_metadata(&path) {
            Ok(m) if !m.is_file() || m.file_type().is_symlink() => {
                return Err(bad("файл данных службы не обычный файл"))
            }
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        }
        dpapi::unprotect(&fs::read(path)?, entropy).map(Some)
    }

    /// DPAPI машинной области (ADR 0004): служба под LocalService с ограниченным SID, без зависимости от профиля.
    pub mod dpapi {
        use std::io;
        use windows_sys::Win32::Foundation::LocalFree;
        use windows_sys::Win32::Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_LOCAL_MACHINE,
            CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        };

        fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
            CRYPT_INTEGER_BLOB {
                cbData: data.len() as u32,
                pbData: data.as_ptr() as *mut u8,
            }
        }

        fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
            // SAFETY: буфер выделен DPAPI (LocalAlloc) и освобождается ровно один раз после копирования.
            let v = unsafe { std::slice::from_raw_parts(out.pbData, out.cbData as usize) }.to_vec();
            unsafe { LocalFree(out.pbData.cast()) };
            v
        }

        pub fn protect(data: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
            let (input, ent) = (blob(data), blob(entropy));
            let mut out = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            let flags = CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN;
            // SAFETY: входные буферы живут до конца вызова; out заполняет DPAPI.
            let ok = unsafe {
                CryptProtectData(
                    &input,
                    std::ptr::null(),
                    &ent,
                    std::ptr::null(),
                    std::ptr::null(),
                    flags,
                    &mut out,
                )
            };
            if ok == 0 {
                return Err(io::Error::other("CryptProtectData"));
            }
            Ok(take(out))
        }

        pub fn unprotect(data: &[u8], entropy: &[u8]) -> io::Result<Vec<u8>> {
            let (input, ent) = (blob(data), blob(entropy));
            let mut out = CRYPT_INTEGER_BLOB {
                cbData: 0,
                pbData: std::ptr::null_mut(),
            };
            // SAFETY: как в protect; описание блоба не запрашиваем.
            let ok = unsafe {
                CryptUnprotectData(
                    &input,
                    std::ptr::null_mut(),
                    &ent,
                    std::ptr::null(),
                    std::ptr::null(),
                    CRYPTPROTECT_UI_FORBIDDEN,
                    &mut out,
                )
            };
            if ok == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "CryptUnprotectData",
                ));
            }
            Ok(take(out))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VECTOR: &str = include_str!("../../services/cloud/test/vectors/signature.json");

    fn creds(expires_at: u64) -> Credentials {
        let body = format!(
            r#"{{"keyId":"{}","secret":"{}","expiresAt":{expires_at}}}"#,
            "a".repeat(32),
            "b".repeat(64)
        );
        Credentials::from_response(body.as_bytes()).unwrap()
    }

    #[test]
    fn hmac_matches_rfc4231() {
        // RFC 4231, случаи 2 (короткий ключ) и 6 (ключ длиннее блока).
        assert_eq!(
            hex(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert_eq!(
            hex(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn signature_matches_cloud_vector() {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_owned();
        let sig = sign(
            &s("secret"),
            &s("method"),
            &s("path"),
            s("timestamp").parse().unwrap(),
            &s("nonce"),
            s("body").as_bytes(),
        );
        assert_eq!(sig, s("signature"));
    }

    #[test]
    fn signed_headers_use_vector_values() {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        let s = |k: &str| v[k].as_str().unwrap().to_owned();
        let c = Credentials::checked(s("keyId"), s("secret"), u64::MAX).unwrap();
        let nonce: [u8; 16] = (0..16)
            .map(|i| u8::from_str_radix(&s("nonce")[2 * i..2 * i + 2], 16).unwrap())
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();
        let h = c.signed_headers(
            &s("method"),
            &s("path"),
            s("body").as_bytes(),
            s("timestamp").parse().unwrap(),
            nonce,
        );
        assert_eq!(
            h.clone().map(|(_, v)| v),
            [s("keyId"), s("timestamp"), s("nonce"), s("signature")]
        );
        assert!(
            h.iter().all(|(_, v)| !v.contains(&s("secret"))),
            "секрет в заголовках не передаётся"
        );
    }

    #[test]
    fn response_is_parsed_strictly() {
        assert_eq!(creds(10).expires_at(), 10);
        let id = "a".repeat(32);
        let sec = "b".repeat(64);
        for bad in [
            "not json".to_owned(),
            "[]".to_owned(),
            format!(r#"{{"keyId":"{id}","secret":"{sec}"}}"#),
            format!(r#"{{"keyId":"{id}","secret":"{sec}","expiresAt":1,"x":1}}"#),
            format!(
                r#"{{"keyId":"{}","secret":"{sec}","expiresAt":1}}"#,
                "A".repeat(32)
            ),
            format!(
                r#"{{"keyId":"{id}","secret":"{}","expiresAt":1}}"#,
                "b".repeat(63)
            ),
            format!(r#"{{"keyId":"{id}","secret":"{sec}","expiresAt":-1}}"#),
            format!(r#"{{"keyId":"{id}","secret":"{sec}","expiresAt":"1"}}"#),
        ] {
            assert!(Credentials::from_response(bad.as_bytes()).is_err(), "{bad}");
        }
    }

    #[test]
    fn debug_hides_secret_and_key_id() {
        let out = format!("{:?}", creds(10));
        assert!(
            !out.contains(&"a".repeat(32)) && !out.contains(&"b".repeat(64)),
            "{out}"
        );
        assert!(out.contains("expires_at: 10"));
    }

    #[test]
    fn rotation_and_expiry() {
        let c = creds(10_000);
        assert!(!c.needs_rotation(10_000 - TTL_SEC / 2)); // ровно половина — ещё рано
        assert!(c.needs_rotation(10_000 - TTL_SEC / 2 + 1));
        assert!(!c.expired(9_999) && c.expired(10_000));
        assert!(
            !c.needs_rotation(10_000),
            "истёкшие не ротируют — регистрация заново"
        );
    }

    #[test]
    fn nonces_are_random() {
        assert_ne!(new_nonce().unwrap(), new_nonce().unwrap());
    }

    #[test]
    fn clock_offset_from_stale_response() {
        assert_eq!(
            server_offset(br#"{"error":"stale_timestamp","serverTime":1000}"#, 900),
            Some(100)
        );
        assert_eq!(
            server_offset(br#"{"error":"stale_timestamp","serverTime":900}"#, 1000),
            Some(-100)
        );
        assert_eq!(
            server_offset(br#"{"error":"replay","serverTime":1000}"#, 900),
            None
        );
        assert_eq!(server_offset(b"{}", 900), None);
    }

    #[test]
    fn clock_offset_is_limited_to_a_day() {
        let at = |server: u64| {
            server_offset(
                format!(r#"{{"error":"stale_timestamp","serverTime":{server}}}"#).as_bytes(),
                1_000_000,
            )
        };
        assert_eq!(at(1_000_000 + 86_400), Some(86_400));
        assert_eq!(at(1_000_000 - 86_400), Some(-86_400));
        assert_eq!(at(1_000_000 + 86_401), None);
        assert_eq!(at(1_000_000 - 86_401), None);
        assert_eq!(at(u64::MAX), None);
    }

    #[test]
    fn plain_roundtrip_and_rejects() {
        let c = creds(42);
        assert_eq!(Credentials::from_plain(&c.to_plain()), Some(c.clone()));
        assert_eq!(
            Credentials::from_plain(&format!("{}\nextra", c.to_plain())),
            None
        );
        assert_eq!(
            Credentials::from_plain(&c.to_plain().replace("v1", "v2")),
            None
        );
    }

    #[cfg(windows)]
    mod windows {
        use super::super::store::{dpapi, CredentialStore, CONSENT_FILE, FILE};
        use super::creds;
        use crate::cloud_device::{Consent, Device, Vault};
        use guardian_ipc::{CloudDeviceState, CloudState};
        use std::fs;

        fn tmp(tag: &str) -> std::path::PathBuf {
            let d = std::env::temp_dir()
                .join(format!("guardian-cloud-auth-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            d
        }

        #[test]
        fn dpapi_roundtrip_needs_same_entropy() {
            let blob = dpapi::protect(b"secret-payload", b"e1").unwrap();
            assert!(
                !blob.windows(14).any(|w| w == b"secret-payload"),
                "в блобе нет открытого текста"
            );
            assert_eq!(dpapi::unprotect(&blob, b"e1").unwrap(), b"secret-payload");
            assert!(dpapi::unprotect(&blob, b"e2").is_err());
            let mut broken = blob.clone();
            let last = broken.len() - 1;
            broken[last] ^= 1;
            assert!(
                dpapi::unprotect(&broken, b"e1").is_err(),
                "изменённый блоб отвергается"
            );
        }

        #[test]
        fn dpapi_blob_is_machine_scope() {
            // Заголовок блоба DPAPI: версия (4), провайдер (16), версия мастер-ключа (4), GUID мастер-ключа (16), флаги (4).
            let blob = dpapi::protect(b"x", b"e").unwrap();
            let flags = u32::from_le_bytes(blob[40..44].try_into().unwrap());
            assert_ne!(flags & 0x4, 0, "CRYPTPROTECT_LOCAL_MACHINE: {flags:#x}");
        }

        #[test]
        fn default_dir_matches_installer() {
            let d = CredentialStore::default_dir().expect("ProgramData");
            assert!(d.is_absolute() && d.ends_with("GuardianAI"), "{d:?}");
            // Тот же путь, что берёт install-service.ps1: [Environment]::GetFolderPath('CommonApplicationData').
            let ps = std::process::Command::new("powershell.exe")
                .args([
                    "-NoProfile",
                    "-Command",
                    "[Environment]::GetFolderPath('CommonApplicationData')",
                ])
                .output()
                .unwrap();
            let expected = String::from_utf8(ps.stdout).unwrap();
            assert_eq!(d.parent().unwrap(), std::path::Path::new(expected.trim()));
        }

        #[test]
        fn store_save_load_delete() {
            let d = tmp("store");
            let s = CredentialStore::new(&d);
            assert_eq!(s.load().unwrap(), None);
            let c = creds(1234);
            s.save(&c).unwrap();
            let raw = fs::read(d.join(FILE)).unwrap();
            assert!(
                !raw.windows(64).any(|w| w == "b".repeat(64).as_bytes()),
                "секрет на диске не в открытом виде"
            );
            assert!(!raw.windows(32).any(|w| w == "a".repeat(32).as_bytes()));
            assert_eq!(s.load().unwrap(), Some(c));
            assert!(!d.join(format!("{FILE}.tmp")).exists());
            fs::write(d.join(format!("{FILE}.tmp")), b"x").unwrap();
            assert!(s.delete().unwrap());
            assert_eq!(s.load().unwrap(), None);
            assert!(!d.join(format!("{FILE}.tmp")).exists());
            assert!(!s.delete().unwrap());
            fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn consent_survives_restart_and_bad_file_is_not_consent() {
            let d = tmp("consent");
            let s = CredentialStore::new(&d);
            assert_eq!(s.load_consent().unwrap(), Consent::None);
            s.save_consent(&Consent::Given).unwrap();
            s.save(&creds(u64::MAX)).unwrap();
            assert!(Device::new(CredentialStore::new(&d)).allowed());
            let forget = Device::new(CredentialStore::new(&d)).forget();
            assert_eq!(forget, CloudDeviceState::RevokePending);
            assert!(!d.join(FILE).exists());
            let raw = fs::read(d.join(CONSENT_FILE)).unwrap();
            assert!(!raw.windows(64).any(|w| w == "b".repeat(64).as_bytes()));
            let again = Device::new(CredentialStore::new(&d)); // «перезапуск службы»
            assert!(!again.allowed());
            assert_eq!(again.status(), CloudState::RevokePending);
            fs::write(d.join(CONSENT_FILE), b"v1\ngiven").unwrap();
            assert!(!again.allowed(), "не блоб DPAPI — не согласие");
            assert_eq!(again.status(), CloudState::Unknown);
            assert_eq!(again.forget(), CloudDeviceState::None);
            assert!(!d.join(CONSENT_FILE).exists());
            fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn store_rejects_tampered_file_and_missing_dir() {
            let d = tmp("tamper");
            let s = CredentialStore::new(&d);
            fs::write(d.join(FILE), b"plain text is not a DPAPI blob").unwrap();
            assert!(s.load().is_err());
            fs::remove_file(d.join(FILE)).unwrap();
            fs::create_dir(d.join(FILE)).unwrap(); // не обычный файл
            assert!(s.load().is_err());
            fs::remove_dir(d.join(FILE)).unwrap();
            assert!(
                CredentialStore::new(d.join("nope")).load().is_err(),
                "без каталога — ошибка, а не «нет данных»"
            );
            let missing = CredentialStore::new(d.join("nope"));
            assert!(
                missing.save(&creds(1)).is_err(),
                "каталог не создаётся службой"
            );
            assert!(!d.join("nope").exists());
            fs::remove_dir_all(&d).unwrap();
        }
    }
}
