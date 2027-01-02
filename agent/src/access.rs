//! Статус доступа устройства (T-0043, вариант А — решение владельца). Ключ доступа владелец подписывает вне облака;
//! служба предъявляет его в теле `POST /v1/access` ([`request_body`]), облако проверяет его и выдаёт короткоживущий
//! статус, подписанный своим ключом (`services/cloud/src/core/access.ts`). Здесь — тело запроса, проверка статуса и
//! офлайн-политика, хранение принятого статуса ([`store`], T-0160). Сетевого клиента и хранения ключа доступа нет, как
//! и в `cloud_auth`: транспорт — отдельным тикетом.
//! data-inventory: DI-025
//!
//! Правила:
//! - статус принимается, только если он подписан вшитым ключом, выдан этим учётным данным (`keyId`) и не старше
//!   срока; подделать или поднять уровень на клиенте нельзя — меняется подпись;
//! - облако выдаёт статус на 7 дней (`expiresAt`); без сети он действует ещё [`GRACE`] (14 дней), потом — базовый;
//! - после ротации учётных данных статус надо обновить: старый привязан к прежнему `keyId`, до обновления — базовый;
//! - новый статус заменяет сохранённый, только если выдан позже ([`newer`]): повтор старого ответа облака не откатит
//!   уровень, в том числе после перезапуска службы — `issuedAt` принятого статуса хранится в файле;
//! - всё, что не проверилось, — базовый уровень. Базовый ничего не ограничивает: диагностика, объяснения и безопасные
//!   исправления от статуса не зависят и работают без облака.

use ed25519_compact::{PublicKey, Signature};
use serde::Deserialize;

/// Открытые ключи подписи статуса (Ed25519, 32 байта в hex) — пара к секрету облака `STATUS_SIGNING_KEY`. Пусто, пока
/// владелец не завёл ключ: тогда любой статус даёт базовый уровень. Ключ не из `release_pins::PRODUCTION_STATUS_KEYS`
/// при настоящей версии не компилируется.
pub const STATUS_KEYS: &[&str] = &[];
/// Статус «из будущего» больше чем на это — часы переведены назад: не верим (базовый).
pub const MAX_SKEW: u64 = 3600;
/// Срок статуса (`expiresAt - issuedAt`) больше этого не принимается, даже если подпись верна: облако выдаёт 7 дней.
pub const MAX_TTL: u64 = 7 * 86400;
/// Льгота без сети после `expiresAt`: столько ещё действует последний статус, потом — базовый уровень.
pub const GRACE: u64 = 14 * 86400;
const PURPOSE: &str = "guardian-access-status";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Basic,
    Extended,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Status {
    purpose: String,
    v: u32,
    key_id: String,
    access: String,
    issued_at: u64,
    expires_at: u64,
}

fn unhex<const N: usize>(s: &str) -> Option<[u8; N]> {
    if s.len() != 2 * N || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = [0u8; N];
    for (i, b) in out.iter_mut().enumerate() {
        *b = u8::from_str_radix(&s[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

/// Тело `POST /v1/access` с ключом доступа владельца: `grant` — строка JSON как выдана, `signature` — её подпись (hex).
/// Без ключа доступа тело пустое — облако выдаёт базовый статус.
pub fn request_body(grant: &str, signature: &str) -> String {
    serde_json::json!({ "grant": grant, "signature": signature }).to_string()
}

/// Подпись проверяется над точными байтами `status`, разбор — только после неё. Годен только статус этого
/// назначения и версии; `keyId` — любой.
fn authentic(status: &str, signature: &str, keys: &[&str]) -> Option<Status> {
    let sig = Signature::new(unhex::<64>(signature)?);
    keys.iter()
        .filter_map(|k| unhex::<32>(k).map(PublicKey::new))
        .find(|pk| pk.verify(status, &sig).is_ok())?;
    let s: Status = serde_json::from_str(status).ok()?;
    (s.purpose == PURPOSE && s.v == 1).then_some(s)
}

/// Как [`authentic`], и выдан учётным данным `key_id`.
fn verified(status: &str, signature: &str, keys: &[&str], key_id: &str) -> Option<Status> {
    authentic(status, signature, keys).filter(|s| s.key_id == key_id)
}

/// Выдан не «из будущего» (часы компьютера отстают не больше [`MAX_SKEW`]) и на срок не больше [`MAX_TTL`].
fn plausible(s: &Status, now: u64) -> bool {
    s.issued_at <= now.saturating_add(MAX_SKEW)
        && s.expires_at.saturating_sub(s.issued_at) <= MAX_TTL
}

/// Заменит ли статус из облака принятый ранее: он проверен, правдоподобен по часам `now` и выдан позже
/// (`last_issued_at` — `issuedAt` принятого, 0 — принятого нет). Старый, в том числе честно подписанный, ответ облака
/// не принимается. Статус «из будущего» тоже: иначе один сбой часов облака (миллисекунды вместо секунд) сделал бы все
/// следующие честные статусы «старше принятого». Возвращает его `issuedAt`.
pub fn newer(
    status: &str,
    signature: &str,
    keys: &[&str],
    key_id: &str,
    last_issued_at: u64,
    now: u64,
) -> Option<u64> {
    verified(status, signature, keys, key_id)
        .filter(|s| plausible(s, now))
        .map(|s| s.issued_at)
        .filter(|&t| t > last_issued_at)
}

/// Действующий уровень доступа по последнему статусу из облака. `key_id` — текущие учётные данные устройства, `now` —
/// часы компьютера (секунды Unix).
pub fn effective(status: &str, signature: &str, keys: &[&str], key_id: &str, now: u64) -> Access {
    let Some(s) = verified(status, signature, keys, key_id) else {
        return Access::Basic;
    };
    // ponytail: перевод часов назад внутри срока статуса не ловится; нужна запись последнего виденного времени.
    if plausible(&s, now) && now < s.expires_at.saturating_add(GRACE) && s.access == "extended" {
        Access::Extended
    } else {
        Access::Basic
    }
}

/// Принятый статус на диске службы: `%ProgramData%\GuardianAI\access-status.bin` под DPAPI машинной области, рядом с
/// учётными данными (`cloud_auth::store`, тот же каталог и те же проверки). Статус не секрет (он подписан и не даёт
/// подписывать запросы), DPAPI и ACL каталога защищают от подмены процессом пользователя. Любая ошибка чтения — как
/// будто статуса нет: базовый уровень, базовая диагностика от статуса не зависит.
#[cfg(windows)]
pub mod store {
    use super::Access;
    use crate::cloud_auth::store::{read_protected, write_protected};
    use std::io;
    use std::path::PathBuf;

    pub const FILE: &str = "access-status.bin";
    /// Не секрет: разделяет назначение блоба (как у учётных данных).
    const ENTROPY: &[u8] = b"GuardianAI access status v1";

    pub struct StatusStore {
        dir: PathBuf,
    }

    impl StatusStore {
        /// `dir` — каталог данных службы (`CredentialStore::default_dir`); его создаёт установщик, служба — нет.
        pub fn new(dir: impl Into<PathBuf>) -> Self {
            Self { dir: dir.into() }
        }

        /// Сохранённый статус и подпись. `None` — файла нет, он повреждён, чужой или не нашего формата.
        fn load(&self) -> Option<(String, String)> {
            let plain = read_protected(&self.dir, FILE, ENTROPY).ok()??;
            let v: serde_json::Value = serde_json::from_slice(&plain).ok()?;
            Some((
                v["status"].as_str()?.into(),
                v["signature"].as_str()?.into(),
            ))
        }

        /// Сохранить статус из облака, если он правдоподобен по часам `now` и новее принятого ([`super::newer`]).
        /// `Ok(false)` — отвергнут, файл не тронут. Принятый статус ищется по любому `keyId` (после ротации счёт
        /// времени общий). Повреждённый файл — как нет принятого: его заменит первый проверенный статус.
        // ponytail: чтение и запись не сериализованы — параллельные вызовы offer упорядочит тикет транспорта.
        pub fn offer(
            &self,
            status: &str,
            signature: &str,
            keys: &[&str],
            key_id: &str,
            now: u64,
        ) -> io::Result<bool> {
            let last = self
                .load()
                .and_then(|(s, sig)| super::authentic(&s, &sig, keys))
                .map_or(0, |s| s.issued_at);
            if super::newer(status, signature, keys, key_id, last, now).is_none() {
                return Ok(false);
            }
            let plain = serde_json::json!({ "status": status, "signature": signature }).to_string();
            write_protected(&self.dir, FILE, plain.as_bytes(), ENTROPY)?;
            Ok(true)
        }

        /// Действующий уровень по сохранённому статусу; нет файла или он негоден — базовый.
        pub fn effective(&self, keys: &[&str], key_id: &str, now: u64) -> Access {
            self.load().map_or(Access::Basic, |(s, sig)| {
                super::effective(&s, &sig, keys, key_id, now)
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    const VECTOR: &str = include_str!("../../services/cloud/test/vectors/access-status.json");
    const KEY_ID: &str = "0123456789abcdef0123456789abcdef";
    const T: u64 = 1_798_070_400;

    fn field(name: &str) -> String {
        let v: serde_json::Value = serde_json::from_str(VECTOR).unwrap();
        v[name].as_str().unwrap().to_owned()
    }

    /// Подписать статус тестовым ключом вектора (RFC 8032, тест 1) — как это делает облако.
    fn signed(
        access: &str,
        key_id: &str,
        issued: u64,
        expires: u64,
        purpose: &str,
    ) -> (String, String) {
        let status = format!(
            r#"{{"purpose":"{purpose}","v":1,"keyId":"{key_id}","access":"{access}","issuedAt":{issued},"expiresAt":{expires}}}"#
        );
        let kp = KeyPair::from_seed(Seed::new(unhex::<32>(&field("seed")).unwrap()));
        let sig = kp.sk.sign(&status, None);
        let hex: String = sig.iter().map(|b| format!("{b:02x}")).collect();
        (status, hex)
    }

    fn eff(s: &(String, String), key_id: &str, now: u64) -> Access {
        effective(&s.0, &s.1, &[&field("publicKey")], key_id, now)
    }

    fn ext() -> (String, String) {
        signed("extended", KEY_ID, T, T + 7 * 86400, PURPOSE)
    }

    const LAST: u64 = T + 7 * 86400 + 14 * 86400 - 1; // последняя секунда льготы

    #[test]
    fn cloud_vector_verifies() {
        // Подпись облака (workerd) = подпись node:crypto из вектора; её проверяет и служба.
        let s = verified(
            &field("status"),
            &field("signature"),
            &[&field("publicKey")],
            KEY_ID,
        )
        .unwrap();
        assert_eq!((s.key_id.as_str(), s.access.as_str()), (KEY_ID, "extended"));
        let v = (field("status"), field("signature"));
        assert_eq!(eff(&v, KEY_ID, T), Access::Extended);
        assert_eq!(eff(&v, KEY_ID, LAST), Access::Extended);
        assert_eq!(eff(&v, KEY_ID, LAST + 1), Access::Basic);
        assert_eq!(ext(), v); // подпись службы = подпись облака и node:crypto
    }

    #[test]
    fn request_body_matches_cloud_vector() {
        assert_eq!(
            request_body(&field("grant"), &field("grantSignature")),
            field("request")
        );
    }

    #[test]
    fn offline_status_lasts_7_days_plus_14_days_grace() {
        assert_eq!(eff(&ext(), KEY_ID, T), Access::Extended);
        assert_eq!(eff(&ext(), KEY_ID, T + 7 * 86400), Access::Extended); // срок вышел, идёт льгота без сети
        assert_eq!(eff(&ext(), KEY_ID, LAST), Access::Extended);
        assert_eq!(eff(&ext(), KEY_ID, LAST + 1), Access::Basic); // 7 + 14 дней прошли — базовый
    }

    #[test]
    fn forged_or_foreign_status_is_basic() {
        let (status, sig) = signed("basic", KEY_ID, T, T + 86400, PURPOSE);
        let raised = status.replace("\"basic\"", "\"extended\"");
        assert_eq!(eff(&(raised, sig.clone()), KEY_ID, T), Access::Basic); // поднят уровень — подпись не сходится
        assert_eq!(eff(&ext(), &"f".repeat(32), T), Access::Basic); // чужое устройство или до обновления после ротации
        let other = KeyPair::from_seed(Seed::new([7; 32])).pk;
        let other: String = other.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            effective(&ext().0, &ext().1, &[&other], KEY_ID, T),
            Access::Basic
        ); // не наш ключ
        assert_eq!(effective(&ext().0, &ext().1, &[], KEY_ID, T), Access::Basic); // ключей нет (по умолчанию)
        assert_eq!(
            effective(&ext().0, &ext().1, STATUS_KEYS, KEY_ID, T),
            Access::Basic
        );
        let other_purpose = signed("extended", KEY_ID, T, T + 86400, "guardian-app-release");
        assert_eq!(eff(&other_purpose, KEY_ID, T), Access::Basic);
    }

    #[test]
    fn test_vector_key_is_not_trusted() {
        // Ключ контрольного примера (RFC 8032) — публичный: в боевом списке его быть не должно.
        for test_key in [field("publicKey"), field("grantPublicKey")] {
            assert!(!STATUS_KEYS
                .iter()
                .any(|k| k.eq_ignore_ascii_case(&test_key)));
        }
    }

    #[test]
    fn suspicious_times_are_basic() {
        assert_eq!(eff(&ext(), KEY_ID, T - MAX_SKEW), Access::Extended); // часы слегка отстают
        assert_eq!(eff(&ext(), KEY_ID, T - MAX_SKEW - 1), Access::Basic); // часы переведены назад
        let long = signed("extended", KEY_ID, T, T + MAX_TTL + 1, PURPOSE);
        assert_eq!(eff(&long, KEY_ID, T), Access::Basic);
    }

    #[test]
    fn garbage_never_panics_and_is_basic() {
        for (status, sig) in [
            ("", ""),
            ("{}", "zz"),
            ("не json", "0".repeat(128).as_str()),
            (ext().0.as_str(), "é".repeat(64).as_str()),
        ] {
            assert_eq!(
                effective(status, sig, &[&field("publicKey")], KEY_ID, T),
                Access::Basic
            );
        }
    }

    #[test]
    fn older_status_never_replaces_accepted() {
        let pk = field("publicKey");
        let keys = [pk.as_str()];
        let old = ext();
        let new = signed("basic", KEY_ID, T + 86400, T + 8 * 86400, PURPOSE);
        assert_eq!(newer(&old.0, &old.1, &keys, KEY_ID, 0, T), Some(T)); // принятого нет
        assert_eq!(
            newer(&new.0, &new.1, &keys, KEY_ID, T, T + 86400),
            Some(T + 86400)
        );
        assert_eq!(
            newer(&old.0, &old.1, &keys, KEY_ID, T + 86400, T + 86400),
            None
        ); // повтор старого «extended»
        assert_eq!(newer(&old.0, &old.1, &keys, KEY_ID, T, T), None); // тот же ещё раз
        assert_eq!(newer(&old.0, &old.1, &keys, &"f".repeat(32), 0, T), None); // чужой keyId
        assert_eq!(newer(&old.0, "00", &keys, KEY_ID, 0, T), None); // подпись не сходится
    }

    #[test]
    fn future_or_overlong_status_is_not_stored() {
        // Статус «из будущего» (миллисекунды вместо секунд, сбой часов облака) не должен стать отсчётом: иначе все
        // следующие честные статусы были бы «старше принятого».
        let pk = field("publicKey");
        let keys = [pk.as_str()];
        let ms = signed("extended", KEY_ID, T * 1000, T * 1000 + 86400, PURPOSE);
        assert_eq!(newer(&ms.0, &ms.1, &keys, KEY_ID, 0, T), None);
        let ahead = signed(
            "extended",
            KEY_ID,
            T + MAX_SKEW + 1,
            T + 2 * MAX_SKEW,
            PURPOSE,
        );
        assert_eq!(newer(&ahead.0, &ahead.1, &keys, KEY_ID, 0, T), None);
        let near = signed("extended", KEY_ID, T + MAX_SKEW, T + 2 * MAX_SKEW, PURPOSE);
        assert_eq!(
            newer(&near.0, &near.1, &keys, KEY_ID, 0, T),
            Some(T + MAX_SKEW)
        ); // часы слегка отстают
        let long = signed("extended", KEY_ID, T, T + MAX_TTL + 1, PURPOSE);
        assert_eq!(newer(&long.0, &long.1, &keys, KEY_ID, 0, T), None);
        // Честный статус после отвергнутого принимается.
        assert_eq!(newer(&ext().0, &ext().1, &keys, KEY_ID, 0, T), Some(T));
    }

    #[cfg(windows)]
    mod windows {
        use super::super::store::{StatusStore, FILE};
        use super::*;
        use std::fs;

        fn tmp(tag: &str) -> std::path::PathBuf {
            let d =
                std::env::temp_dir().join(format!("guardian-access-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            d
        }

        fn offer(st: &StatusStore, s: &(String, String)) -> bool {
            st.offer(&s.0, &s.1, &[&field("publicKey")], KEY_ID, T + 86400)
                .unwrap()
        }

        fn level(st: &StatusStore, now: u64) -> Access {
            st.effective(&[&field("publicKey")], KEY_ID, now)
        }

        #[test]
        fn older_status_rejected_after_restart() {
            let d = tmp("restart");
            let newest = signed("basic", KEY_ID, T + 86400, T + 8 * 86400, PURPOSE);
            assert!(offer(&StatusStore::new(&d), &ext()));
            assert!(offer(&StatusStore::new(&d), &newest));
            let raw = fs::read(d.join(FILE)).unwrap();
            assert!(
                !raw.windows(7).any(|w| w == b"\"keyId\""),
                "статус на диске под DPAPI"
            );
            // Перезапуск службы: новое хранилище на том же каталоге помнит issuedAt принятого.
            let after = StatusStore::new(&d);
            assert!(
                !offer(&after, &ext()),
                "старый extended не откатывает basic"
            );
            assert_eq!(level(&after, T + 86400), Access::Basic);
            assert!(!d.join(format!("{FILE}.tmp")).exists());
            fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn future_status_does_not_block_honest_ones() {
            let d = tmp("future");
            let st = StatusStore::new(&d);
            let ms = signed("extended", KEY_ID, T * 1000, T * 1000 + 86400, PURPOSE);
            assert!(!offer(&st, &ms), "статус из будущего не сохраняется");
            assert!(!d.join(FILE).exists());
            assert!(offer(&st, &ext()));
            assert_eq!(level(&st, T), Access::Extended);
            fs::remove_dir_all(&d).unwrap();
        }

        #[test]
        fn broken_or_foreign_file_is_basic() {
            use crate::cloud_auth::store::{dpapi, write_protected};
            let d = tmp("broken");
            let st = StatusStore::new(&d);
            assert_eq!(level(&st, T), Access::Basic); // файла нет
            assert!(offer(&st, &ext()));
            assert_eq!(level(&st, T), Access::Extended);
            // Повреждён: блоб DPAPI изменён.
            let mut raw = fs::read(d.join(FILE)).unwrap();
            let last = raw.len() - 1;
            raw[last] ^= 1;
            fs::write(d.join(FILE), &raw).unwrap();
            assert_eq!(level(&st, T), Access::Basic);
            // Чужой: блоб с другим назначением (или с другого компьютера) и открытый текст.
            let plain = serde_json::json!({ "status": ext().0, "signature": ext().1 }).to_string();
            fs::write(
                d.join(FILE),
                dpapi::protect(plain.as_bytes(), b"other").unwrap(),
            )
            .unwrap();
            assert_eq!(level(&st, T), Access::Basic);
            fs::write(d.join(FILE), plain.as_bytes()).unwrap();
            assert_eq!(level(&st, T), Access::Basic);
            // Наш формат, но статус другого устройства или с неверной подписью.
            let foreign = signed("extended", &"f".repeat(32), T, T + 86400, PURPOSE);
            for (status, sig) in [foreign, (ext().0, "0".repeat(128))] {
                let p = serde_json::json!({ "status": status, "signature": sig }).to_string();
                write_protected(&d, FILE, p.as_bytes(), b"GuardianAI access status v1").unwrap();
                assert_eq!(level(&st, T), Access::Basic);
            }
            fs::remove_file(d.join(FILE)).unwrap();
            fs::create_dir(d.join(FILE)).unwrap(); // не обычный файл
            assert_eq!(level(&st, T), Access::Basic);
            fs::remove_dir(d.join(FILE)).unwrap();
            // После порчи файла первый проверенный статус его заменяет.
            fs::write(d.join(FILE), b"garbage").unwrap();
            assert!(offer(&st, &ext()));
            assert_eq!(level(&st, T), Access::Extended);
            assert_eq!(
                StatusStore::new(d.join("nope")).effective(&[&field("publicKey")], KEY_ID, T),
                Access::Basic
            );
            fs::remove_dir_all(&d).unwrap();
        }
    }
}
