//! Статус доступа устройства (T-0043). Решает и подписывает облако (`POST /v1/access`,
//! `services/cloud/src/core/access.ts`), здесь — только проверка и офлайн-политика. Сетевого клиента нет, как и в
//! `cloud_auth`: транспорт — отдельным тикетом.
//!
//! Правила:
//! - статус принимается, только если он подписан вшитым ключом, выдан этим учётным данным (`keyId`) и не истёк;
//!   подделать или поднять уровень на клиенте нельзя — меняется подпись;
//! - без сети действует последний принятый статус до его `expiresAt` (облако выдаёт на 14 дней), потом — базовый;
//! - после ротации учётных данных статус надо обновить: старый привязан к прежнему `keyId`, до обновления — базовый;
//! - всё, что не проверилось, — базовый уровень. Базовый ничего не ограничивает: диагностика, объяснения и безопасные
//!   исправления от статуса не зависят и работают без облака.

use ed25519_compact::{PublicKey, Signature};
use serde::Deserialize;

/// Открытые ключи подписи статуса (Ed25519, 32 байта в hex) — пара к секрету облака `STATUS_SIGNING_KEY`. Пусто, пока
/// владелец не завёл ключ: тогда любой статус даёт базовый уровень.
pub const STATUS_KEYS: &[&str] = &[];
/// Статус «из будущего» больше чем на это — часы переведены назад: не верим (базовый).
pub const MAX_SKEW: u64 = 3600;
/// Срок статуса больше этого не принимается, даже если подпись верна.
pub const MAX_TTL: u64 = 30 * 86400;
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

/// Подпись проверяется над точными байтами `status`, разбор — только после неё.
fn verified(status: &str, signature: &str, keys: &[&str]) -> Option<Status> {
    let sig = Signature::new(unhex::<64>(signature)?);
    keys.iter()
        .filter_map(|k| unhex::<32>(k).map(PublicKey::new))
        .find(|pk| pk.verify(status, &sig).is_ok())?;
    serde_json::from_str(status).ok()
}

/// Действующий уровень доступа по последнему статусу из облака. `key_id` — текущие учётные данные устройства, `now` —
/// часы компьютера (секунды Unix).
pub fn effective(status: &str, signature: &str, keys: &[&str], key_id: &str, now: u64) -> Access {
    let Some(s) = verified(status, signature, keys) else {
        return Access::Basic;
    };
    // ponytail: перевод часов назад внутри срока статуса не ловится; нужна запись последнего виденного времени.
    let fresh = s.issued_at <= now.saturating_add(MAX_SKEW)
        && now < s.expires_at
        && s.expires_at.saturating_sub(s.issued_at) <= MAX_TTL;
    if s.purpose == PURPOSE && s.v == 1 && s.key_id == key_id && fresh && s.access == "extended" {
        Access::Extended
    } else {
        Access::Basic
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
        signed("extended", KEY_ID, T, T + 14 * 86400, PURPOSE)
    }

    #[test]
    fn cloud_vector_verifies() {
        // Подпись облака (workerd) = подпись node:crypto из вектора; её проверяет и служба.
        let s = verified(
            &field("status"),
            &field("signature"),
            &[&field("publicKey")],
        )
        .unwrap();
        assert_eq!((s.key_id.as_str(), s.access.as_str()), (KEY_ID, "basic"));
        assert_eq!(
            eff(&(field("status"), field("signature")), KEY_ID, T + 1),
            Access::Basic
        );
        assert_eq!(
            signed("basic", KEY_ID, T, T + 14 * 86400, PURPOSE).1,
            field("signature")
        );
    }

    #[test]
    fn signed_extended_status_is_accepted_offline_until_expiry() {
        assert_eq!(eff(&ext(), KEY_ID, T), Access::Extended);
        assert_eq!(eff(&ext(), KEY_ID, T + 14 * 86400 - 1), Access::Extended); // без сети — весь срок
        assert_eq!(eff(&ext(), KEY_ID, T + 14 * 86400), Access::Basic); // срок вышел — базовый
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
        assert!(!STATUS_KEYS
            .iter()
            .any(|k| k.eq_ignore_ascii_case(&field("publicKey"))));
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
}
