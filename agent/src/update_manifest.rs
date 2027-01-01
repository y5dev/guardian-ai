//! Проверка манифеста выпуска (ADR 0003, «Манифест выпуска» и «Память о принятых манифестах»). Без сети, прав и
//! `unsafe`: на входе только сырые байты манифеста, подписи minisign, вшитые открытые ключи, своя запись о последнем
//! принятом манифесте и часы. Одна функция для `guardian-agent.exe update` (`update.rs`) и для службы (T-0116); память
//! у них раздельная.
//!
//! Порядок: подпись под сырыми байтами → разбор тех же байтов (незнакомое поле — отказ) → `schema`, `purpose` → `issued`
//! не дальше суток в будущем, срок не длиннее 45 дней и не истёк → `sequence` = день `issued` + номер за день → своя
//! запись (ключ раньше записанного — отказ, тот же ключ: номер меньше — отказ, равный — только тот же файл) → версия
//! строго больше запущенной → пакет (имя по шаблону, размер, SHA-256). Любой сбой — отказ, причина — `Reject`.
#![forbid(unsafe_code)]

use crate::clock;
use minisign_verify::{PublicKey, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// Открытые ключи выпуска (minisign, Ed25519) по порядку: основной, затем запасной. Имя — часть имени файла подписи
/// `release-v1.json.<имя>.minisig`.
///
/// **ЗАГЛУШКА.** Ключей владельца ещё нет, список пуст — отвергается **любое** обновление (ADR 0003, «Ключи»). Настоящие
/// открытые ключи вставляет владелец; ни CI, ни агентам закрытые ключи не выдаются. Тесты создают свои ключи в памяти и
/// передают их параметром: способа добавить ключ в готовую сборку нет (ни настройки, ни переменной среды, ни feature).
pub const RELEASE_KEYS: &[ReleaseKey] = &[];
const _: () = assert!(
    pins_allowed(RELEASE_KEYS.len(), env!("CARGO_PKG_VERSION")),
    "RELEASE_KEYS вставлены, а версия крейта 0.0.0 (ADR 0003, «До вставки настоящих ключей и издателя»)"
);

/// Вшивать ключи выпуска и издателя (`pinned` — их число) можно только в сборку с настоящей версией крейта: у `0.0.0`
/// не работает защита от понижения, а лабораторные ключи из стенда S5 (docs/TEST_LAB.md) не уйдут в коммит незамеченными
/// — сборка с ними и версией `0.0.0` не соберётся.
pub const fn pins_allowed(pinned: usize, version: &str) -> bool {
    pinned == 0 || !matches!(version.as_bytes(), [b'0', b'.', b'0', b'.', b'0', ..])
}

/// Лабораторные ключ и издатель (стенд S5) называются со словом `lab` (`lab`, `Guardian AI Lab`, docs/TEST_LAB.md).
/// Настоящая версия (не `0.0.0`) с таким именем — ошибка: проверяют тесты над `RELEASE_KEYS` и `PUBLISHER`. Не `const`
/// намеренно: лабораторная сборка S5 с настоящим номером версии должна компилироваться.
pub fn lab_pins_allowed<'a>(names: impl IntoIterator<Item = &'a str>, version: &str) -> bool {
    version.starts_with("0.0.0")
        || !names.into_iter().any(|n| {
            n.split(|c: char| !c.is_ascii_alphanumeric()).any(|w| {
                w.trim_end_matches(|c: char| c.is_ascii_digit())
                    .eq_ignore_ascii_case("lab")
            })
        })
}

/// Вшитый открытый ключ выпуска.
#[derive(Clone, Copy, Debug)]
pub struct ReleaseKey {
    /// Короткое имя `[a-z0-9]{1,16}` для имени файла подписи.
    pub name: &'static str,
    /// Открытый ключ minisign в base64 (вторая строка `minisign.pub`).
    pub public: &'static str,
}

pub const MANIFEST_NAME: &str = "release-v1.json";
pub const PURPOSE: &str = "guardian-app-release";
/// Манифест читается в память целиком, не больше этого.
pub const MAX_MANIFEST_BYTES: usize = 64 * 1024;
/// Файл подписи minisign — четыре коротких строки.
pub const MAX_SIGNATURE_BYTES: usize = 4 * 1024;
/// Вшитый предел размера MSI (сейчас пакет — единицы МБ).
pub const MAX_PACKAGE_BYTES: u64 = 512 * 1024 * 1024;
const DAY: u64 = 86_400;
/// Срок годности манифеста — не длиннее, чем через 45 дней после `issued` (предел вшит).
pub const MAX_VALIDITY: u64 = 45 * DAY;
/// `issued` дальше этого в будущем — отказ: укравший ключ не займёт номера надолго вперёд.
pub const MAX_FUTURE: u64 = DAY;
/// Времени раньше сборки не верим (ADR 0003, «Часы»): часы, отведённые назад, не «оживят» просроченный манифест.
/// Задаёт build.rs: `SOURCE_DATE_EPOCH` или дата сборки, не раньше 2026-12-24T00:00:00Z.
pub const MIN_TRUSTED_TIME: u64 = match u64::from_str_radix(env!("GUARDIAN_BUILD_TIME"), 10) {
    Ok(t) => t,
    Err(_) => panic!("GUARDIAN_BUILD_TIME — секунды Unix"),
};

/// Часы компьютера, но не раньше `MIN_TRUSTED_TIME`.
pub fn trusted_now(clock: u64) -> u64 {
    clock.max(MIN_TRUSTED_TIME)
}

/// Почему манифест отвергнут.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reject {
    /// Вшитых ключей нет (заглушка): обновления выключены.
    NoKeys,
    TooLarge,
    /// Нет ни одной действительной подписи ключом, который ещё принимается.
    Signature,
    /// Не JSON, незнакомое или недостающее поле, `schema` не 1, время не по формату.
    Format,
    Purpose,
    /// `issued` больше чем на сутки в будущем.
    Future,
    /// `expires` не позже `issued` или дальше 45 дней от него.
    Validity,
    Expired,
    /// `sequence` не совпадает с днём `issued` или номер за день вне 01–99.
    Sequence,
    /// Тот же ключ, что в записи: номер меньше записанного или равный, но файл другой.
    Replay,
    /// Версия не по формату или не больше версии запущенной программы.
    Version,
    /// Имя, размер или хеш пакета не по правилам.
    Package,
}

/// Запись о последнем принятом манифесте (своя у `update` и у службы).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Record {
    /// Отпечаток открытого ключа: SHA-256 его base64-строки, hex.
    pub key: String,
    pub sequence: u64,
    /// `issued` в секундах Unix.
    pub issued: u64,
    /// SHA-256 сырых байтов манифеста, hex.
    pub sha256: String,
}

/// Версия `major.minor.build` в пределах Windows Installer (255.255.65535).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct Version(pub u8, pub u8, pub u16);

impl Version {
    /// Ровно три десятичных числа без знаков и ведущих нулей.
    pub fn parse(s: &str) -> Option<Self> {
        let mut it = s.split('.');
        let mut part = |max: u32| -> Option<u32> {
            let p = it.next()?;
            let ok = !p.is_empty()
                && p.len() <= 5
                && p.bytes().all(|b| b.is_ascii_digit())
                && (p == "0" || !p.starts_with('0'));
            let n: u32 = p.parse().ok().filter(|_| ok)?;
            (n <= max).then_some(n)
        };
        let v = Version(part(255)? as u8, part(255)? as u8, part(65_535)? as u16);
        it.next().is_none().then_some(v)
    }
}

impl std::fmt::Display for Version {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}.{}.{}", self.0, self.1, self.2)
    }
}

/// Принятый выпуск: что копировать и с чем сверять, и запись, которую сохранить перед запуском установки.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Release {
    pub version: Version,
    /// Имя файла пакета: ровно `GuardianAI-<version>.msi`.
    pub package: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub record: Record,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawManifest {
    schema: u32,
    purpose: String,
    sequence: u64,
    issued: String,
    expires: String,
    version: String,
    package: RawPackage,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPackage {
    name: String,
    size: u64,
    sha256: String,
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Отпечаток ключа для записи: SHA-256 его base64-строки.
pub fn key_id(public: &str) -> String {
    hex(&Sha256::digest(public.trim().as_bytes()))
}

/// Имя ключа годится для имени файла.
pub fn valid_key_name(name: &str) -> bool {
    (1..=16).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit())
}

/// Имя файла подписи для ключа.
pub fn signature_name(key: &ReleaseKey) -> Option<String> {
    valid_key_name(key.name).then(|| format!("{MANIFEST_NAME}.{}.minisig", key.name))
}

/// `YYYY-MM-DDTHH:MM:SSZ` (UTC) → секунды Unix. Строгий формат: обратное преобразование `clock::utc` даёт ту же строку
/// (так отсекаются 30 февраля, 24:00 и прочее).
pub fn parse_time(s: &str) -> Option<u64> {
    let b = s.as_bytes();
    if b.len() != 20 {
        return None;
    }
    let num = |r: std::ops::Range<usize>| -> Option<i64> {
        let p = s.get(r)?;
        p.bytes()
            .all(|c| c.is_ascii_digit())
            .then(|| p.parse().ok())?
    };
    let (y, m, d) = (num(0..4)?, num(5..7)?, num(8..10)?);
    let (hh, mm, ss) = (num(11..13)?, num(14..16)?, num(17..19)?);
    if y < 1970 || !(1..=12).contains(&m) {
        return None;
    }
    // Дни от 1970-01-01 (Говард Хиннант, days_from_civil) — обратное к `clock::utc`.
    let yy = if m <= 2 { y - 1 } else { y };
    let era = yy.div_euclid(400);
    let yoe = yy - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;
    let secs = u64::try_from(days * DAY as i64 + hh * 3600 + mm * 60 + ss).ok()?;
    (clock::utc(secs) == s).then_some(secs)
}

/// Проверить манифест. `signatures[i]` — содержимое файла подписи для `keys[i]` (если файл есть). `now` — часы
/// компьютера через `trusted_now` (секунды Unix); раньше `issued` своей записи им не верим. `current` — версия
/// запущенной программы.
pub fn verify(
    raw: &[u8],
    signatures: &[Option<&str>],
    keys: &[ReleaseKey],
    record: Option<&Record>,
    now: u64,
    current: Version,
) -> Result<Release, Reject> {
    if keys.is_empty() {
        return Err(Reject::NoKeys);
    }
    if raw.len() > MAX_MANIFEST_BYTES {
        return Err(Reject::TooLarge);
    }
    // Запись привязана к списку вшитых ключей: ключа из записи в списке нет — запись забывается.
    let remembered =
        record.and_then(|r| Some((keys.iter().position(|k| key_id(k.public) == r.key)?, r)));
    // Первая действительная подпись ключом, который ещё принимается (не раньше записанного в списке).
    let first = remembered.map_or(0, |(i, _)| i);
    let signed = (first..keys.len()).find(|&i| {
        let Some(Some(sig)) = signatures.get(i) else {
            return false;
        };
        let (Ok(pk), Ok(sig)) = (
            PublicKey::from_base64(keys[i].public),
            Signature::decode(sig),
        ) else {
            return false;
        };
        // allow_legacy = false: только подпись хеша (Ed25519ph), как по умолчанию делает minisign.
        pk.verify(raw, &sig, false).is_ok()
    });
    let Some(signed) = signed else {
        return Err(Reject::Signature);
    };
    // Разбираем те же байты, что подписаны.
    let m: RawManifest = serde_json::from_slice(raw).map_err(|_| Reject::Format)?;
    if m.schema != 1 {
        return Err(Reject::Format);
    }
    if m.purpose != PURPOSE {
        return Err(Reject::Purpose);
    }
    let issued = parse_time(&m.issued).ok_or(Reject::Format)?;
    let expires = parse_time(&m.expires).ok_or(Reject::Format)?;
    let floor = remembered.map_or(0, |(_, r)| r.issued);
    let now = now.max(floor);
    if issued > now + MAX_FUTURE {
        return Err(Reject::Future);
    }
    if expires <= issued || expires - issued > MAX_VALIDITY {
        return Err(Reject::Validity);
    }
    if now >= expires {
        return Err(Reject::Expired);
    }
    let day: u64 = clock::utc(issued)[..10]
        .replace('-', "")
        .parse()
        .map_err(|_| Reject::Format)?;
    if m.sequence / 100 != day || !(1..=99).contains(&(m.sequence % 100)) {
        return Err(Reject::Sequence);
    }
    let sha = hex(&Sha256::digest(raw));
    if let Some((i, r)) = remembered {
        if i == signed && (m.sequence < r.sequence || (m.sequence == r.sequence && sha != r.sha256))
        {
            return Err(Reject::Replay);
        }
    }
    let version = Version::parse(&m.version).ok_or(Reject::Version)?;
    if version <= current {
        return Err(Reject::Version);
    }
    let p = &m.package;
    let digest = (p.sha256.len() == 64
        && p.sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
    .then(|| {
        let mut d = [0u8; 32];
        for (i, x) in d.iter_mut().enumerate() {
            *x = u8::from_str_radix(&p.sha256[2 * i..2 * i + 2], 16).unwrap_or(0);
        }
        d
    });
    let (Some(digest), true, true) = (
        digest,
        p.name == format!("GuardianAI-{version}.msi"),
        (1..=MAX_PACKAGE_BYTES).contains(&p.size),
    ) else {
        return Err(Reject::Package);
    };
    Ok(Release {
        version,
        package: p.name.clone(),
        size: p.size,
        sha256: digest,
        record: Record {
            key: key_id(keys[signed].public),
            sequence: m.sequence,
            issued,
            sha256: sha,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_compact::{KeyPair, Seed};

    fn b64(data: &[u8]) -> String {
        const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for c in data.chunks(3) {
            let n = c
                .iter()
                .enumerate()
                .fold(0u32, |n, (i, &b)| n | (u32::from(b) << (16 - 8 * i)));
            for i in 0..4 {
                out.push(if i <= c.len() {
                    A[(n >> (18 - 6 * i)) as usize & 63] as char
                } else {
                    '='
                });
            }
        }
        out
    }

    /// Ключ minisign, созданный в тесте: (открытая часть base64, пара).
    struct TestKey {
        id: [u8; 8],
        kp: KeyPair,
        public: &'static str,
    }

    fn key(n: u8) -> TestKey {
        let kp = KeyPair::from_seed(Seed::new([n; 32]));
        let id = [n; 8];
        let public: Vec<u8> = [&b"Ed"[..], &id, &kp.pk[..]].concat();
        TestKey {
            id,
            kp,
            public: Box::leak(b64(&public).into_boxed_str()),
        }
    }

    impl TestKey {
        fn release(&self, name: &'static str) -> ReleaseKey {
            ReleaseKey {
                name,
                public: self.public,
            }
        }
        /// Подпись в формате minisign (Ed25519ph: подписывается BLAKE2b-512 файла).
        fn sign(&self, data: &[u8]) -> String {
            let h = blake2::Blake2b512::digest(data);
            let sig = self.kp.sk.sign(&h[..], None);
            let comment = "timestamp:0\tfile:release-v1.json\tprehashed";
            let global = self
                .kp
                .sk
                .sign([&sig[..], comment.as_bytes()].concat(), None);
            format!(
                "untrusted comment: test\n{}\ntrusted comment: {comment}\n{}\n",
                b64(&[&b"ED"[..], &self.id, &sig[..]].concat()),
                b64(&global[..])
            )
        }
    }

    const NOW: u64 = 1_801_526_400; // 2027-02-02T00:00:00Z
    const V0: Version = Version(0, 3, 0);

    fn manifest(seq: u64, issued: &str, expires: &str, version: &str) -> Vec<u8> {
        format!(
            r#"{{"schema":1,"purpose":"guardian-app-release","sequence":{seq},"issued":"{issued}","expires":"{expires}","version":"{version}","package":{{"name":"GuardianAI-{version}.msi","size":12345678,"sha256":"{}"}}}}"#,
            "ab".repeat(32)
        )
        .into_bytes()
    }

    fn good() -> Vec<u8> {
        manifest(
            2027020101,
            "2027-02-01T00:00:00Z",
            "2027-03-18T00:00:00Z",
            "0.3.1",
        )
    }

    fn check(raw: &[u8], k: &TestKey, rec: Option<&Record>) -> Result<Release, Reject> {
        let sig = k.sign(raw);
        verify(raw, &[Some(&sig)], &[k.release("main")], rec, NOW, V0)
    }

    #[test]
    fn accepts_valid_manifest() {
        let k = key(1);
        let r = check(&good(), &k, None).unwrap();
        assert_eq!(r.version, Version(0, 3, 1));
        assert_eq!(r.package, "GuardianAI-0.3.1.msi");
        assert_eq!((r.size, r.sha256), (12345678, [0xab; 32]));
        assert_eq!(r.record.sequence, 2027020101);
        assert_eq!(r.record.issued, parse_time("2027-02-01T00:00:00Z").unwrap());
        assert_eq!(r.record.key, key_id(k.public));
    }

    #[test]
    fn bad_signature_is_rejected() {
        let (k, other) = (key(1), key(2));
        let raw = good();
        // Подпись другим ключом, подпись другого файла, мусор, нет подписи.
        let foreign = other.sign(&raw);
        let mut changed = raw.clone();
        changed[3] ^= 1;
        let stale = k.sign(&changed);
        for sig in [
            Some(foreign.as_str()),
            Some(stale.as_str()),
            Some("мусор"),
            None,
        ] {
            assert_eq!(
                verify(&raw, &[sig], &[k.release("main")], None, NOW, V0),
                Err(Reject::Signature)
            );
        }
        // Изменённый после подписи манифест.
        let sig = k.sign(&raw);
        assert_eq!(
            verify(&changed, &[Some(&sig)], &[k.release("main")], None, NOW, V0),
            Err(Reject::Signature)
        );
        // Без вшитых ключей (заглушка в сборке) — отказ всегда.
        assert_eq!(
            verify(&raw, &[Some(&sig)], &[], None, NOW, V0),
            Err(Reject::NoKeys)
        );
    }

    #[test]
    fn legacy_unhashed_signature_is_rejected() {
        let k = key(1);
        let raw = good();
        let sig = k.kp.sk.sign(&raw, None);
        let comment = "timestamp:0";
        let global = k.kp.sk.sign([&sig[..], comment.as_bytes()].concat(), None);
        let legacy = format!(
            "untrusted comment: t\n{}\ntrusted comment: {comment}\n{}\n",
            b64(&[&b"Ed"[..], &k.id, &sig[..]].concat()),
            b64(&global[..])
        );
        assert_eq!(
            verify(&raw, &[Some(&legacy)], &[k.release("main")], None, NOW, V0),
            Err(Reject::Signature)
        );
    }

    #[test]
    fn version_must_grow() {
        let k = key(1);
        let same = manifest(
            2027020101,
            "2027-02-01T00:00:00Z",
            "2027-03-18T00:00:00Z",
            "0.3.0",
        );
        let older = manifest(
            2027020101,
            "2027-02-01T00:00:00Z",
            "2027-03-18T00:00:00Z",
            "0.2.9",
        );
        assert_eq!(check(&same, &k, None), Err(Reject::Version));
        assert_eq!(check(&older, &k, None), Err(Reject::Version));
        for bad in [
            "0.3",
            "0.3.1.0",
            "0.3.01",
            "256.0.0",
            "0.0.65536",
            "+1.0.0",
            "1.0.x",
            "",
        ] {
            let m = manifest(
                2027020101,
                "2027-02-01T00:00:00Z",
                "2027-03-18T00:00:00Z",
                bad,
            );
            assert_eq!(check(&m, &k, None), Err(Reject::Version), "{bad}");
        }
        assert_eq!(
            Version::parse("255.255.65535"),
            Some(Version(255, 255, 65535))
        );
        assert_eq!(
            Version::parse(env!("CARGO_PKG_VERSION")).map(|_| ()),
            Some(())
        );
    }

    #[test]
    fn expired_and_overlong_are_rejected() {
        let k = key(1);
        // Истёк ровно сейчас и раньше.
        let expired = manifest(
            2027010101,
            "2027-01-01T00:00:00Z",
            "2027-02-02T00:00:00Z",
            "0.3.1",
        );
        assert_eq!(check(&expired, &k, None), Err(Reject::Expired));
        // Срок длиннее 45 дней — отказ даже если не истёк; ровно 45 — можно.
        let long = manifest(
            2027020101,
            "2027-02-01T00:00:00Z",
            "2027-03-18T00:00:01Z",
            "0.3.1",
        );
        assert_eq!(check(&long, &k, None), Err(Reject::Validity));
        let backwards = manifest(
            2027020101,
            "2027-02-01T00:00:00Z",
            "2027-02-01T00:00:00Z",
            "0.3.1",
        );
        assert_eq!(check(&backwards, &k, None), Err(Reject::Validity));
        // Часы отведены назад: времени раньше записанного `issued` не верим.
        let raw = good();
        let sig = k.sign(&raw);
        let rec = Record {
            key: key_id(k.public),
            sequence: 2027040101,
            issued: parse_time("2027-04-01T00:00:00Z").unwrap(),
            sha256: String::new(),
        };
        let keys = [k.release("main")];
        assert_eq!(
            verify(&raw, &[Some(&sig)], &keys, Some(&rec), NOW, V0),
            Err(Reject::Expired)
        );
        // …и раньше даты сборки: «1970 год» не оживит манифест 2026 года.
        let old = manifest(
            2026110101,
            "2026-11-01T00:00:00Z",
            "2026-12-01T00:00:00Z",
            "0.3.1",
        );
        let sig = k.sign(&old);
        assert_eq!(
            verify(&old, &[Some(&sig)], &keys, None, trusted_now(0), V0),
            Err(Reject::Expired)
        );
    }

    #[test]
    fn future_issued_and_bad_sequence_are_rejected() {
        let k = key(1);
        let future = manifest(
            2027020301,
            "2027-02-03T00:00:01Z",
            "2027-03-01T00:00:00Z",
            "0.3.1",
        );
        assert_eq!(check(&future, &k, None), Err(Reject::Future));
        let tomorrow = manifest(
            2027020301,
            "2027-02-03T00:00:00Z",
            "2027-03-01T00:00:00Z",
            "0.3.1",
        );
        assert!(
            check(&tomorrow, &k, None).is_ok(),
            "сутки вперёд — допустимо"
        );
        for seq in [2027020100, 2027020201, 2027013101, 20270201, 202702010101] {
            let m = manifest(seq, "2027-02-01T00:00:00Z", "2027-03-18T00:00:00Z", "0.3.1");
            assert_eq!(check(&m, &k, None), Err(Reject::Sequence), "{seq}");
        }
    }

    #[test]
    fn strict_format_and_purpose() {
        let k = key(1);
        let s = String::from_utf8(good()).unwrap();
        let extra = s.replacen("\"schema\":1", "\"schema\":1,\"url\":\"https://x\"", 1);
        let schema2 = s.replacen("\"schema\":1", "\"schema\":2", 1);
        let pkg_extra = s.replacen("\"size\"", "\"url\":\"x\",\"size\"", 1);
        let bad_time = s.replacen("2027-02-01T00:00:00Z", "2027-02-01 00:00:00Z", 1);
        let feb30 = s.replacen("2027-03-18T00:00:00Z", "2027-02-30T00:00:00Z", 1);
        for m in [extra, schema2, pkg_extra, bad_time, feb30, "[]".into()] {
            assert_eq!(check(m.as_bytes(), &k, None), Err(Reject::Format), "{m}");
        }
        let rules = s.replacen("guardian-app-release", "guardian-rules", 1);
        assert_eq!(check(rules.as_bytes(), &k, None), Err(Reject::Purpose));
        let big = s.clone() + &" ".repeat(MAX_MANIFEST_BYTES);
        assert_eq!(check(big.as_bytes(), &k, None), Err(Reject::TooLarge));
    }

    #[test]
    fn package_rules() {
        let k = key(1);
        let s = String::from_utf8(good()).unwrap();
        let cases = [
            s.replacen("GuardianAI-0.3.1.msi", "GuardianAI-0.3.2.msi", 1),
            s.replacen("GuardianAI-0.3.1.msi", "..\\\\GuardianAI-0.3.1.msi", 1),
            s.replacen("12345678", "0", 1),
            s.replacen("12345678", &(MAX_PACKAGE_BYTES + 1).to_string(), 1),
            s.replacen(&"ab".repeat(32), &"AB".repeat(32), 1),
            s.replacen(&"ab".repeat(32), &"ab".repeat(31), 1),
        ];
        for m in cases {
            assert_eq!(check(m.as_bytes(), &k, None), Err(Reject::Package), "{m}");
        }
    }

    #[test]
    fn remembered_sequence_and_key_order() {
        let (main, spare) = (key(1), key(2));
        let keys = [main.release("main"), spare.release("spare")];
        let raw = good();
        let (sm, ss) = (main.sign(&raw), spare.sign(&raw));
        let ok = verify(&raw, &[Some(&sm), None], &keys, None, NOW, V0).unwrap();
        // Повтор того же файла — можно; меньший номер или тот же номер с другим файлом — отказ.
        assert!(verify(&raw, &[Some(&sm), None], &keys, Some(&ok.record), NOW, V0).is_ok());
        let newer = Record {
            sequence: 2027020102,
            ..ok.record.clone()
        };
        assert_eq!(
            verify(&raw, &[Some(&sm), None], &keys, Some(&newer), NOW, V0),
            Err(Reject::Replay)
        );
        let other = Record {
            sha256: "00".repeat(32),
            ..ok.record.clone()
        };
        assert_eq!(
            verify(&raw, &[Some(&sm), None], &keys, Some(&other), NOW, V0),
            Err(Reject::Replay)
        );
        // Подписан обоими: берётся первая по порядку — основной.
        let both = verify(&raw, &[Some(&sm), Some(&ss)], &keys, None, NOW, V0).unwrap();
        assert_eq!(both.record.key, key_id(main.public));
        // Кража запасного: устройство приняло запасной — основной больше не принимается…
        let stolen = Record {
            key: key_id(spare.public),
            sequence: 2027020399,
            issued: parse_time("2027-02-03T00:00:00Z").unwrap(),
            sha256: "00".repeat(32),
        };
        assert_eq!(
            verify(&raw, &[Some(&sm), None], &keys, Some(&stolen), NOW, V0),
            Err(Reject::Signature)
        );
        // …а номера запасного сравниваются: старый номер — отказ; возврат второй копией — номер больше занятых вором.
        assert_eq!(
            verify(&raw, &[Some(&sm), Some(&ss)], &keys, Some(&stolen), NOW, V0),
            Err(Reject::Replay)
        );
        let back = manifest(
            2027020401,
            "2027-02-04T00:00:00Z",
            "2027-03-18T00:00:00Z",
            "0.3.1",
        );
        let sig = spare.sign(&back);
        let at = parse_time("2027-02-04T00:00:00Z").unwrap();
        assert!(verify(&back, &[None, Some(&sig)], &keys, Some(&stolen), at, V0).is_ok());
        // Ключ стоит позже записанного — номера разных ключей не сравниваются.
        let on_main = Record {
            sequence: 2099010101,
            ..ok.record.clone()
        };
        assert!(verify(&raw, &[None, Some(&ss)], &keys, Some(&on_main), NOW, V0).is_ok());
        // Новый список ключей без записанного — запись забывается.
        let fresh = key(3);
        let sig = fresh.sign(&raw);
        let rotated = [fresh.release("next"), spare.release("spare")];
        let gone = Record {
            key: key_id(main.public),
            sequence: 2099010101,
            issued: parse_time("2099-01-01T00:00:00Z").unwrap(),
            sha256: String::new(),
        };
        assert!(verify(&raw, &[Some(&sig), None], &rotated, Some(&gone), NOW, V0).is_ok());
    }

    #[test]
    fn lab_keys_only_with_lab_version() {
        for name in ["lab", "LAB2", "Guardian AI Lab", "Guardian Lab Root"] {
            for real in ["0.1.0", "1.0.0", "0.0.1"] {
                assert!(!lab_pins_allowed([name], real), "{name} {real}");
            }
            assert!(lab_pins_allowed([name], "0.0.0"), "{name}");
            assert!(lab_pins_allowed([name], "0.0.0-lab"), "{name}");
        }
        assert!(lab_pins_allowed(
            ["main", "backup", "Labuda GmbH", ""],
            "0.1.0"
        ));
        assert!(!lab_pins_allowed(["main", "lab"], "0.1.0"));
    }

    /// Настоящие константы сборки выпуска. Издатель — в `update.rs`.
    #[test]
    fn release_keys_have_no_lab_key() {
        let names = RELEASE_KEYS.iter().map(|k| k.name);
        assert!(lab_pins_allowed(names, env!("CARGO_PKG_VERSION")));
    }

    #[test]
    fn names_and_time() {
        assert!(valid_key_name("main2027") && !valid_key_name("") && !valid_key_name("../x"));
        assert!(!valid_key_name("Main") && !valid_key_name(&"a".repeat(17)));
        let k = ReleaseKey {
            name: "main",
            public: "x",
        };
        assert_eq!(signature_name(&k).unwrap(), "release-v1.json.main.minisig");
        assert!(MIN_TRUSTED_TIME >= parse_time("2026-12-24T00:00:00Z").unwrap());
        assert_eq!(trusted_now(0), MIN_TRUSTED_TIME);
        assert_eq!(trusted_now(u64::MAX), u64::MAX);
        // Ключи и издатель — только при настоящей версии крейта.
        assert!(pins_allowed(0, "0.0.0") && pins_allowed(2, "0.1.0") && pins_allowed(1, "10.0.0"));
        assert!(!pins_allowed(1, "0.0.0") && !pins_allowed(1, "0.0.0-lab"));
        assert_eq!(clock::utc(NOW), "2027-02-02T00:00:00Z");
        assert_eq!(parse_time("2000-02-29T23:59:59Z"), Some(951_868_799));
        for bad in [
            "2001-02-29T00:00:00Z",
            "2027-02-01T24:00:00Z",
            "1969-12-31T23:59:59Z",
            "2027-02-01T00:00:00z",
        ] {
            assert_eq!(parse_time(bad), None, "{bad}");
        }
    }
}
