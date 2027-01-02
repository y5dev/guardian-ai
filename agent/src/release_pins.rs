//! Allowlist боевых pins (ADR 0003, «До вставки настоящих ключей и издателя»). Заполняет **только владелец** отдельным
//! PR; лабораторный сценарий S5 (docs/TEST_LAB.md) этот файл не трогает. При настоящей версии крейта (не `0.0.0`) сборка
//! без `--cfg guardian_lab` не компилируется, если в `RELEASE_KEYS`, `PUBLISHER` или
//! `access::STATUS_KEYS` есть хоть что-то не отсюда.
#![forbid(unsafe_code)]

use crate::update_manifest::ReleaseKey;

/// Лабораторная сборка (`--cfg guardian_lab`): сверка ниже отключена, а `guardian-agent.exe` печатает метку `-lab`.
/// Признак один на оба места: сборка без сверки не может выдать себя за обычную.
pub const LAB: bool = cfg!(guardian_lab);

/// Боевые открытые ключи выпуска (вторая строка `minisign.pub`).
pub const PRODUCTION_KEYS: &[&str] = &[];
/// Боевое имя издателя (CN сертификата подписи). `PUBLISHER.name` должен совпадать с ним точно.
pub const PRODUCTION_PUBLISHER: &str = "";
/// SHA-256 DER `SubjectPublicKeyInfo` боевых выдающих центров.
pub const PRODUCTION_ISSUERS: &[[u8; 32]] = &[];
/// Боевые открытые ключи подписи статуса доступа (hex, как в `access::STATUS_KEYS`; сверка побайтная, с регистром).
pub const PRODUCTION_STATUS_KEYS: &[&str] = &[];

const fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

const fn listed(key: &str, production: &[&str]) -> bool {
    let mut i = 0;
    while i < production.len() {
        if same(key.as_bytes(), production[i].as_bytes()) {
            return true;
        }
        i += 1;
    }
    false
}

/// Каждый вшитый ключ выпуска есть среди боевых.
pub const fn keys_allowed(keys: &[ReleaseKey], production: &[&str]) -> bool {
    let mut i = 0;
    while i < keys.len() {
        if !listed(keys[i].public, production) {
            return false;
        }
        i += 1;
    }
    true
}

/// Каждый вшитый ключ статуса доступа есть среди боевых.
pub const fn status_keys_allowed(keys: &[&str], production: &[&str]) -> bool {
    let mut i = 0;
    while i < keys.len() {
        if !listed(keys[i], production) {
            return false;
        }
        i += 1;
    }
    true
}

/// Имя издателя равно боевому, а каждый его центр есть среди боевых.
pub const fn publisher_allowed(
    name: &str,
    issuers: &[[u8; 32]],
    production_name: &str,
    production_issuers: &[[u8; 32]],
) -> bool {
    if !same(name.as_bytes(), production_name.as_bytes()) {
        return false;
    }
    let mut i = 0;
    while i < issuers.len() {
        let mut j = 0;
        while j < production_issuers.len() && !same(&issuers[i], &production_issuers[j]) {
            j += 1;
        }
        if j == production_issuers.len() {
            return false;
        }
        i += 1;
    }
    true
}

// Проверка при компиляции, а не тестом: сборка выпуска тесты не запускает.
const _: () = {
    // У версии 0.0.0 pins запрещены совсем (`pins_allowed`).
    if !LAB && crate::update_manifest::pins_allowed(1, env!("CARGO_PKG_VERSION")) {
        assert!(
            keys_allowed(crate::update_manifest::RELEASE_KEYS, PRODUCTION_KEYS),
            "В RELEASE_KEYS есть ключ не из release_pins::PRODUCTION_KEYS (лабораторная сборка — --cfg guardian_lab)"
        );
        assert!(
            status_keys_allowed(crate::access::STATUS_KEYS, PRODUCTION_STATUS_KEYS),
            "В STATUS_KEYS есть ключ не из release_pins::PRODUCTION_STATUS_KEYS (лабораторная сборка — --cfg guardian_lab)"
        );
        // Издатель есть только в Windows-сборке.
        #[cfg(windows)]
        assert!(
            publisher_allowed(
                crate::update::PUBLISHER.name,
                crate::update::PUBLISHER.issuers,
                PRODUCTION_PUBLISHER,
                PRODUCTION_ISSUERS
            ),
            "PUBLISHER не из release_pins (лабораторная сборка — --cfg guardian_lab)"
        );
    }
};

#[cfg(test)]
mod tests {
    use super::*;

    const fn key(public: &'static str) -> ReleaseKey {
        ReleaseKey {
            name: "main",
            public,
        }
    }

    #[test]
    fn only_listed_keys() {
        let prod = ["AAA", "BBB"];
        assert!(keys_allowed(&[], &[]));
        assert!(keys_allowed(&[key("BBB"), key("AAA")], &prod));
        assert!(!keys_allowed(&[key("AAA")], &[]));
        // Имя ключа роли не играет: чужой открытый ключ с «боевым» именем не проходит.
        assert!(!keys_allowed(&[key("AAA"), key("CCC")], &prod));
        assert!(!keys_allowed(&[key("AA")], &prod));
    }

    #[test]
    fn only_listed_status_keys() {
        let (a, b, c) = ("a".repeat(64), "b".repeat(64), "c".repeat(64));
        let prod = [a.as_str(), b.as_str()];
        assert!(status_keys_allowed(&[], &[]));
        assert!(status_keys_allowed(&[&b, &a], &prod));
        assert!(!status_keys_allowed(&[&a], &[]));
        assert!(!status_keys_allowed(&[&a, &c], &prod));
        assert!(!status_keys_allowed(&[&a[..62]], &prod));
        assert!(!status_keys_allowed(&[""], &prod));
    }

    #[test]
    fn only_listed_publisher_and_issuers() {
        let (a, b, c) = ([1; 32], [2; 32], [3; 32]);
        assert!(publisher_allowed("", &[], "", &[]));
        assert!(publisher_allowed("Owner", &[a], "Owner", &[a, b]));
        assert!(!publisher_allowed("Guardian AI Lab", &[a], "Owner", &[a]));
        assert!(!publisher_allowed("Owner", &[a, c], "Owner", &[a, b]));
        assert!(!publisher_allowed("Owner", &[a], "", &[]));
    }
}
