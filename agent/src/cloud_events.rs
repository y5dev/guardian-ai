//! Пакеты событий для облака (T-0031, `POST /v1/events/batch`, схема `EventBatch`).
//!
//! Сетевого клиента пока нет (см. [`crate::cloud_auth`]): здесь решается, что и какими пакетами можно отправить.
//! При выключенной облачной аналитике (настройка DI-013, по умолчанию выключена) пакетов нет вовсе. Иначе — только
//! обезличенные события компонентов, которые каталог данных разрешает отправлять (`docs/data-inventory.json`,
//! `leaves_device: on_consent`), без повторов `event_id`, в пределах числа событий и размера тела облака. Облако
//! проверяет то же самое и отклоняет пакет целиком, а не «дочищает» его.

use guardian_shared_types::{Component, EventBatch, SchemaVersion, SecurityEvent};
use std::collections::HashSet;

/// `maxItems` у `EventBatch.events` в общей схеме.
pub const MAX_EVENTS: usize = 100;
/// `MAX_BODY_BYTES` облака (`services/cloud/wrangler.jsonc`).
pub const MAX_BATCH_BYTES: usize = 65536;

/// Компоненты с `leaves_device: on_consent` в каталоге данных; `process` (DI-016) и `network` (DI-020) — `never`.
/// Тот же перечень — `CLOUD_COMPONENTS` облака; оба сверяются с каталогом тестами.
pub const CLOUD_COMPONENTS: [Component; 6] = [
    Component::Defender,
    Component::Firewall,
    Component::Smartscreen,
    Component::WindowsUpdate,
    Component::Autostart,
    Component::Program,
];

/// Пакеты для отправки. Пусто, если облачная аналитика выключена или отправлять нечего.
pub fn batches(analytics_enabled: bool, events: &[SecurityEvent]) -> Vec<EventBatch> {
    if !analytics_enabled {
        return vec![];
    }
    const ENVELOPE: usize = r#"{"schema_version":"2.0","events":[]}"#.len();
    let mut seen = HashSet::new();
    let (mut out, mut cur, mut size) = (vec![], vec![], ENVELOPE);
    fn flush(cur: &mut Vec<SecurityEvent>, out: &mut Vec<EventBatch>) {
        out.extend(EventBatch::new(SchemaVersion::V20, std::mem::take(cur)).ok());
    }
    for ev in events.iter().filter(|e| {
        e.anonymized() && CLOUD_COMPONENTS.contains(&e.component()) && seen.insert(e.event_id())
    }) {
        // +1 — запятая между событиями. Событие по схеме не больше нескольких КБ, поэтому всегда помещается в пакет.
        let n = serde_json::to_vec(ev).map_or(MAX_BATCH_BYTES, |v| v.len()) + 1;
        if !cur.is_empty() && (cur.len() == MAX_EVENTS || size + n > MAX_BATCH_BYTES) {
            flush(&mut cur, &mut out);
            size = ENVELOPE;
        }
        size += n;
        cur.push(ev.clone());
    }
    if !cur.is_empty() {
        flush(&mut cur, &mut out);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::anonymize::{event, Identity, RawSubject};
    use guardian_shared_types::{parse_security_event, EventKind, Severity};

    fn ev(n: usize, component: Component, name: &str) -> SecurityEvent {
        event(
            format!("00000000-0000-4000-8000-{n:012x}"),
            "2026-12-20T10:00:00Z".into(),
            EventKind::ProgramInstalled,
            component,
            Severity::Info,
            Some(RawSubject {
                name: name.into(),
                publisher: Some(name.into()),
                path: Some(format!(r"C:\Program Files\{name}\app.exe")),
            }),
            &Identity::default(),
        )
        .unwrap()
    }
    fn many(n: usize, name: &str) -> Vec<SecurityEvent> {
        (0..n).map(|i| ev(i, Component::Program, name)).collect()
    }

    #[test]
    fn analytics_off_sends_nothing() {
        assert!(batches(false, &many(5, "x")).is_empty());
        assert_eq!(batches(true, &many(5, "x")).len(), 1);
    }

    #[test]
    fn only_anonymized_events_of_catalog_components_without_duplicates() {
        let not_anonymized = parse_security_event(r#"{"schema_version":"2.0","event_id":"11111111-1111-4111-8111-111111111111","occurred_at":"2026-12-20T10:00:00Z","kind":"update_missing","component":"windows_update","severity":"low","anonymized":false}"#).unwrap();
        let events = vec![
            ev(1, Component::Program, "a"),
            ev(1, Component::Program, "a"),
            ev(2, Component::Process, "p"),
            ev(3, Component::Network, "n"),
            ev(4, Component::Defender, "d"),
            not_anonymized,
        ];
        let b = batches(true, &events);
        let ids: Vec<_> = b[0].events().iter().map(|e| e.event_id()).collect();
        assert_eq!(b.len(), 1);
        assert_eq!(ids, [events[0].event_id(), events[4].event_id()]);
        assert!(batches(true, &events[2..4]).is_empty());
    }

    #[test]
    fn batches_fit_cloud_limits() {
        // 250 небольших событий — по числу; 60 событий с длинными многобайтовыми полями — по размеру тела.
        for (events, expect_batches) in [(many(250, "x"), 3), (many(60, &"ж".repeat(200)), 2)] {
            let b = batches(true, &events);
            assert_eq!(b.len(), expect_batches);
            assert_eq!(
                b.iter().map(|x| x.events().len()).sum::<usize>(),
                events.len()
            );
            for x in &b {
                let len = serde_json::to_vec(x).unwrap().len();
                assert!(
                    x.events().len() <= MAX_EVENTS && len <= MAX_BATCH_BYTES,
                    "{len}"
                );
            }
        }
    }

    /// Перечень сверяется с каталогом данных: компоненты записей on_consent — и ни одного из never.
    #[test]
    fn components_match_data_inventory() {
        let path =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/data-inventory.json");
        let inv: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let components = |level: &str| -> HashSet<String> {
            inv["entries"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|e| e["leaves_device"] == level)
                .flat_map(|e| {
                    let s = e["schema"].as_str().unwrap_or("").to_string();
                    s.split("component=")
                        .skip(1)
                        .map(|t| {
                            t.chars()
                                .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
                                .collect()
                        })
                        .collect::<Vec<String>>()
                })
                .collect()
        };
        let ours: HashSet<String> = CLOUD_COMPONENTS
            .iter()
            .map(|c| {
                serde_json::to_value(c)
                    .unwrap()
                    .as_str()
                    .unwrap()
                    .to_string()
            })
            .collect();
        assert_eq!(ours, components("on_consent"));
        assert!(ours.is_disjoint(&components("never")));
    }
}
