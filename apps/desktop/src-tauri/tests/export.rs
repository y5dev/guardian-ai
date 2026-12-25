// Документ экспорта (T-0044) без линковки tauri и без службы: страницы подставляет тест.
#[path = "../src/export.rs"]
mod export;

use export::{write, Fetch, Page, Summary};
use serde_json::{json, Value};

fn report(id: u32) -> Value {
    json!({ "report_id": format!("00000000-0000-4000-8000-{id:012}"), "score": 90 })
}

fn page(ids: &[u32], total: u32, next: Option<u32>) -> Fetch {
    Fetch::Page(Page {
        reports: ids.iter().map(|&i| report(i)).collect(),
        total,
        next,
    })
}

#[test]
fn all_pages_settings_and_log_land_in_one_json_document() {
    let mut asked = vec![];
    let mut out = Vec::new();
    let s = write(
        &mut out,
        |o| {
            asked.push(o);
            match o {
                0 => page(&[1, 2], 6, Some(3)), // файл 3 из первых трёх не разобрался
                3 => page(&[2, 4, 5], 6, None), // 2 — повтор: файлы сдвинулись между страницами
                _ => unreachable!(),
            }
        },
        &json!([{ "action_id": "enable_firewall" }]),
        &json!({ "notifications": { "defender": true }, "cloud_analytics": false }),
        1_766_000_000,
    )
    .unwrap();
    assert_eq!(asked, [0, 3]);
    assert_eq!(
        s,
        Summary {
            reports: 4,
            files: 6,
            unreadable: 1
        }
    );
    let doc: Value = serde_json::from_slice(&out).expect("валидный JSON");
    assert_eq!(doc["format"], "guardian-ai-export");
    assert_eq!(doc["exported_at"], 1_766_000_000);
    let ids: Vec<_> = doc["history"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r["report_id"].as_str().unwrap()[33..].to_owned())
        .collect();
    assert_eq!(ids, ["001", "002", "004", "005"]);
    assert_eq!(
        (
            doc["history_files"].as_u64(),
            doc["history_unreadable"].as_u64()
        ),
        (Some(6), Some(1))
    );
    assert_eq!(doc["action_log"][0]["action_id"], "enable_firewall");
    assert_eq!(doc["settings"]["cloud_analytics"], false);
}

#[test]
fn empty_history_is_still_a_document() {
    let mut out = Vec::new();
    let s = write(&mut out, |_| page(&[], 0, None), &json!([]), &json!({}), 0).unwrap();
    assert_eq!(
        s,
        Summary {
            reports: 0,
            files: 0,
            unreadable: 0
        }
    );
    let doc: Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(doc["history"], json!([]));
}

#[test]
fn service_lost_mid_export_is_an_error_not_a_short_file() {
    for (fail, code) in [
        (Fetch::Unavailable, "unavailable"),
        (Fetch::Foreign, "foreign"),
    ] {
        let mut fail = Some(fail);
        let r = write(
            &mut Vec::new(),
            |o| {
                if o == 0 {
                    page(&[1], 2, Some(1))
                } else {
                    fail.take().unwrap()
                }
            },
            &json!([]),
            &json!({}),
            0,
        );
        assert_eq!(r, Err(code));
    }
}

#[test]
fn write_error_is_failed() {
    struct Full;
    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::StorageFull.into())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    assert_eq!(
        write(&mut Full, |_| page(&[], 0, None), &json!([]), &json!({}), 0),
        Err("failed")
    );
}

#[test]
fn settings_accept_only_the_four_notification_flags() {
    let n =
        json!({ "defender": true, "firewall": false, "windows_update": true, "autostart": true });
    assert_eq!(
        export::settings(&n),
        Some(json!({ "notifications": n, "cloud_analytics": false }))
    );
    for bad in [
        json!({ "defender": true, "firewall": false, "windows_update": true }),
        json!({ "defender": true, "firewall": false, "windows_update": true, "autostart": "yes" }),
        json!({ "defender": true, "firewall": false, "windows_update": true, "autostart": true, "path": "C:\\x" }),
        json!([true, true, true, true]),
        json!(null),
    ] {
        assert_eq!(export::settings(&bad), None, "{bad}");
    }
}

#[test]
fn save_replaces_the_chosen_file_only_after_a_complete_write() {
    let dir = std::env::temp_dir().join(format!("guardian-export-save-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("guardian-ai-export.json");
    std::fs::write(&path, "прежний").unwrap();
    // Чужой файл с «очевидным» временным именем: save его не открывает и не удаляет.
    let foreign = dir.join("guardian-ai-export.json.tmp");
    std::fs::write(&foreign, "чужой").unwrap();
    let left = || std::fs::read_dir(&dir).unwrap().count() - 1;

    // Сбой посреди записи: прежний файл цел, временного не осталось.
    let r: Result<(), _> = export::save(&path, |out| {
        out.write_all(b"half").unwrap();
        Err("failed")
    });
    assert_eq!(r, Err("failed"));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "прежний");
    assert_eq!(left(), 1);

    // Успех: файл заменён целиком, временного не осталось.
    let r = export::save(&path, |out| {
        out.write_all(b"new").map(|_| 7).map_err(|_| "failed")
    });
    assert_eq!(r, Ok(7));
    assert_eq!(std::fs::read_to_string(&path).unwrap(), "new");
    assert_eq!(left(), 1);
    assert_eq!(std::fs::read_to_string(&foreign).unwrap(), "чужой");
    std::fs::remove_dir_all(&dir).unwrap();
}
