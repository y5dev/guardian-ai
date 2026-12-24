//! Базовое состояние фонового мониторинга (T-0037): что уже было на компьютере (автозагрузка, программы), чтобы
//! заметить новое — в том числе появившееся, пока служба не работала (перезагрузка, выключение).
//!
//! На диске (`baseline.json` в каталоге отчётов, тот же защищённый ACL) — только SHA-256 ключей записей, время первого
//! появления и id события: ни имён, ни путей, ни команд. Сеть не используется.
//!
//! Новая запись остаётся «новой» [`RECENT_SECS`] с тем же id события и временем: каждая проверка за этот срок
//! повторяет то же событие, поэтому оно не теряется между проверками и записями журнала отчётов, а десктоп не
//! уведомляет о нём повторно.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, PoisonError};

/// Сколько новая запись остаётся изменением (событием в отчётах). История старше — T-0039.
pub const RECENT_SECS: u64 = 24 * 60 * 60;

/// Имя файла в каталоге отчётов; его знают `install-service.ps1` и `uninstall-service.ps1`.
pub const FILE_NAME: &str = "baseline.json";

#[derive(Clone, Serialize, Deserialize)]
struct Item {
    first_seen: u64,
    event_id: String,
    /// `false` — было при снятии базы.
    added: bool,
}

/// Источник → хеш ключа → запись. Источника нет — его базы ещё нет.
type Groups = BTreeMap<String, BTreeMap<String, Item>>;

/// Недавнее изменение: когда замечено и каким событием.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub at: u64,
    pub event_id: String,
}

pub struct Baseline {
    path: Option<PathBuf>,
    groups: Mutex<Groups>,
    /// Только фиксированный текст (DI-015).
    log: fn(&'static str),
}

fn hash(key: &str) -> String {
    Sha256::digest(key)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

impl Baseline {
    /// Без файла (тесты): база живёт до конца процесса.
    pub fn in_memory() -> Self {
        Self {
            path: None,
            groups: Mutex::default(),
            log: |_| {},
        }
    }

    pub fn load(path: impl Into<PathBuf>) -> Self {
        Self::load_logged(path, |_| {})
    }

    /// Файла нет — базы ещё нет. Файл не читается или повреждён — строка в журнал и новая база: что изменилось до
    /// этого, неизвестно, но следить дальше нужно.
    pub fn load_logged(path: impl Into<PathBuf>, log: fn(&'static str)) -> Self {
        let path = path.into();
        let groups = match fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).unwrap_or_else(|_| {
                log("baseline: damaged, starting over");
                Groups::default()
            }),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Groups::default(),
            Err(_) => {
                log("baseline: unreadable, starting over");
                Groups::default()
            }
        };
        Self {
            path: Some(path),
            groups: Mutex::new(groups),
            log,
        }
    }

    /// Сверяет записи источника с базой; ответ — по одному на ключ, `Some` — недавно появившаяся.
    /// `complete = false` (источник прочитан не целиком): база не снимается и ничего не забывается, но запись,
    /// которой нет в уже снятой базе, всё равно новая.
    pub fn observe(
        &self,
        group: &str,
        keys: &[String],
        complete: bool,
        now: u64,
        mut new_id: impl FnMut() -> String,
    ) -> Vec<Option<Added>> {
        let mut groups = self.groups.lock().unwrap_or_else(PoisonError::into_inner);
        let hashes: Vec<String> = keys.iter().map(|k| hash(k)).collect();
        let first = !groups.contains_key(group);
        if first && !complete {
            return vec![None; keys.len()];
        }
        let items = groups.entry(group.to_owned()).or_default();
        let mut changed = first;
        for h in &hashes {
            items.entry(h.clone()).or_insert_with(|| {
                changed = true;
                Item {
                    first_seen: now,
                    event_id: if first { String::new() } else { new_id() },
                    added: !first,
                }
            });
        }
        if complete {
            let current: HashSet<&String> = hashes.iter().collect();
            let before = items.len();
            items.retain(|h, _| current.contains(h));
            changed |= items.len() != before;
        }
        let out = hashes
            .iter()
            .map(|h| {
                items
                    .get(h)
                    .filter(|i| i.added && now.saturating_sub(i.first_seen) < RECENT_SECS)
                    .map(|i| Added {
                        at: i.first_seen,
                        event_id: i.event_id.clone(),
                    })
            })
            .collect();
        if changed {
            if let Some(path) = &self.path {
                if save(path, &groups).is_err() {
                    (self.log)("baseline: not saved");
                }
            }
        }
        out
    }
}

/// Атомарно, как отчёты: временный файл (`create_new` — по ссылке не пишет) и переименование.
fn save(path: &Path, groups: &Groups) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let m = fs::symlink_metadata(dir)?;
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let tmp = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp); // остаток прерванной записи
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    f.write_all(&serde_json::to_vec(groups)?)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)
}
