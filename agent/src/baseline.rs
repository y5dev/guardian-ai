//! Базовое состояние фонового мониторинга (T-0037): что уже было на компьютере (автозагрузка, программы), чтобы
//! заметить новое — в том числе появившееся, пока служба не работала (перезагрузка, выключение).
//!
//! На диске (`baseline.json` в каталоге отчётов, тот же защищённый ACL) — SHA-256 ключей записей, время первого
//! появления, id события и отметка о сбросе: ни имён, ни путей, ни команд открытым текстом. Хеши без соли обратимы
//! подбором по словарю, поэтому файл не покидает устройство. Сеть не используется.
//!
//! Сброс — база была и пропала (удалена, повреждена, не читается). Удалённую от первого запуска отличают прежние
//! отчёты в том же каталоге. Отметка о сбросе делает `autostart` и `program` неполными ([`Baseline::reset_part`]),
//! пока отчёт с ней не отдан приложению ([`Baseline::reset_delivered`]).
//!
//! Новая запись остаётся «новой», пока отчёт с ней не отдан приложению ([`Baseline::events_delivered`]), и ещё
//! [`RECENT_SECS`] после первой передачи (T-0149); без передачи — не дольше срока хранения отчётов. Каждая проверка
//! за это время повторяет то же событие с тем же id и временем, поэтому десктоп не уведомляет о нём повторно.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use crate::log;
use crate::part::ReportPart;
use crate::report_store;
use guardian_shared_types::{data_scope, Component, DataScope, IncompleteReason, SecurityEvent};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, HashSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};

/// Сколько новая запись остаётся изменением после первой передачи приложению. История старше — T-0039.
pub const RECENT_SECS: u64 = 24 * 60 * 60;

/// Предел для записи, о которой приложению так и не сообщили.
const UNDELIVERED_SECS: u64 = report_store::RETENTION_DAYS * 24 * 60 * 60;

/// Имя файла в каталоге отчётов; его знают `install-service.ps1` и `uninstall-service.ps1`.
pub const FILE_NAME: &str = "baseline.json";

#[derive(Clone, Serialize, Deserialize)]
struct Item {
    first_seen: u64,
    event_id: String,
    /// `false` — было при снятии базы.
    added: bool,
    /// Когда отчёт с записью впервые отдан приложению.
    #[serde(default)]
    delivered: Option<u64>,
    /// SHA-256 от SID учётной записи, в сеансе которой впервые собрана запись пользователя ([`Baseline::claim`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    owner: Option<String>,
}

impl Item {
    /// Часы, переведённые назад, дают нулевой возраст, а не переполнение.
    fn is_recent(&self, now: u64) -> bool {
        let (since, limit) = match self.delivered {
            Some(at) => (at, RECENT_SECS),
            None => (self.first_seen, UNDELIVERED_SECS),
        };
        self.added && now.saturating_sub(since) < limit
    }
}

/// Источник → хеш ключа → запись. Источника нет — его базы ещё нет.
type Groups = BTreeMap<String, BTreeMap<String, Item>>;

/// Содержимое `baseline.json`. `flatten` — файл прежней версии (одни источники) читается без сброса.
#[derive(Default, Serialize, Deserialize)]
struct State {
    /// База начата заново, а приложение об этом ещё не знает.
    #[serde(default)]
    reset: bool,
    #[serde(flatten)]
    groups: Groups,
}

/// Недавнее изменение: когда замечено и каким событием.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Added {
    pub at: u64,
    pub event_id: String,
}

pub struct Baseline {
    path: Option<PathBuf>,
    state: Mutex<State>,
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
            state: Mutex::default(),
            log: |_| {},
        }
    }

    pub fn load(path: impl Into<PathBuf>) -> Self {
        Self::load_logged(path, |_| {})
    }

    /// Файла нет и прежних отчётов нет — первый запуск. Иначе пропавший, повреждённый или нечитаемый файл — сброс:
    /// строка в журнал, новая база и отметка для отчёта: что изменилось до этого, неизвестно, но следить дальше нужно.
    /// Ссылка и файл с несколькими жёсткими ссылками — нечитаемый файл ([`read`]).
    pub fn load_logged(path: impl Into<PathBuf>, log: fn(&'static str)) -> Self {
        let path = path.into();
        let (mut state, lost, stored) = match read(&path) {
            Ok(b) => match serde_json::from_slice::<State>(&b) {
                Ok(s) => (s, None, true),
                Err(_) => (
                    State::default(),
                    Some("baseline: damaged, starting over"),
                    false,
                ),
            },
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                let used = path.parent().is_some_and(report_store::has_reports);
                let lost = used.then_some("baseline: missing, starting over");
                (State::default(), lost, false)
            }
            Err(_) => (
                State::default(),
                Some("baseline: unreadable, starting over"),
                false,
            ),
        };
        if let Some(line) = lost {
            log(line);
            state.reset = true;
        }
        let base = Self {
            path: Some(path),
            state: Mutex::new(state),
            log,
        };
        // Пишется сразу: отметка переживает перезапуск, а пустая база после установки не примется за пропавшую.
        if !stored {
            base.save(&base.lock());
        }
        base
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn save(&self, state: &State) {
        if let Some(path) = &self.path {
            if save(path, state).is_err() {
                (self.log)("baseline: not saved");
            }
        }
    }

    /// Вклад в отчёт: после сброса списки изменений автозагрузки и программ неполны. Иначе — пусто.
    pub fn reset_part(&self) -> ReportPart {
        let reset = self.lock().reset;
        ReportPart {
            incomplete: [Component::Autostart, Component::Program]
                .into_iter()
                .filter(|_| reset)
                .map(|c| (c, IncompleteReason::BaselineReset))
                .collect(),
            ..ReportPart::default()
        }
    }

    /// Отчёт с отметкой отдан приложению — отметка снимается.
    pub fn reset_delivered(&self) {
        let mut state = self.lock();
        if state.reset {
            state.reset = false;
            self.save(&state);
        }
    }

    /// События отчёта отданы приложению: у записей из него начинается срок [`RECENT_SECS`].
    pub fn events_delivered(&self, events: &[SecurityEvent], now: u64) {
        let ids: HashSet<&str> = events.iter().map(SecurityEvent::event_id).collect();
        let mut state = self.lock();
        let mut changed = false;
        for item in state.groups.values_mut().flat_map(BTreeMap::values_mut) {
            if item.added && item.delivered.is_none() && ids.contains(item.event_id.as_str()) {
                item.delivered = Some(now);
                changed = true;
            }
        }
        if changed {
            self.save(&state);
        }
    }

    /// Закрепляет события пользователя за учётной записью `sid`, в сеансе которой они впервые собраны, и возвращает
    /// id тех, что закреплены за другой: событие о новой записи повторяется в каждой проверке, и после смены
    /// пользователя консоли без этого оно досталось бы следующему (УГ-13).
    pub fn claim<'a>(
        &self,
        events: impl IntoIterator<Item = &'a SecurityEvent>,
        sid: &str,
    ) -> Vec<String> {
        let ids: HashSet<&str> = events
            .into_iter()
            .filter(|e| data_scope(e) == DataScope::User)
            .map(SecurityEvent::event_id)
            .collect();
        let me = hash(sid);
        let mut state = self.lock();
        let (mut changed, mut foreign) = (false, Vec::new());
        for item in state.groups.values_mut().flat_map(BTreeMap::values_mut) {
            if !ids.contains(item.event_id.as_str()) {
                continue;
            }
            match &item.owner {
                None => {
                    item.owner = Some(me.clone());
                    changed = true;
                }
                Some(o) if *o != me => foreign.push(item.event_id.clone()),
                Some(_) => {}
            }
        }
        if changed {
            self.save(&state);
        }
        foreign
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
        let mut state = self.lock();
        let groups = &mut state.groups;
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
                    delivered: None,
                    owner: None,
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
                items.get(h).filter(|i| i.is_recent(now)).map(|i| Added {
                    at: i.first_seen,
                    event_id: i.event_id.clone(),
                })
            })
            .collect();
        if changed {
            self.save(&state);
        }
        out
    }
}

/// Та же проверка файла, что у журналов (`log::open_checked`): не ссылка, ровно одна жёсткая ссылка.
/// `NotFound` — только если нет самой записи: ссылка в никуда — нечитаемый файл, а не первый запуск.
fn read(path: &Path) -> io::Result<Vec<u8>> {
    fs::symlink_metadata(path)?;
    let mut f = log::open_checked(path, false).ok_or(io::ErrorKind::InvalidData)?;
    let mut bytes = Vec::new();
    f.read_to_end(&mut bytes)?;
    Ok(bytes)
}

/// Атомарно, как отчёты: временный файл (`create_new` — по ссылке не пишет) и переименование.
fn save(path: &Path, state: &State) -> io::Result<()> {
    let dir = path.parent().ok_or(io::ErrorKind::InvalidInput)?;
    let m = fs::symlink_metadata(dir)?;
    if m.file_type().is_symlink() || !m.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let tmp = path.with_extension("json.tmp");
    let _ = fs::remove_file(&tmp); // остаток прерванной записи
    let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
    f.write_all(&serde_json::to_vec(state)?)?;
    f.sync_all()?;
    drop(f);
    fs::rename(&tmp, path)
}
