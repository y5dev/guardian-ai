//! История находок (T-0039): строится из сохранённых отчётов ([`ReportStore`]) по запросу `history`. Ничего нового не
//! собирает и на диск не пишет; одна повторяющаяся находка — один пункт. Отчёты разбирает только хранилище
//! ([`read_report`]). История — своя для каждой учётной записи (УГ-13): каждый отчёт сначала проходит
//! `OwnedReport::for_viewer`, и кэш построенной истории принадлежит той, для которой построен.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)

use crate::clock;
use crate::report_store::{read_report, ReportStore, RETENTION_DAYS};
use guardian_shared_types::{
    data_scope, Component, DataScope, EventKind, History, HistoryItem, IncompleteReason,
    ReportFinding, ScanReport, SecurityEvent, Severity,
};
use std::collections::{HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Пределы схемы `History`.
const MAX_ITEMS: usize = 500;
const MAX_UNREAD: usize = 100;

/// Та же тождественность, что у отметки «это нормально» в десктопе (`normal.ts`, `normalKey`): компонент, правило,
/// серьёзность, имя и путь объекта; запись автозапуска и программа — ещё и по `event_id`.
#[derive(Clone, PartialEq, Eq, Hash)]
struct Key(String, String, u8, String, String, String);

struct Entry {
    component: Option<Component>,
    /// Находка по событию пользователя.
    user: bool,
    finding: ReportFinding,
    event: Option<SecurityEvent>,
    first_seen: String,
    last_seen: String,
    gone_at: Option<String>,
}

fn rank(s: Severity) -> u8 {
    match s {
        Severity::Info => 0,
        Severity::Low => 1,
        Severity::Medium => 2,
        Severity::High => 3,
        Severity::Critical => 4,
    }
}

/// Доказывает ли отчёт, что пропавшей находки этого компонента больше нет: он проверен. SmartScreen «проверен» не бывает
/// (личные настройки не читаются), но его находки — только по HKLM: хватает того, что HKLM прочитан целиком.
fn proves_gone(r: &ScanReport, c: Component) -> bool {
    r.checked_components().contains(&c)
        || c == Component::Smartscreen
            && r.incomplete_reasons()
                .iter()
                .any(|g| g.component() == c && g.reason() == IncompleteReason::UserProfileUnread)
}

/// Отчёты — от старых к новым, уже такие, какими их видит учётная запись; `own` — собран ли отчёт в её сеансе.
fn collect(reports: impl IntoIterator<Item = (ScanReport, bool)>) -> Vec<Entry> {
    let mut all: HashMap<Key, Entry> = HashMap::new();
    for (r, own) in reports {
        let events: HashMap<&str, &SecurityEvent> =
            r.events().iter().map(|e| (e.event_id(), e)).collect();
        let mut present = HashSet::new();
        for f in r.findings() {
            let event = f.event_id().and_then(|id| events.get(id).copied());
            let component = f
                .component()
                .or_else(|| event.map(SecurityEvent::component));
            let subject = event.and_then(SecurityEvent::subject);
            let once = event
                .filter(|e| {
                    matches!(
                        e.kind(),
                        EventKind::AutostartAdded | EventKind::ProgramInstalled
                    )
                })
                .map_or("", SecurityEvent::event_id);
            let key = Key(
                format!("{component:?}"),
                f.rule_id().to_owned(),
                rank(f.severity()),
                subject.map_or("", |s| s.name()).to_owned(),
                subject
                    .and_then(|s| s.path())
                    .unwrap_or_default()
                    .to_lowercase(),
                once.to_owned(),
            );
            let at = r.generated_at().to_owned();
            let e = all.entry(key.clone()).or_insert_with(|| Entry {
                component,
                user: event.is_some_and(|e| data_scope(e) == DataScope::User),
                finding: f.clone(),
                event: None,
                first_seen: at.clone(),
                last_seen: at.clone(),
                gone_at: None,
            });
            e.finding = f.clone();
            e.event = event.cloned();
            e.last_seen = at;
            present.insert(key);
        }
        // Пропажу доказывает только полный отчёт: компонент проверен и ничего не урезано. Находку пользователя отчёт
        // чужого сеанса не подтверждает и не опровергает.
        if r.truncated() == Some(true) {
            continue;
        }
        for (key, e) in &mut all {
            let still_gone = e.gone_at.as_ref().is_some_and(|g| *g >= e.last_seen);
            if (own || !e.user)
                && !present.contains(key)
                && !still_gone
                && e.component.is_some_and(|c| proves_gone(&r, c))
            {
                e.gone_at = Some(r.generated_at().to_owned());
            }
        }
    }
    all.into_values().collect()
}

fn at(t: SystemTime) -> String {
    clock::utc(t.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs()))
}

/// История ровно по этим файлам: тот же список — ключ кэша, поэтому в кэше нет отчёта, которого ключ не знает.
fn build(mut files: Files, viewer: &str, now: SystemTime) -> History {
    let limit = Duration::from_secs(RETENTION_DAYS * 86_400);
    files.retain(|(_, m, _)| m.checked_add(limit).is_none_or(|t| t >= now));
    files.sort_by(|a, b| (a.1, &a.0).cmp(&(b.1, &b.0)));
    let (mut unread, mut hidden, mut earliest) = (Vec::new(), false, None);
    let (mut previous, mut clock_changed) = (String::new(), false);
    // ponytail: все отчёты разбираются заново при каждом новом файле (≤ 2160 за срок); станет медленно — кэшировать
    // разбор по файлам.
    let entries = collect(files.iter().filter_map(|(path, modified, _)| {
        let r = read_report(path);
        if r.is_none() {
            unread.push(at(*modified));
        }
        let (r, own) = r.map(|r| (r.for_viewer(viewer), r.owner().is(viewer)))?;
        hidden |= r.other_account_data() == Some(true);
        // Файлы — по времени записи: более раннее время проверки после более позднего значит, что часы переводили.
        clock_changed |= r.generated_at() < previous.as_str();
        r.generated_at().clone_into(&mut previous);
        // Только проверки в сеансе этой учётной записи: её данных в чужих нет (потом всё своё выглядело бы новым), а
        // время чужой проверки ей не сообщаем.
        if own && earliest.is_none() {
            earliest = Some(r.generated_at().to_owned());
        }
        Some((r, own))
    }));
    finish(entries, unread, hidden, earliest, clock_changed)
}

fn finish(
    mut entries: Vec<Entry>,
    mut unread: Vec<String>,
    hidden: bool,
    earliest: Option<String>,
    clock_changed: bool,
) -> History {
    entries.sort_by(|a, b| {
        (
            &b.last_seen,
            rank(b.finding.severity()),
            b.finding.rule_id(),
        )
            .cmp(&(
                &a.last_seen,
                rank(a.finding.severity()),
                a.finding.rule_id(),
            ))
    });
    unread.sort_by(|a, b| b.cmp(a));
    let truncated = entries.len() > MAX_ITEMS || unread.len() > MAX_UNREAD;
    entries.truncate(MAX_ITEMS);
    unread.truncate(MAX_UNREAD);
    let items = entries
        .into_iter()
        .filter_map(|e| {
            HistoryItem::new(e.finding, e.event, e.first_seen, e.last_seen, e.gone_at).ok()
        })
        .collect();
    History::new(
        items,
        unread,
        truncated,
        hidden.then_some(true),
        earliest,
        clock_changed.then_some(true),
    )
    .expect("списки обрезаны по пределам схемы")
}

/// Набор файлов отчётов (путь, время, размер).
type Files = Vec<(PathBuf, SystemTime, u64)>;

/// Сколько `history` ждёт пересборку, прежде чем ответить тем, что есть. Поток IPC один и отвечает на все команды:
/// разбор всего каталога в нём задержал бы остальных и мог выглядеть как захват канала.
const WAIT: Duration = Duration::from_secs(1);

#[derive(Default)]
struct State {
    /// Для кого построена, по каким файлам и сама история.
    cache: Option<(String, Files, History)>,
    building: bool,
}

struct Shared {
    store: ReportStore,
    state: Mutex<State>,
    built: Condvar,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// История для службы: пересобирается в отдельном потоке и только когда меняется набор файлов отчётов.
pub struct Reader(Arc<Shared>);

impl Reader {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self(Arc::new(Shared {
            store: ReportStore::new(dir),
            state: Mutex::default(),
            built: Condvar::new(),
        }))
    }

    /// История, какой её видит учётная запись `viewer` (SID клиента из токена подключения).
    pub fn history(&self, viewer: &str) -> History {
        self.history_within(viewer, WAIT)
    }

    /// Не успели за `wait` — прежняя история (или пустая) с `truncated`: это не «больше ничего нет».
    fn history_within(&self, viewer: &str, wait: Duration) -> History {
        let sh = &self.0;
        // Срок хранения применяется и здесь: даже если проверки давно не сохраняли отчёт.
        let _ = sh.store.prune(SystemTime::now());
        let mut files = sh.store.reports().unwrap_or_default();
        files.sort();
        let mut st = sh.lock();
        let fresh = |st: &State| {
            let c = st.cache.as_ref();
            c.is_some_and(|(who, seen, _)| who == viewer && *seen == files)
        };
        if !fresh(&st) && !st.building {
            st.building = true;
            let (me, seen, who) = (sh.clone(), files.clone(), viewer.to_owned());
            let spawned = thread::Builder::new()
                .name("guardian-history".into())
                .spawn(move || {
                    let parse = seen.clone();
                    let h =
                        catch_unwind(AssertUnwindSafe(|| build(parse, &who, SystemTime::now())));
                    let mut st = me.lock();
                    if let Ok(h) = h {
                        st.cache = Some((who, seen, h));
                    }
                    st.building = false;
                    me.built.notify_all();
                });
            st.building = spawned.is_ok();
        }
        if !fresh(&st) {
            st = sh
                .built
                .wait_timeout_while(st, wait, |s| s.building)
                .unwrap_or_else(PoisonError::into_inner)
                .0;
        }
        let stale = !fresh(&st);
        // Прежнее годится, только если построено для той же учётной записи, и пока все его файлы на месте: удалённое (по запросу или по сроку) не показываем.
        let kept = |seen: &Files| {
            seen.iter()
                .all(|s| files.binary_search_by(|f| f.0.cmp(&s.0)).is_ok())
        };
        let (items, unread, truncated, hidden, earliest, clock) = match &st.cache {
            Some((who, seen, h)) if who == viewer && kept(seen) => (
                h.items().to_vec(),
                h.unread().to_vec(),
                h.truncated(),
                h.other_account_data(),
                h.earliest_report_at().map(str::to_owned),
                h.clock_changed(),
            ),
            _ => Default::default(),
        };
        History::new(items, unread, truncated || stale, hidden, earliest, clock)
            .expect("части проверенной истории")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::owner::{OwnedReport, Owner};
    use guardian_shared_types::{InfectionAssessment, ReportStatus, SchemaVersion};
    use std::fs;

    /// Находки без события — данные пользователя: их видит только владелец отчёта.
    const ME: &str = "S-1-5-21-1-2-3-1001";

    fn save(store: &ReportStore, r: ScanReport) {
        let owner = Owner::new(Some(ME.into()), vec![]);
        store.save_owned(&OwnedReport::new(r, owner)).unwrap();
    }

    fn report(n: u32, at: &str, rules: &[&str], checked: &[Component]) -> ScanReport {
        let findings = rules
            .iter()
            .map(|r| {
                serde_json::from_str(&format!(
                    r#"{{"rule_id":"{r}","severity":"medium","component":"firewall","points":0}}"#
                ))
                .unwrap()
            })
            .collect();
        ScanReport::new(
            SchemaVersion::V20,
            format!("{n:08x}-2222-4222-8222-222222222222"),
            at.into(),
            100,
            ReportStatus::Ok,
            vec![],
            checked.to_vec(),
            vec![],
            vec![],
            findings,
            InfectionAssessment::NotAssessed,
            None,
            None,
            None,
            None,
        )
        .unwrap()
    }

    /// SmartScreen «проверен» не бывает: пропажу доказывает прочитанный HKLM, а сбой чтения — нет.
    #[test]
    fn smartscreen_finding_is_gone_when_machine_settings_were_read() {
        let rep = |n: u32, rules: &[&str], read: bool| {
            let mut v =
                serde_json::to_value(report(n, &format!("2026-12-{n:02}T10:00:00Z"), rules, &[]))
                    .unwrap();
            for f in v["findings"].as_array_mut().unwrap() {
                f["component"] = "smartscreen".into();
            }
            if read {
                v["incomplete_components"] = serde_json::json!(["smartscreen"]);
                v["incomplete_reasons"] = serde_json::json!([
                    { "component": "smartscreen", "reason": "user_profile_unread" }
                ]);
            }
            guardian_shared_types::parse_scan_report(&v.to_string()).unwrap()
        };
        let gone = |reports: Vec<ScanReport>| {
            finish(
                collect(reports.into_iter().map(|r| (r, true))),
                vec![],
                false,
                None,
                false,
            )
            .items()[0]
                .gone_at()
                .map(str::to_owned)
        };
        let off = rep(1, &["SS-001"], true);
        assert_eq!(gone(vec![off.clone(), rep(2, &[], false)]), None);
        assert_eq!(
            gone(vec![off, rep(2, &[], true)]),
            Some("2026-12-02T10:00:00Z".into())
        );
    }

    #[test]
    fn repeats_merge_and_disappearance_needs_a_checked_component() {
        let day = |d: u32| format!("2026-12-{d:02}T10:00:00Z");
        let fw = [Component::Firewall];
        let seen = |reports: Vec<ScanReport>| {
            let h = finish(
                collect(reports.into_iter().map(|r| (r, true))),
                vec![],
                false,
                None,
                false,
            );
            let i = &h.items()[0];
            assert_eq!(h.items().len(), 1);
            (
                i.first_seen().to_owned(),
                i.last_seen().to_owned(),
                i.gone_at().map(str::to_owned),
            )
        };
        let base = vec![
            report(1, &day(1), &["FW-001"], &fw),
            report(2, &day(2), &["FW-001"], &fw),
            // Брандмауэр не проверен — это не «пропало».
            report(3, &day(3), &[], &[]),
        ];
        assert_eq!(seen(base.clone()), (day(1), day(2), None));
        let mut gone = base;
        gone.push(report(4, &day(4), &[], &fw));
        gone.push(report(5, &day(5), &[], &fw));
        assert_eq!(seen(gone.clone()), (day(1), day(2), Some(day(4))));
        // Вернулась: время пропажи остаётся (по нему снимается отметка «это нормально»).
        gone.push(report(6, &day(6), &["FW-001"], &fw));
        assert_eq!(seen(gone), (day(1), day(6), Some(day(4))));
    }

    #[test]
    fn unreadable_file_is_listed_old_one_is_removed() {
        let d = std::env::temp_dir().join(format!("guardian-history-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let d = crate::journal::tests::exact(d);
        let store = ReportStore::new(&d);
        save(&store, report(1, "2026-12-01T10:00:00Z", &["FW-001"], &[]));
        fs::write(
            d.join("report-00000002-2222-4222-8222-222222222222.json"),
            "{",
        )
        .unwrap();
        let old = d.join("report-00000003-2222-4222-8222-222222222222.json");
        fs::write(&old, "{").unwrap();
        let day = Duration::from_secs(86_400);
        fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(SystemTime::now() - day * (RETENTION_DAYS as u32 + 1))
            .unwrap();
        let reader = Reader::new(&d);
        let h = reader.history(ME);
        assert_eq!((h.items().len(), h.unread().len()), (1, 1));
        assert_eq!(h.earliest_report_at(), Some("2026-12-01T10:00:00Z"));
        assert!(!old.exists());
        store.clear().unwrap();
        // Даже без пересборки удалённое не отдаётся из кэша.
        assert_eq!(reader.history_within(ME, Duration::ZERO).items().len(), 0);
        assert_eq!(reader.history(ME).items().len(), 0);
        // Пересборка не успела — прежнее (здесь пустое) помечено неполным.
        save(&store, report(4, "2026-12-02T10:00:00Z", &["FW-001"], &[]));
        let early = reader.history_within(ME, Duration::ZERO);
        assert!(early.truncated() || early.items().len() == 1);
        fs::remove_dir_all(d).unwrap();
    }

    /// Точка сравнения — первая проверка в сеансе самой учётной записи: о проверках другой она не узнаёт, и найденное в
    /// чужом сеансе раньше точкой сравнения для неё не становится.
    #[test]
    fn earliest_report_is_the_first_own_one() {
        const OTHER: &str = "S-1-5-21-1-2-3-1002";
        let d = std::env::temp_dir().join(format!("guardian-earliest-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let store = ReportStore::new(&d);
        let day = |n: u32| format!("2026-12-{n:02}T10:00:00Z");
        let fw = [Component::Firewall];
        for (n, sid, rules) in [
            (1, None, &[][..]),
            (2, Some(OTHER), &[]),
            (3, Some(ME), &[]),
            (4, Some(OTHER), &[]),
            (5, Some(ME), &["FW-001"]),
        ] {
            let owner = Owner::new(sid.map(str::to_owned), vec![]);
            let r = OwnedReport::new(report(n, &day(n), rules, &fw), owner);
            store.save_owned(&r).unwrap();
        }
        let of = |viewer: &str| build(store.reports().unwrap(), viewer, SystemTime::now());
        let mine = of(ME);
        assert_eq!(mine.earliest_report_at(), Some(&*day(3)));
        // Появилось после чистой первой проверки — позже точки сравнения.
        assert_eq!(mine.items()[0].first_seen(), day(5));
        assert_eq!(of(OTHER).earliest_report_at(), Some(&*day(2)));
        assert_eq!(of("").earliest_report_at(), None);
        assert_eq!(mine.clock_changed(), None);
        // Часы перевели назад: следующий файл записан позже, а время проверки в нём раньше.
        save(&store, report(6, &day(4), &[], &fw));
        assert_eq!(of(ME).clock_changed(), Some(true));
        fs::remove_dir_all(d).unwrap();
    }

    /// Отчёт, сохранённый после снимка списка файлов, в историю этого снимка не попадает — и после удаления не
    /// всплывёт из кэша, ключ которого о нём не знает.
    #[test]
    fn build_reads_only_the_snapshot() {
        let d = std::env::temp_dir().join(format!("guardian-snapshot-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        let store = ReportStore::new(&d);
        save(&store, report(1, "2026-12-01T10:00:00Z", &["FW-001"], &[]));
        let snapshot = store.reports().unwrap();
        save(&store, report(2, "2026-12-02T10:00:00Z", &["WU-001"], &[]));
        let h = build(snapshot, ME, SystemTime::now());
        let rules: Vec<_> = h.items().iter().map(|i| i.finding().rule_id()).collect();
        assert_eq!(rules, ["FW-001"]);
        fs::remove_dir_all(d).unwrap();
    }
}
