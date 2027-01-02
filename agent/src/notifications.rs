//! Какие уведомления выключены (T-0196, УГ-11): своя настройка у каждой учётной записи. Хранит служба, в каталоге
//! отчётов (`notifications.json`): у пользователя записи туда нет. Учётная запись — SID из токена подключения.
//!
//! Порядок изменения один: запись в журнал ([`journal::append`]) на диске, и только потом новое состояние. Не
//! записалось — не изменено, клиент получает отказ. Это обнаружение, а не предотвращение: процесс того же пользователя
//! может попросить службу о том же, но след останется.
//!
//! Файла нет, он повреждён или не читается — включено всё.
// data-inventory: DI-012, DI-013 (docs/DATA_INVENTORY.md)

use crate::owner::is_user_sid;
use crate::{baseline, clock, journal};
use guardian_shared_types::{
    ActionOutcome, ActionRecord, ActionTarget, IpcError, NotificationCategory, NotificationChange,
    NotificationChoice, NotificationOff, RecordedAction,
};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Имя файла в каталоге отчётов; его знают `install-service.ps1` и `uninstall-service.ps1`.
pub const FILE_NAME: &str = "notifications.json";

/// Не больше стольких выключений за [`WINDOW`] у одной учётной записи: иначе повторами можно вытеснить из журнала
/// прежние записи. Включение не ограничено: `journal::Reader` жертвует им первым, а выключений за час меньше, чем
/// записей об уведомлениях в ответе (`MAX_LOG / 2`).
pub const MAX_OFF: usize = 5;
pub const WINDOW: Duration = Duration::from_secs(60 * 60);

const ALL: [NotificationCategory; 6] = [
    NotificationCategory::Defender,
    NotificationCategory::Firewall,
    NotificationCategory::Smartscreen,
    NotificationCategory::WindowsUpdate,
    NotificationCategory::Autostart,
    NotificationCategory::Programs,
];

/// SID → что выключено. SID остаётся в этом файле: ни в журнал, ни в ответ он не попадает.
type State = BTreeMap<String, Vec<NotificationOff>>;

pub struct Notifications {
    file: PathBuf,
    logs: PathBuf,
    /// Недавние выключения. ponytail: в памяти — перезапуск службы (его делает только администратор) счёт обнуляет.
    recent: Mutex<Vec<(String, Instant)>>,
}

/// Категории, о которых просят, и объект записи журнала.
fn scope(choice: NotificationChoice) -> (Vec<NotificationCategory>, ActionTarget) {
    use NotificationCategory as C;
    use NotificationChoice as N;
    let (category, target) = match choice {
        N::All => return (ALL.to_vec(), ActionTarget::NotifyAll),
        N::Defender => (C::Defender, ActionTarget::NotifyDefender),
        N::Firewall => (C::Firewall, ActionTarget::NotifyFirewall),
        N::Smartscreen => (C::Smartscreen, ActionTarget::NotifySmartscreen),
        N::WindowsUpdate => (C::WindowsUpdate, ActionTarget::NotifyWindowsUpdate),
        N::Autostart => (C::Autostart, ActionTarget::NotifyAutostart),
        N::Programs => (C::Programs, ActionTarget::NotifyPrograms),
    };
    (vec![category], target)
}

impl Notifications {
    pub fn new(reports: impl Into<PathBuf>, logs: impl Into<PathBuf>) -> Self {
        Self {
            file: reports.into().join(FILE_NAME),
            logs: logs.into(),
            recent: Mutex::default(),
        }
    }

    fn load(&self) -> State {
        baseline::read(&self.file)
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    /// Что выключено у учётной записи; не учётная запись пользователя — ничего.
    pub fn off(&self, sid: &str) -> Vec<NotificationOff> {
        let state = self.load();
        let Some(off) = state.get(sid).filter(|_| is_user_sid(sid)) else {
            return Vec::new();
        };
        // По перечню, а не по файлу: повторы в нём не дадут ответ длиннее предела схемы.
        ALL.iter()
            .filter_map(|c| off.iter().find(|o| o.category() == *c).cloned())
            .collect()
    }

    /// Выключить или включить. Уже так — записи нет. `at` — время записи журнала, оно же дата в окне.
    pub fn set(
        &self,
        sid: &str,
        change: &NotificationChange,
        at: &str,
        now: Instant,
    ) -> Result<Vec<NotificationOff>, IpcError> {
        if !is_user_sid(sid) {
            return Err(IpcError::NotSaved);
        }
        // Один замок на всё изменение: два запроса сразу не затрут друг друга.
        let mut recent = self.recent.lock().unwrap_or_else(PoisonError::into_inner);
        let before = self.off(sid);
        let (asked, target) = scope(change.category());
        let mut after: Vec<NotificationOff> = before
            .iter()
            .filter(|o| !change.enabled() || !asked.contains(&o.category()))
            .cloned()
            .collect();
        if !change.enabled() {
            for c in asked {
                if !before.iter().any(|o| o.category() == c) {
                    let off = NotificationOff::new(c, at.to_owned());
                    after.push(off.map_err(|_| IpcError::NotSaved)?);
                }
            }
        }
        if after == before {
            return Ok(before);
        }
        recent.retain(|(_, t)| now.saturating_duration_since(*t) < WINDOW);
        if !change.enabled() && recent.iter().filter(|(s, _)| s == sid).count() >= MAX_OFF {
            return Err(IpcError::TooOften);
        }
        let action = if change.enabled() {
            RecordedAction::NotificationsOn
        } else {
            RecordedAction::NotificationsOff
        };
        let note = |outcome| {
            ActionRecord::new(action, target, at.to_owned(), outcome)
                .is_ok_and(|r| journal::append(&self.logs, &r).is_ok())
        };
        if !note(ActionOutcome::Done) {
            return Err(IpcError::NotSaved);
        }
        if !change.enabled() {
            recent.push((sid.to_owned(), now));
        }
        let mut state = self.load();
        if after.is_empty() {
            state.remove(sid);
        } else {
            state.insert(sid.to_owned(), after);
        }
        if baseline::save(&self.file, &state).is_err() {
            note(ActionOutcome::NotEffective);
            return Err(IpcError::NotSaved);
        }
        Ok(self.off(sid))
    }

    /// [`Notifications::set`] по часам системы.
    pub fn set_now(
        &self,
        sid: &str,
        change: &NotificationChange,
    ) -> Result<Vec<NotificationOff>, IpcError> {
        self.set(sid, change, &clock::now(), Instant::now())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_ipc::{ActionJournal, MAX_LOG};
    use std::fs;
    use std::path::Path;

    const A: &str = "S-1-5-21-1-2-3-1001";
    const B: &str = "S-1-5-21-1-2-3-1002";
    const AT: &str = "2027-01-02T10:00:00Z";
    const LATER: &str = "2027-01-02T11:00:00Z";

    struct Dir(PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let d = std::env::temp_dir().join(format!(
                "guardian-notifications-{name}-{}",
                std::process::id()
            ));
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(d.join("reports")).unwrap();
            fs::create_dir_all(d.join("logs")).unwrap();
            Self(d)
        }
        fn reports(&self) -> PathBuf {
            self.0.join("reports")
        }
        fn logs(&self) -> PathBuf {
            self.0.join("logs")
        }
        fn store(&self) -> Notifications {
            Notifications::new(self.reports(), self.logs())
        }
        fn log(&self) -> Vec<String> {
            log(&self.logs())
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn log(logs: &Path) -> Vec<String> {
        journal::Reader(logs.to_owned())
            .log()
            .iter()
            .filter_map(journal::line)
            .collect()
    }

    fn change(category: NotificationChoice, enabled: bool) -> NotificationChange {
        NotificationChange::new(category, enabled).unwrap()
    }
    fn off(category: NotificationChoice) -> NotificationChange {
        change(category, false)
    }
    fn on(category: NotificationChoice) -> NotificationChange {
        change(category, true)
    }
    fn names(v: &[NotificationOff]) -> Vec<(NotificationCategory, &str)> {
        v.iter().map(|o| (o.category(), o.since())).collect()
    }

    #[test]
    fn each_change_leaves_exactly_one_record_without_the_account() {
        let d = Dir::new("records");
        let (s, t) = (d.store(), Instant::now());
        assert!(s.off(A).is_empty() && d.log().is_empty());

        let got = s.set(A, &off(NotificationChoice::Defender), AT, t).unwrap();
        assert_eq!(names(&got), [(NotificationCategory::Defender, AT)]);
        // Повтор ничего не меняет, и записи о нём нет.
        let got = s
            .set(A, &off(NotificationChoice::Defender), LATER, t)
            .unwrap();
        assert_eq!(names(&got), [(NotificationCategory::Defender, AT)]);
        assert_eq!(d.log().len(), 1);

        // «Всё»: у уже выключенной категории дата прежняя.
        let got = s.set(A, &off(NotificationChoice::All), LATER, t).unwrap();
        assert_eq!(got.len(), ALL.len());
        for o in &got {
            let first = o.category() == NotificationCategory::Defender;
            assert_eq!(o.since(), if first { AT } else { LATER });
        }
        let got = s
            .set(A, &on(NotificationChoice::Firewall), LATER, t)
            .unwrap();
        assert_eq!(got.len(), ALL.len() - 1);
        assert!(s
            .set(A, &on(NotificationChoice::All), LATER, t)
            .unwrap()
            .is_empty());

        assert_eq!(
            d.log(),
            [
                format!("{AT} notifications_off notify_defender done"),
                format!("{LATER} notifications_off notify_all done"),
                format!("{LATER} notifications_on notify_firewall done"),
                format!("{LATER} notifications_on notify_all done"),
            ]
        );
        let text = fs::read_to_string(d.logs().join(journal::NOTIFICATIONS)).unwrap();
        assert!(!text.contains("S-1-"));
    }

    #[test]
    fn nothing_changes_when_the_record_is_not_written() {
        let d = Dir::new("no-log");
        let (s, t) = (d.store(), Instant::now());
        s.set(A, &off(NotificationChoice::Programs), AT, t).unwrap();
        let before = fs::read(d.reports().join(FILE_NAME)).unwrap();
        // Каталога журнала нет; затем на месте журнала — каталог.
        fs::remove_dir_all(d.logs()).unwrap();
        for broken in [false, true] {
            if broken {
                fs::create_dir_all(d.logs().join(journal::NOTIFICATIONS)).unwrap();
            }
            for c in [off(NotificationChoice::All), on(NotificationChoice::All)] {
                assert_eq!(s.set(A, &c, LATER, t), Err(IpcError::NotSaved));
                assert_eq!(fs::read(d.reports().join(FILE_NAME)).unwrap(), before);
                assert_eq!(names(&s.off(A)), [(NotificationCategory::Programs, AT)]);
            }
        }
    }

    /// Запись уже на диске, когда состояние ещё прежнее: сбой сохранения виден второй записью.
    #[test]
    fn record_comes_before_the_change() {
        let d = Dir::new("order");
        // Сохранить нельзя: на месте файла — непустой каталог.
        fs::create_dir_all(d.reports().join(FILE_NAME).join("x")).unwrap();
        let s = d.store();
        assert_eq!(
            s.set(A, &off(NotificationChoice::All), AT, Instant::now()),
            Err(IpcError::NotSaved)
        );
        assert!(s.off(A).is_empty());
        assert_eq!(
            d.log(),
            [
                format!("{AT} notifications_off notify_all done"),
                format!("{AT} notifications_off notify_all not_effective"),
            ]
        );
    }

    #[test]
    fn accounts_do_not_see_or_change_each_other() {
        let d = Dir::new("accounts");
        let (s, t) = (d.store(), Instant::now());
        s.set(A, &off(NotificationChoice::All), AT, t).unwrap();
        assert!(s.off(B).is_empty());
        s.set(B, &off(NotificationChoice::Firewall), LATER, t)
            .unwrap();
        s.set(B, &on(NotificationChoice::All), LATER, t).unwrap();
        assert_eq!(s.off(A).len(), ALL.len());
        assert!(s.off(B).is_empty());
        // Не учётная запись пользователя: читает «всё включено», менять не может.
        for sid in ["", "S-1-5-18", "S-1-5-19", "S-1-5-21-", "Ivan"] {
            assert!(s.off(sid).is_empty(), "{sid}");
            assert_eq!(
                s.set(sid, &off(NotificationChoice::All), AT, t),
                Err(IpcError::NotSaved),
                "{sid}"
            );
        }
    }

    #[test]
    fn setting_survives_a_restart_and_a_damaged_file_means_on() {
        let d = Dir::new("restart");
        let t = Instant::now();
        d.store()
            .set(A, &off(NotificationChoice::Defender), AT, t)
            .unwrap();
        assert_eq!(
            names(&d.store().off(A)),
            [(NotificationCategory::Defender, AT)]
        );
        let file = d.reports().join(FILE_NAME);
        let entry = format!(r#"{{"category":"defender","since":"{AT}"}}"#);
        for bad in [
            String::new(),
            "{".into(),
            format!(r#"{{"{A}":["defender"]}}"#),
            format!(r#"{{"{A}":[{{"category":"network","since":"{AT}"}}]}}"#),
            format!(r#"{{"{A}":[{{"category":"defender","since":"вчера"}}]}}"#),
        ] {
            fs::write(&file, &bad).unwrap();
            assert!(d.store().off(A).is_empty(), "{bad}");
        }
        // Повторы в файле не делают ответ длиннее предела схемы.
        fs::write(
            &file,
            format!(r#"{{"{A}":[{}]}}"#, [entry.as_str(); 9].join(",")),
        )
        .unwrap();
        assert_eq!(d.store().off(A).len(), 1);
        fs::remove_file(&file).unwrap();
        assert!(d.store().off(A).is_empty());
    }

    #[test]
    fn frequent_switching_off_is_refused_and_switching_on_is_not() {
        let d = Dir::new("rate");
        let (s, t) = (d.store(), Instant::now());
        for _ in 0..MAX_OFF {
            s.set(A, &off(NotificationChoice::All), AT, t).unwrap();
            s.set(A, &on(NotificationChoice::All), AT, t).unwrap();
        }
        let before = d.log();
        assert_eq!(
            s.set(A, &off(NotificationChoice::All), AT, t),
            Err(IpcError::TooOften)
        );
        assert!(s.off(A).is_empty());
        assert_eq!(d.log(), before);
        // Предел свой у каждой учётной записи и проходит со временем.
        s.set(B, &off(NotificationChoice::All), AT, t).unwrap();
        s.set(A, &off(NotificationChoice::All), AT, t + WINDOW)
            .unwrap();
    }

    /// Включения по одной категории и новые выключения до предела не прячут прежнее «выключено всё».
    #[test]
    fn toggling_does_not_push_an_earlier_switch_off_out_of_the_answer() {
        use NotificationChoice::*;
        let d = Dir::new("evict");
        let (s, t) = (d.store(), Instant::now());
        s.set(A, &off(All), AT, t).unwrap();
        let mut offs = 1;
        loop {
            for c in [
                Defender,
                Firewall,
                Smartscreen,
                WindowsUpdate,
                Autostart,
                Programs,
            ] {
                s.set(A, &on(c), LATER, t).unwrap();
            }
            if s.set(A, &off(All), LATER, t).is_err() {
                break;
            }
            offs += 1;
        }
        assert_eq!(offs, MAX_OFF);
        let log = d.log();
        assert_eq!(log.len(), MAX_LOG / 2);
        let first = format!("{AT} notifications_off notify_all done");
        assert_eq!(log[0], first);
        let seen = log.iter().filter(|l| l.contains("notifications_off"));
        assert_eq!(seen.count(), MAX_OFF);
        // Последняя запись видна: сейчас включено.
        assert!(log.last().unwrap().contains("notifications_on"));
    }

    /// Записи об уведомлениях не вытесняют из ответа записи помощника, и наоборот.
    #[test]
    fn both_journals_are_shown_in_order_of_time() {
        let d = Dir::new("merge");
        let (s, t) = (d.store(), Instant::now());
        for i in 0..MAX_LOG {
            let r = ActionRecord::new(
                RecordedAction::EnableFirewall,
                ActionTarget::FirewallPublic,
                format!("2027-01-02T09:00:{i:02}Z"),
                ActionOutcome::Done,
            );
            journal::open(&d.logs())
                .unwrap()
                .write(&r.unwrap())
                .unwrap();
        }
        s.set(A, &off(NotificationChoice::All), "2027-01-02T09:00:05Z", t)
            .unwrap();
        let log = d.log();
        assert_eq!(log.len(), MAX_LOG);
        assert!(log.is_sorted());
        assert_eq!(log.iter().filter(|l| l.contains("notify_all")).count(), 1);
        for _ in 0..MAX_LOG {
            s.set(A, &on(NotificationChoice::All), LATER, t).unwrap();
            if s.set(A, &off(NotificationChoice::All), LATER, t).is_err() {
                break;
            }
        }
        let fixes = d
            .log()
            .iter()
            .filter(|l| l.contains("enable_firewall"))
            .count();
        assert_eq!(fixes, MAX_LOG / 2);
    }

    /// «Удалить историю» не трогает ни записи об уведомлениях, ни саму настройку.
    #[test]
    fn clearing_history_keeps_the_records_and_the_setting() {
        let d = Dir::new("clear");
        let s = d.store();
        s.set(A, &off(NotificationChoice::All), AT, Instant::now())
            .unwrap();
        fs::write(
            d.reports()
                .join("report-22222222-2222-4222-8222-222222222222.json"),
            "{}",
        )
        .unwrap();
        let reports = journal::tests::exact(d.reports());
        crate::actions::run_clear(Some(&d.logs()), &reports, std::time::SystemTime::now());
        assert!(!crate::report_store::has_reports(&d.reports()));
        assert!(d
            .log()
            .contains(&format!("{AT} notifications_off notify_all done")));
        assert_eq!(s.off(A).len(), ALL.len());
    }

    /// Свой файл журнала: записи об уведомлениях не мешают помощнику (ограничение частоты — по времени его журнала).
    #[test]
    fn notification_records_do_not_delay_the_helper() {
        let d = Dir::new("helper");
        d.store()
            .set(A, &off(NotificationChoice::All), AT, Instant::now())
            .unwrap();
        assert!(!journal::recent(&d.logs(), std::time::SystemTime::now()));
    }
}
