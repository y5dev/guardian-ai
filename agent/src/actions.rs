//! Исполнитель безопасных исправлений (T-0033, F005) — единственное место службы, которое меняет систему.
//!
//! Закрытый перечень вшит в сборку: вход — только [`ActionId`] (перечисление схемы), выполнимые действия — ветки
//! `match` в [`Executor::apply`]; новый `ActionId` не скомпилируется, пока здесь не решат, выполнять ли его. v1
//! выполняет одно действие — `enable_firewall`, и оно только усиливает защиту: включает выключенный профиль
//! брандмауэра Windows. Ослабляющих действий, удаления файлов, остановки процессов и правки чужих программ нет.
//!
//! Вызывающий по IPC — возможно вредонос под тем же пользователем (УГ-01, УГ-03). Поэтому параметров нет: объект
//! действия исполнитель берёт из **своего** последнего отчёта (находки, для правил которых движок рекомендует это
//! действие, и наша метка профиля в их событиях), а не из запроса, UI или ответа модели. Подделанное согласие
//! ведёт самое большее к включению профиля, который служба сама видела выключенным. Отката «по кнопке» нет: он
//! ослабил бы защиту, а такое подтверждается вне WebView (УГ-03) — механизма для этого пока нет.
//!
//! Шаги каждого действия: состояние до (свежее, а не из отчёта) → выполнение (права проверяет сама система: отказ
//! в доступе — `no_permission`, ничего не изменено) → проверка результата тем же чтением, что у проверки → откат к
//! запомненному прежнему значению, если изменение не подтвердилось. Без сети, без процессов и командных строк:
//! только COM-интерфейс брандмауэра `INetFwPolicy2` и WMI-чтение `firewall::collect`.
//!
//! Журнал действий (DI-012) — в памяти службы, с её запуска, не больше [`MAX_JOURNAL`] записей: действие из
//! перечня, наш объект (профиль), время, итог. Путей, имён и текста модели в нём нет (только перечисления схемы).
//! ponytail: журнал не переживает перезапуск службы; постоянное хранилище — отдельным каталогом с ACL службы в
//! установщике (install-service.ps1, Package.wxs), когда появится откат из записи.

// data-inventory: DI-012 (docs/DATA_INVENTORY.md)

use crate::firewall::Profile;
use guardian_ipc::ActionBackend;
use guardian_rules_engine::Engine;
use guardian_shared_types::{
    ActionId, ActionOutcome, ActionRecord, ActionTarget, Component, ScanReport,
};
use std::sync::{Arc, Mutex, PoisonError};

/// Сколько записей журнала держит служба (старые вытесняются).
pub const MAX_JOURNAL: usize = 100;

/// Сбой системного вызова — без текста ошибки ОС (он недоверенный и может содержать лишнее).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysError {
    AccessDenied,
    Failed,
}

/// Системные вызовы брандмауэра, нужные исполнителю. В службе — [`WinFirewall`], в тестах — подмена.
pub trait Firewall: Sync {
    /// Действующее состояние профиля (с групповой политикой) — то же чтение, что у проверки. `Ok(None)` — неизвестно.
    fn effective(&self, p: Profile) -> Result<Option<bool>, SysError>;
    /// Локальная настройка профиля — то, что меняет исполнитель.
    fn local(&self, p: Profile) -> Result<bool, SysError>;
    fn set_local(&self, p: Profile, on: bool) -> Result<(), SysError>;
}

type Latest = dyn Fn() -> Option<Arc<ScanReport>> + Send + Sync;
type Note = dyn Fn(&'static str) + Send + Sync;

pub struct Executor<F> {
    fw: F,
    engine: Engine,
    latest: Box<Latest>,
    now: fn() -> String,
    note: Box<Note>,
    journal: Mutex<Vec<ActionRecord>>,
}

impl<F: Firewall> Executor<F> {
    /// `latest` — последний отчёт службы (`LiveReport::latest`); `note` — фиксированная строка в журнал службы на
    /// каждый итог (без данных).
    pub fn new(fw: F, latest: Box<Latest>, now: fn() -> String, note: Box<Note>) -> Self {
        Self {
            fw,
            engine: Engine::builtin(),
            latest,
            now,
            note,
            journal: Mutex::new(Vec::new()),
        }
    }

    fn enable_firewall(&self) -> ActionOutcome {
        let Some(report) = (self.latest)() else {
            return ActionOutcome::NotApplicable;
        };
        let mut worst: Option<ActionOutcome> = None;
        for p in firewall_targets(&report, &self.engine) {
            let o = self.enable_profile(p);
            // В журнал — то, что могло изменить систему; отказы без изменений видны в ответе и в журнале службы.
            if matches!(
                o,
                ActionOutcome::Done | ActionOutcome::RolledBack | ActionOutcome::Unverified
            ) {
                self.record(ActionId::EnableFirewall, target(p), o);
            }
            worst = Some(worst.map_or(o, |w| if rank(o) > rank(w) { o } else { w }));
        }
        worst.unwrap_or(ActionOutcome::NotApplicable)
    }

    fn enable_profile(&self, p: Profile) -> ActionOutcome {
        use ActionOutcome::*;
        let fail = |e| match e {
            SysError::AccessDenied => NoPermission,
            SysError::Failed => Failed,
        };
        // Состояние до — свежее: отчёт мог устареть.
        match self.fw.effective(p) {
            Ok(Some(true)) => return AlreadyDone,
            Ok(Some(false)) => {}
            Ok(None) => return Failed,
            Err(e) => return fail(e),
        }
        let before = match self.fw.local(p) {
            Ok(b) => b,
            Err(e) => return fail(e),
        };
        // Локально включён, а действует «выключен» — значение задаёт групповая политика: с ней не спорим.
        if before {
            return ManagedByPolicy;
        }
        if let Err(e) = self.fw.set_local(p, true) {
            return fail(e);
        }
        match self.fw.effective(p) {
            Ok(Some(true)) => Done,
            // Изменение не подействовало (политика, сторонняя программа): возвращаем прежнее значение.
            Ok(Some(false)) => match self.fw.set_local(p, before) {
                Ok(()) => RolledBack,
                Err(_) => Failed,
            },
            // Проверить не удалось — не откатываем: действие только усиливает защиту, откат ослабил бы её вслепую.
            Ok(None) | Err(_) => Unverified,
        }
    }

    fn record(&self, action: ActionId, target: ActionTarget, outcome: ActionOutcome) {
        let Ok(rec) = ActionRecord::new(action, target, (self.now)(), outcome) else {
            (self.note)("action: journal record rejected");
            return;
        };
        let mut j = self.journal.lock().unwrap_or_else(PoisonError::into_inner);
        j.push(rec);
        let extra = j.len().saturating_sub(MAX_JOURNAL);
        j.drain(..extra);
    }
}

impl<F: Firewall> ActionBackend for Executor<F> {
    fn apply(&self, action: ActionId) -> ActionOutcome {
        let o = match action {
            ActionId::EnableFirewall => self.enable_firewall(),
            // Рекомендовать можно, выполнять в этой сборке — нет.
            ActionId::EnableDefenderRealtime | ActionId::UpdateDefenderSignatures => {
                ActionOutcome::NotSupported
            }
        };
        (self.note)(note(o));
        o
    }

    fn log(&self) -> Vec<ActionRecord> {
        self.journal
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
}

/// Профили, которые служба сама видела выключенными: события находок, для правил которых движок рекомендует
/// `enable_firewall`. Объект — наша метка профиля в событии брандмауэра, а не строка от клиента.
pub fn firewall_targets(r: &ScanReport, engine: &Engine) -> Vec<Profile> {
    let mut out = Vec::new();
    for f in r.findings() {
        if engine.action(f.rule_id()) != Some(ActionId::EnableFirewall) {
            continue;
        }
        let event = f
            .event_id()
            .and_then(|id| r.events().iter().find(|e| e.event_id() == id))
            .filter(|e| e.component() == Component::Firewall);
        if let Some(p) = event
            .and_then(|e| e.subject())
            .and_then(|s| Profile::parse(s.name()))
        {
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn target(p: Profile) -> ActionTarget {
    match p {
        Profile::Domain => ActionTarget::FirewallDomain,
        Profile::Private => ActionTarget::FirewallPrivate,
        Profile::Public => ActionTarget::FirewallPublic,
    }
}

/// Итог нескольких профилей — самый тревожный.
fn rank(o: ActionOutcome) -> u8 {
    match o {
        ActionOutcome::NotApplicable | ActionOutcome::NotSupported => 0,
        ActionOutcome::AlreadyDone => 1,
        ActionOutcome::Done => 2,
        ActionOutcome::Unverified => 3,
        ActionOutcome::RolledBack => 4,
        ActionOutcome::ManagedByPolicy => 5,
        ActionOutcome::NoPermission => 6,
        ActionOutcome::Failed => 7,
    }
}

fn note(o: ActionOutcome) -> &'static str {
    match o {
        ActionOutcome::Done => "action: done",
        ActionOutcome::AlreadyDone => "action: already done",
        ActionOutcome::NotApplicable => "action: not applicable",
        ActionOutcome::NotSupported => "action: not supported",
        ActionOutcome::ManagedByPolicy => "action: managed by policy",
        ActionOutcome::NoPermission => "action: no permission",
        ActionOutcome::Failed => "action: failed",
        ActionOutcome::RolledBack => "action: rolled back",
        ActionOutcome::Unverified => "action: unverified",
    }
}

#[cfg(windows)]
pub use win::WinFirewall;

#[cfg(windows)]
mod win {
    use super::*;
    use crate::com::ComSecurity;
    use crate::firewall::{self, FirewallStatus, Unavailable};
    use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, NetFwPolicy2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC, NET_FW_PROFILE_TYPE2,
    };
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};

    /// E_ACCESSDENIED.
    const ACCESS_DENIED: i32 = 0x8007_0005u32 as i32;

    /// Брандмауэр Windows: изменение — `INetFwPolicy2` (локальная политика), чтение действующего состояния —
    /// `firewall::collect` (то же, что у проверки). Фиксированные вызовы, без командных строк.
    pub struct WinFirewall(&'static ComSecurity);

    impl WinFirewall {
        /// `&ComSecurity` — безопасность COM процесса уже задана (`com::init`).
        pub fn new(com: &'static ComSecurity) -> Self {
            Self(com)
        }
    }

    fn sys(e: windows::core::Error) -> SysError {
        if e.code().0 == ACCESS_DENIED {
            SysError::AccessDenied
        } else {
            SysError::Failed
        }
    }

    fn kind(p: Profile) -> NET_FW_PROFILE_TYPE2 {
        match p {
            Profile::Domain => NET_FW_PROFILE2_DOMAIN,
            Profile::Private => NET_FW_PROFILE2_PRIVATE,
            Profile::Public => NET_FW_PROFILE2_PUBLIC,
        }
    }

    /// Объект создаётся на каждый вызов в потоке вызова (COM-объект между потоками не передаём).
    fn policy() -> Result<INetFwPolicy2, SysError> {
        // SAFETY: активация COM-класса в процессе, где COM уже инициализирован (MTA, `com::init`).
        unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }.map_err(sys)
    }

    impl Firewall for WinFirewall {
        fn effective(&self, p: Profile) -> Result<Option<bool>, SysError> {
            match firewall::collect(self.0) {
                FirewallStatus::Checked(states) => Ok(states
                    .iter()
                    .find(|s| s.profile == p)
                    .and_then(|s| s.enabled)),
                FirewallStatus::Unavailable(Unavailable::AccessDenied) => {
                    Err(SysError::AccessDenied)
                }
                FirewallStatus::Unavailable(Unavailable::Failed) => Err(SysError::Failed),
            }
        }

        fn local(&self, p: Profile) -> Result<bool, SysError> {
            // SAFETY: исходящий вызов COM к живому объекту; аргумент — константа перечисления.
            let v = unsafe { policy()?.get_FirewallEnabled(kind(p)) }.map_err(sys)?;
            Ok(v != VARIANT_FALSE)
        }

        fn set_local(&self, p: Profile, on: bool) -> Result<(), SysError> {
            let v = if on { VARIANT_TRUE } else { VARIANT_FALSE };
            // SAFETY: как выше; значение — VARIANT_TRUE/VARIANT_FALSE.
            unsafe { policy()?.put_FirewallEnabled(kind(p), v) }.map_err(sys)
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// Только чтение настоящей системы (изменений в тестах нет): COM-класс активируется, локальная настройка и
        /// действующее состояние читаются под обычным пользователем, чтение ничего не меняет.
        #[test]
        fn real_reads_answer_without_changing_anything() {
            let fw = WinFirewall::new(crate::com::init().expect("COM"));
            for p in [Profile::Domain, Profile::Private, Profile::Public] {
                let before = fw.local(p).expect("локальная настройка читается");
                let _ = fw.effective(p);
                assert_eq!(fw.local(p), Ok(before));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{classify, RawProfile};
    use guardian_rules_engine::report::{build_report, ReportInput, Weights};
    use std::cell::Cell;

    const NOW: &str = "2026-12-24T10:00:00Z";

    /// Подмена системы: локальная настройка, «политика сверху» (действующее = политика, если она есть) и счётчик
    /// изменений. Реальных изменений системы в тестах нет.
    #[derive(Default)]
    struct Fake {
        local: Mutex<[bool; 3]>,
        forced_off: [bool; 3],
        deny_set: bool,
        deny_read: bool,
        verify_unknown: bool,
        reads: Mutex<u32>,
        sets: Mutex<Vec<(Profile, bool)>>,
    }

    fn i(p: Profile) -> usize {
        match p {
            Profile::Domain => 0,
            Profile::Private => 1,
            Profile::Public => 2,
        }
    }

    impl Firewall for Fake {
        fn effective(&self, p: Profile) -> Result<Option<bool>, SysError> {
            if self.deny_read {
                return Err(SysError::AccessDenied);
            }
            let mut n = self.reads.lock().unwrap();
            *n += 1;
            if self.verify_unknown && *n > 1 {
                return Ok(None);
            }
            Ok(Some(
                !self.forced_off[i(p)] && self.local.lock().unwrap()[i(p)],
            ))
        }
        fn local(&self, p: Profile) -> Result<bool, SysError> {
            Ok(self.local.lock().unwrap()[i(p)])
        }
        fn set_local(&self, p: Profile, on: bool) -> Result<(), SysError> {
            if self.deny_set {
                return Err(SysError::AccessDenied);
            }
            self.sets.lock().unwrap().push((p, on));
            self.local.lock().unwrap()[i(p)] = on;
            Ok(())
        }
    }

    /// Отчёт настоящей сборки (сборщик брандмауэра → движок правил) по сырым профилям: 0 — выключен, 1 — включён.
    fn report(domain: u32, private: u32, public: u32) -> Arc<ScanReport> {
        let row = |name: &str, enabled| RawProfile {
            name: name.into(),
            enabled: Some(enabled),
            default_inbound: Some(4),
        };
        let n = Cell::new(0u32);
        let events = classify(&[
            row("Domain", domain),
            row("Private", private),
            row("Public", public),
        ])
        .to_events(NOW, || {
            n.set(n.get() + 1);
            format!("11111111-1111-4111-8111-{:012}", n.get())
        })
        .unwrap();
        Arc::new(
            build_report(
                &Engine::builtin(),
                &Weights::builtin(),
                ReportInput {
                    report_id: "22222222-2222-4222-8222-222222222222".into(),
                    generated_at: NOW.into(),
                    events,
                    checked: vec![Component::Firewall],
                    incomplete: vec![],
                },
            )
            .unwrap(),
        )
    }

    fn exec(fw: Fake, r: Option<Arc<ScanReport>>) -> Executor<Fake> {
        Executor::new(
            fw,
            Box::new(move || r.clone()),
            || NOW.into(),
            Box::new(|_| {}),
        )
    }

    /// Система, где все профили выключены локально.
    fn all_off() -> Fake {
        Fake::default()
    }

    #[test]
    fn actions_outside_executor_list_are_not_supported_and_touch_nothing() {
        let e = exec(all_off(), Some(report(0, 0, 0)));
        for a in [
            ActionId::EnableDefenderRealtime,
            ActionId::UpdateDefenderSignatures,
        ] {
            assert_eq!(e.apply(a), ActionOutcome::NotSupported);
        }
        assert!(e.fw.sets.lock().unwrap().is_empty());
        assert_eq!(*e.fw.reads.lock().unwrap(), 0);
        assert!(e.log().is_empty());
    }

    #[test]
    fn without_report_or_matching_finding_nothing_is_changed() {
        let e = exec(all_off(), None);
        assert_eq!(
            e.apply(ActionId::EnableFirewall),
            ActionOutcome::NotApplicable
        );
        // Публичный включён: FW-001 нет; частный выключен — FW-002 без рекомендуемого действия.
        let e2 = exec(all_off(), Some(report(1, 0, 1)));
        assert_eq!(
            e2.apply(ActionId::EnableFirewall),
            ActionOutcome::NotApplicable
        );
        assert!(e.fw.sets.lock().unwrap().is_empty() && e2.fw.sets.lock().unwrap().is_empty());
    }

    #[test]
    fn target_comes_from_the_report_not_from_the_caller() {
        // В системе выключены все три профиля, но отчёт рекомендует действие только для публичного (FW-001):
        // исполнитель трогает только его, что бы ни просили.
        let e = exec(all_off(), Some(report(0, 0, 0)));
        assert_eq!(
            firewall_targets(&report(0, 0, 0), &e.engine),
            vec![Profile::Public]
        );
        assert_eq!(e.apply(ActionId::EnableFirewall), ActionOutcome::Done);
        assert_eq!(*e.fw.sets.lock().unwrap(), vec![(Profile::Public, true)]);
        assert_eq!(*e.fw.local.lock().unwrap(), [false, false, true]);
        let log = e.log();
        assert_eq!(log.len(), 1);
        assert_eq!(
            (
                log[0].action_id(),
                log[0].target(),
                log[0].outcome(),
                log[0].at()
            ),
            (
                ActionId::EnableFirewall,
                ActionTarget::FirewallPublic,
                ActionOutcome::Done,
                NOW
            )
        );
        // Повтор (тот же устаревший отчёт): уже включён — без изменений и без новой записи.
        assert_eq!(
            e.apply(ActionId::EnableFirewall),
            ActionOutcome::AlreadyDone
        );
        assert_eq!(e.fw.sets.lock().unwrap().len(), 1);
        assert_eq!(e.log().len(), 1);
    }

    #[test]
    fn no_permission_changes_nothing_and_is_not_journaled() {
        let fw = Fake {
            deny_set: true,
            ..Fake::default()
        };
        let e = exec(fw, Some(report(1, 1, 0)));
        assert_eq!(
            e.apply(ActionId::EnableFirewall),
            ActionOutcome::NoPermission
        );
        assert_eq!(*e.fw.local.lock().unwrap(), [false; 3]);
        assert!(e.log().is_empty());
        let e = exec(
            Fake {
                deny_read: true,
                ..Fake::default()
            },
            Some(report(1, 1, 0)),
        );
        assert_eq!(
            e.apply(ActionId::EnableFirewall),
            ActionOutcome::NoPermission
        );
        assert!(e.fw.sets.lock().unwrap().is_empty());
    }

    #[test]
    fn change_that_does_not_take_effect_is_rolled_back_to_previous_value() {
        // Политика держит публичный профиль выключенным: локальное включение не действует → прежнее значение.
        let fw = Fake {
            forced_off: [false, false, true],
            ..Fake::default()
        };
        let e = exec(fw, Some(report(1, 1, 0)));
        assert_eq!(e.apply(ActionId::EnableFirewall), ActionOutcome::RolledBack);
        assert_eq!(
            *e.fw.sets.lock().unwrap(),
            vec![(Profile::Public, true), (Profile::Public, false)]
        );
        assert_eq!(*e.fw.local.lock().unwrap(), [false; 3]);
        assert_eq!(e.log()[0].outcome(), ActionOutcome::RolledBack);
    }

    #[test]
    fn policy_controlled_profile_is_left_alone() {
        // Локально включён, действует «выключен»: значение задаёт политика — ничего не меняем.
        let fw = Fake {
            local: Mutex::new([false, false, true]),
            forced_off: [false, false, true],
            ..Fake::default()
        };
        let e = exec(fw, Some(report(1, 1, 0)));
        assert_eq!(
            e.apply(ActionId::EnableFirewall),
            ActionOutcome::ManagedByPolicy
        );
        assert!(e.fw.sets.lock().unwrap().is_empty());
        assert!(e.log().is_empty());
    }

    #[test]
    fn unverifiable_result_is_not_rolled_back() {
        let fw = Fake {
            verify_unknown: true,
            ..Fake::default()
        };
        let e = exec(fw, Some(report(1, 1, 0)));
        assert_eq!(e.apply(ActionId::EnableFirewall), ActionOutcome::Unverified);
        assert_eq!(*e.fw.sets.lock().unwrap(), vec![(Profile::Public, true)]);
        assert_eq!(e.log()[0].outcome(), ActionOutcome::Unverified);
    }

    #[test]
    fn journal_keeps_only_latest_records() {
        let e = exec(all_off(), None);
        for _ in 0..MAX_JOURNAL + 7 {
            e.record(
                ActionId::EnableFirewall,
                ActionTarget::FirewallPublic,
                ActionOutcome::Done,
            );
        }
        assert_eq!(e.log().len(), MAX_JOURNAL);
    }

    #[test]
    fn rank_prefers_the_alarming_outcome() {
        assert!(rank(ActionOutcome::Failed) > rank(ActionOutcome::Done));
        assert!(rank(ActionOutcome::RolledBack) > rank(ActionOutcome::AlreadyDone));
    }
}
