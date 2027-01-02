//! Помощник безопасных исправлений `guardian-fix.exe` (T-0033, F005) — единственный код Guardian, который меняет
//! систему. Служба только читает (у неё нет прав администратора).
//!
//! Запуск: десктоп — `ShellExecuteExW` с `runas`, манифест помощника — `requireAdministrator` (build.rs), без
//! автоповышения и COM-элевации; окно UAC Windows — подтверждение пользователя вне WebView (УГ-03). Отказ в окне —
//! помощник не запускается. Аргумент один — код [`ActionId`]; выполняется только `enable_firewall`, остальное —
//! «неизвестное действие». Объект помощник определяет сам свежим чтением системы: профили брандмауэра, для которых
//! правила движка по этому чтению рекомендуют `enable_firewall`. Ни путей, ни имён, ни строк от вызывающего; ни
//! конфигов, ни переменных окружения, ни текущего каталога; DLL — только из System32. Без сети и без запуска
//! процессов: одно действие и выход. Итог — код выхода ([`guardian_ipc::fix`]).
//!
//! Шаги профиля, каждый в своём потоке с пределом [`STEP_LIMIT`]: состояние до (локальная настройка) → включение →
//! проверка тем же чтением, что у проверки (`firewall::collect`) → откат к прежнему значению, если изменение не
//! подействовало (`not_effective`) или шаг сбился либо не уложился во время (`rolled_back`). Зависший системный
//! вызов остаётся в своём потоке и умирает с процессом.
//!
//! Журнал (DI-012) — `journal`: запись на каждый затронутый профиль; без журнала действие не выполняется; не чаще
//! одного действия в минуту (`journal::MIN_GAP`).

// data-inventory: DI-012 (docs/DATA_INVENTORY.md)

use crate::firewall::{FirewallStatus, Profile, Unavailable};
use crate::journal;
use crate::report_store::{self, ReportStore};
use crate::threat_data::{consented, CONSENT, CONSENT_TEXT};
use crate::update_download;
use guardian_ipc::fix::{self, UNKNOWN_ACTION};
use guardian_rules_engine::Engine;
use guardian_shared_types::{ActionId, ActionOutcome, ActionRecord, ActionTarget, RecordedAction};
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::sync::{mpsc, Arc};
use std::thread;
use std::time::{Duration, SystemTime};

/// Предел каждого шага (чтение, изменение, проверка, откат).
pub const STEP_LIMIT: Duration = Duration::from_secs(10);

/// Сбой системного вызова — без текста ошибки ОС.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SysError {
    AccessDenied,
    Failed,
}

/// Системные вызовы помощника. В exe — [`WinFirewall`], в тестах — подмена (реальных изменений в тестах нет).
pub trait Firewall: Send + Sync {
    /// Действующее состояние профилей (с групповой политикой) — то же чтение, что у проверки.
    fn status(&self) -> FirewallStatus;
    /// В Центре безопасности зарегистрирован включённый сторонний брандмауэр. `None` — прочитать не удалось.
    fn third_party_on(&self) -> Option<bool>;
    /// Локальная настройка профиля — то, что меняет помощник.
    fn local(&self, p: Profile) -> Result<bool, SysError>;
    fn set_local(&self, p: Profile, on: bool) -> Result<(), SysError>;
}

/// Шаг в отдельном потоке с пределом времени. `None` — не уложился, упал или поток не запустился.
fn step<T: Send + 'static>(limit: Duration, f: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    let (tx, rx) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("guardian-fix-step".into())
        .spawn(move || {
            let _ = tx.send(f());
        })
        .ok()?;
    rx.recv_timeout(limit).ok()
}

/// Профили, для которых правила по этому чтению рекомендуют `enable_firewall` (сейчас — FW-001, публичный профиль
/// выключен на действующем подключении). Тот же путь, что у отчёта: сборщик → события → движок.
pub fn targets(status: &FirewallStatus, engine: &Engine, now: &str) -> Vec<Profile> {
    let mut n = 0u32;
    let Ok(events) = status.to_events(now, || {
        n += 1;
        format!("00000000-0000-4000-8000-{n:012}")
    }) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for f in engine.evaluate_events(&events) {
        if f.action_id != Some(ActionId::EnableFirewall) {
            continue;
        }
        let p = events
            .iter()
            .find(|e| e.event_id() == f.event_id)
            .and_then(|e| e.subject())
            .and_then(|s| Profile::parse(s.name()));
        if let Some(p) = p.filter(|p| !out.contains(p)) {
            out.push(p);
        }
    }
    out
}

fn enabled(status: &FirewallStatus, p: Profile) -> Option<bool> {
    match status {
        FirewallStatus::Checked(s) => s.iter().find(|s| s.profile == p)?.enabled,
        FirewallStatus::Unavailable(_) => None,
    }
}

pub fn target(p: Profile) -> ActionTarget {
    match p {
        Profile::Domain => ActionTarget::FirewallDomain,
        Profile::Private => ActionTarget::FirewallPrivate,
        Profile::Public => ActionTarget::FirewallPublic,
    }
}

/// Итог нескольких профилей — самый тревожный.
fn rank(o: ActionOutcome) -> u8 {
    match o {
        ActionOutcome::NotApplicable | ActionOutcome::AlreadyDone => 0,
        ActionOutcome::Done => 1,
        ActionOutcome::ManagedByPolicy => 2,
        ActionOutcome::NotEffective => 3,
        ActionOutcome::RolledBack => 4,
        ActionOutcome::TooOften | ActionOutcome::NoPermission => 5,
        ActionOutcome::Failed => 6,
    }
}

pub struct Fixer {
    fw: Arc<dyn Firewall>,
    limit: Duration,
    engine: Engine,
}

impl Fixer {
    pub fn new(fw: Arc<dyn Firewall>, limit: Duration) -> Self {
        Self {
            fw,
            limit,
            engine: Engine::builtin(),
        }
    }

    fn status(&self) -> Option<FirewallStatus> {
        let fw = self.fw.clone();
        step(self.limit, move || fw.status())
    }

    fn local(&self, p: Profile) -> Option<Result<bool, SysError>> {
        let fw = self.fw.clone();
        step(self.limit, move || fw.local(p))
    }

    fn set(&self, p: Profile, on: bool) -> Option<Result<(), SysError>> {
        let fw = self.fw.clone();
        step(self.limit, move || fw.set_local(p, on))
    }

    /// Включить выключенные профили. `record` — запись журнала на каждый профиль, который пытались включить.
    pub fn enable_firewall(
        &self,
        now: &str,
        record: &mut dyn FnMut(Profile, ActionOutcome),
    ) -> ActionOutcome {
        // Работает сторонний брандмауэр — Windows-брандмауэр не включаем: не спорим с выбором пользователя.
        let fw = self.fw.clone();
        if step(self.limit, move || fw.third_party_on()) == Some(Some(true)) {
            return ActionOutcome::NotApplicable;
        }
        let status = match self.status() {
            Some(FirewallStatus::Unavailable(Unavailable::AccessDenied)) => {
                return ActionOutcome::NoPermission
            }
            Some(FirewallStatus::Unavailable(Unavailable::Failed)) | None => {
                return ActionOutcome::Failed
            }
            Some(s) => s,
        };
        let todo = targets(&status, &self.engine, now);
        if todo.is_empty() {
            let any_off = matches!(&status, FirewallStatus::Checked(s) if s.iter().any(|s| s.enabled == Some(false)));
            return if any_off {
                ActionOutcome::NotApplicable
            } else {
                ActionOutcome::AlreadyDone
            };
        }
        let mut worst = ActionOutcome::NotApplicable;
        for p in todo {
            let o = self.enable_profile(p);
            record(p, o);
            if rank(o) > rank(worst) {
                worst = o;
            }
        }
        worst
    }

    fn enable_profile(&self, p: Profile) -> ActionOutcome {
        use ActionOutcome::*;
        let before = match self.local(p) {
            Some(Ok(b)) => b,
            Some(Err(SysError::AccessDenied)) => return NoPermission,
            _ => return Failed,
        };
        // Локально включён, а действует «выключен» — значение задаёт групповая политика: с ней не спорим.
        if before {
            return ManagedByPolicy;
        }
        match self.set(p, true) {
            Some(Ok(())) => {}
            Some(Err(SysError::AccessDenied)) => return NoPermission,
            // Сбой или не уложились: что успело измениться — неизвестно, возвращаем прежнее значение.
            _ => return self.roll_back(p, before, RolledBack),
        }
        match self.status().and_then(|s| enabled(&s, p)) {
            Some(true) => Done,
            Some(false) => self.roll_back(p, before, NotEffective),
            None => self.roll_back(p, before, RolledBack),
        }
    }

    fn roll_back(&self, p: Profile, before: bool, ok: ActionOutcome) -> ActionOutcome {
        match self.set(p, before) {
            Some(Ok(())) => ok,
            _ => ActionOutcome::Failed,
        }
    }
}

/// Помощник целиком, без привязки к ОС: аргументы → журнал и предел частоты → действие → код выхода. `log_dir` —
/// каталог журналов службы (`None` — не найден); `fw` — системные вызовы (`None` — COM не поднялся).
pub fn run(
    args: &[OsString],
    log_dir: Option<&Path>,
    now: SystemTime,
    fw: impl FnOnce() -> Option<Arc<dyn Firewall>>,
    limit: Duration,
) -> u32 {
    let id = match args {
        [a] => a.to_str().and_then(fix::parse_arg),
        _ => None,
    };
    // Действия вне перечня помощника — «неизвестные»: ничего не читаем и не меняем.
    if id != Some(ActionId::EnableFirewall) {
        return UNKNOWN_ACTION;
    }
    let code = fix::exit_code;
    // Каталога журнала нет (служба не установлена) — до системы дело не доходит.
    let Some(dir) = log_dir.filter(|d| d.is_dir()) else {
        return code(ActionOutcome::Failed);
    };
    if journal::recent(dir, now) {
        return code(ActionOutcome::TooOften);
    }
    let Some(fw) = fw() else {
        return code(ActionOutcome::Failed);
    };
    let Some(mut j) = journal::open(dir) else {
        return code(ActionOutcome::Failed);
    };
    let at = crate::clock::utc(
        now.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let o = Fixer::new(fw, limit).enable_firewall(&at, &mut |p, o| {
        if let Ok(r) = ActionRecord::new(RecordedAction::EnableFirewall, target(p), at.clone(), o) {
            let _ = j.write(&r);
        }
    });
    code(o)
}

/// Удаление истории проверок (T-0039): все отчёты в каталоге службы, после записи в журнал действий (без журнала —
/// не удаляем). `baseline.json` остаётся: это не история, а то, что есть на компьютере сейчас.
pub fn run_clear(log_dir: Option<&Path>, reports: &Path, now: SystemTime) -> u32 {
    let code = fix::exit_code;
    let Some(dir) = log_dir.filter(|d| d.is_dir()) else {
        return code(ActionOutcome::Failed);
    };
    if journal::recent(dir, now) {
        return code(ActionOutcome::TooOften);
    }
    let Some(mut j) = journal::open(dir) else {
        return code(ActionOutcome::Failed);
    };
    let at = crate::clock::utc(
        now.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let mut note = |o| {
        ActionRecord::new(
            RecordedAction::ClearHistory,
            ActionTarget::History,
            at.clone(),
            o,
        )
        .is_ok_and(|r| j.write(&r).is_ok())
    };
    let intent = if crate::report_store::has_reports(reports) {
        ActionOutcome::Done
    } else {
        ActionOutcome::NotApplicable
    };
    // Запись — до удаления (УГ-05): не записалась — не удаляем. Сбой удаления дописывается следом.
    if !note(intent) {
        return code(ActionOutcome::Failed);
    }
    if intent == ActionOutcome::NotApplicable {
        return code(intent);
    }
    match ReportStore::new(reports).clear() {
        Ok((_, 0)) => code(intent),
        _ => {
            note(ActionOutcome::Failed);
            code(ActionOutcome::Failed)
        }
    }
}

/// Согласие на загрузку данных об уязвимостях (T-0155) и его отзыв: файл `threats\consent`, который служба только
/// читает. Согласие — после записи в журнал (без журнала не даётся); отзыв — сразу, журнал его не задерживает и частота
/// действий не ограничивает: запросы должны прекратиться в любом случае. Загруженные данные удаляет служба.
pub fn run_threat_data(on: bool, log_dir: Option<&Path>, threats: &Path, now: SystemTime) -> u32 {
    let code = fix::exit_code;
    let at = crate::clock::utc(
        now.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let note = |o| {
        let action = if on {
            RecordedAction::ThreatDataOn
        } else {
            RecordedAction::ThreatDataOff
        };
        let record = ActionRecord::new(action, ActionTarget::ThreatData, at.clone(), o);
        let journal = log_dir.filter(|d| d.is_dir()).and_then(journal::open);
        record
            .ok()
            .zip(journal)
            .is_some_and(|(r, mut j)| j.write(&r).is_ok())
    };
    let Ok((_data, held)) = report_store::hold(threats) else {
        return code(ActionOutcome::Failed);
    };
    let file = threats.join(CONSENT);
    let exists = std::fs::symlink_metadata(&file).is_ok();
    if !on {
        let outcome = match exists {
            false => ActionOutcome::AlreadyDone,
            true if report_store::remove_in(&held, &file) => ActionOutcome::Done,
            true => ActionOutcome::Failed,
        };
        note(outcome);
        return code(outcome);
    }
    if consented(threats) {
        return code(ActionOutcome::AlreadyDone);
    }
    // У службы есть запись в `threats`: пустой каталог она могла бы превратить в junction прямо перед созданием файла.
    // Служебный файл внутри не даёт этого, пока согласие не записано (как у журнала).
    let Some(_guard) = journal::hold(threats) else {
        return code(ActionOutcome::Failed);
    };
    // Файл есть, но согласием не считается (обрыв записи прошлого раза) — заменяется.
    if exists && !report_store::remove_in(&held, &file) || !note(ActionOutcome::Done) {
        return code(ActionOutcome::Failed);
    }
    let mut o = std::fs::OpenOptions::new();
    let written = o
        .write(true)
        .create_new(true)
        .open(&file)
        .and_then(|mut f| {
            f.write_all(CONSENT_TEXT.as_bytes())
                .and_then(|()| f.sync_all())
        });
    if written.is_err() || !consented(threats) {
        report_store::remove_in(&held, &file);
        note(ActionOutcome::Failed);
        return code(ActionOutcome::Failed);
    }
    code(ActionOutcome::Done)
}

/// Сколько раз и с какой паузой пробовать стереть согласие, если файл занят.
const WITHDRAW: (u32, Duration) = (10, Duration::from_millis(200));

/// Согласие на проверку обновлений программы (T-0116) и его отзыв: файл `updates\consent`, который служба только читает.
/// Согласие — после записи в журнал (без журнала не даётся). Отзыв — сразу, журнал его не задерживает и частота действий не
/// ограничивает: запросы должны прекратиться в любом случае. Файл не удаляется — стирается содержимое: пустой файл
/// согласием не считается и после перезапуска службы. Занят совсем — повтор. Скачанное удаляет служба.
pub fn run_update_checks(on: bool, log_dir: Option<&Path>, updates: &Path, now: SystemTime) -> u32 {
    let code = fix::exit_code;
    let at = crate::clock::utc(
        now.duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs()),
    );
    let note = |o| {
        let action = if on {
            RecordedAction::UpdateChecksOn
        } else {
            RecordedAction::UpdateChecksOff
        };
        let record = ActionRecord::new(action, ActionTarget::Updates, at.clone(), o);
        let journal = log_dir.filter(|d| d.is_dir()).and_then(journal::open);
        record
            .ok()
            .zip(journal)
            .is_some_and(|(r, mut j)| j.write(&r).is_ok())
    };
    let Ok((_data, held)) = report_store::hold(updates) else {
        return code(ActionOutcome::Failed);
    };
    let file = updates.join(update_download::CONSENT);
    let exists = std::fs::symlink_metadata(&file).is_ok();
    if !on {
        let withdrawn = || {
            (0..WITHDRAW.0).any(|i| {
                if i > 0 {
                    thread::sleep(WITHDRAW.1);
                }
                report_store::remove_in(&held, &file) || report_store::blank_in(&held, &file)
            })
        };
        let outcome = if !exists {
            ActionOutcome::AlreadyDone
        } else if withdrawn() {
            ActionOutcome::Done
        } else {
            ActionOutcome::Failed
        };
        note(outcome);
        return code(outcome);
    }
    if update_download::consented(updates) {
        return code(ActionOutcome::AlreadyDone);
    }
    // У службы есть запись в `updates`: пустой каталог она могла бы превратить в junction прямо перед созданием файла.
    // Служебный файл внутри не даёт этого, пока согласие не записано (как у журнала).
    let Some(_guard) = journal::hold(updates) else {
        return code(ActionOutcome::Failed);
    };
    // Файл есть, но согласием не считается (обрыв записи, стёртое содержимое) — заменяется.
    if exists && !report_store::remove_in(&held, &file) || !note(ActionOutcome::Done) {
        return code(ActionOutcome::Failed);
    }
    let written = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&file)
        .and_then(|mut f| {
            f.write_all(update_download::CONSENT_TEXT.as_bytes())
                .and_then(|()| f.sync_all())
        });
    if written.is_err() || !update_download::consented(updates) {
        report_store::remove_in(&held, &file);
        note(ActionOutcome::Failed);
        return code(ActionOutcome::Failed);
    }
    code(ActionOutcome::Done)
}

#[cfg(windows)]
pub use win::{main, WinFirewall};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::com::ComSecurity;
    use crate::firewall;
    use serde::Deserialize;
    use std::path::PathBuf;
    use windows::Win32::Foundation::{VARIANT_FALSE, VARIANT_TRUE};
    use windows::Win32::NetworkManagement::WindowsFirewall::{
        INetFwPolicy2, NetFwPolicy2, NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE,
        NET_FW_PROFILE2_PUBLIC, NET_FW_PROFILE_TYPE2,
    };
    use windows::Win32::System::Com::{CoCreateInstance, CLSCTX_INPROC_SERVER};
    use wmi::{AuthLevel, WMIConnection};

    /// E_ACCESSDENIED.
    const ACCESS_DENIED: i32 = 0x8007_0005u32 as i32;

    /// Брандмауэр Windows: изменение — `INetFwPolicy2` (локальная политика, in-proc), чтение действующего
    /// состояния — `firewall::collect`. Фиксированные вызовы, без командных строк.
    pub struct WinFirewall(&'static ComSecurity);

    impl WinFirewall {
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

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Product {
        product_state: Option<u32>,
    }

    impl Firewall for WinFirewall {
        fn status(&self) -> FirewallStatus {
            firewall::collect(self.0)
        }

        fn third_party_on(&self) -> Option<bool> {
            // Тот же признак «включён», что у Центра безопасности в проверке (биты 12–15 productState = 1).
            let con = WMIConnection::with_namespace_path("ROOT\\SecurityCenter2").ok()?;
            con.set_proxy_blanket(AuthLevel::PktPrivacy).ok()?;
            let rows: Vec<Product> = con
                .raw_query("SELECT productState FROM FirewallProduct")
                .ok()?;
            Some(
                rows.iter()
                    .any(|r| r.product_state.is_some_and(|s| (s >> 12) & 0xF == 1)),
            )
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

    /// `%ProgramData%\GuardianAI\logs` по известной папке Windows, а не по переменной окружения (её задаёт
    /// вызывающий).
    fn log_dir() -> Option<PathBuf> {
        Some(crate::cloud_auth::store::CredentialStore::default_dir()?.join("logs"))
    }

    /// Точка входа `guardian-fix.exe`. Первым делом — поиск DLL только в System32 (до любой отложенной загрузки).
    pub fn main() -> u32 {
        use windows_sys::Win32::System::LibraryLoader::{
            SetDefaultDllDirectories, LOAD_LIBRARY_SEARCH_SYSTEM32,
        };
        // SAFETY: вызов без указателей.
        if unsafe { SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32) } == 0 {
            return fix::exit_code(ActionOutcome::Failed);
        }
        crate::update::restore_system_env();
        // Помощник работает, только если запущен из каталога установки службы (SCM, сверка по дескрипторам).
        let installed = std::env::current_exe()
            .ok()
            .zip(fix::install_dir())
            .is_some_and(|(me, dir)| fix::is_installed_helper(&me, &dir));
        if !installed {
            return UNKNOWN_ACTION;
        }
        let args: Vec<OsString> = std::env::args_os().skip(1).collect();
        // Удаление истории — не действие над системой: COM и брандмауэр не нужны.
        if matches!(args.as_slice(), [a] if a == fix::CLEAR_HISTORY) {
            let logs = log_dir();
            let Some(reports) = logs.as_deref().and_then(Path::parent) else {
                return fix::exit_code(ActionOutcome::Failed);
            };
            return run_clear(logs.as_deref(), &reports.join("reports"), SystemTime::now());
        }
        // Согласие на загрузку и отзыв (T-0155) — тоже не действие над системой.
        for (name, on) in [(fix::THREAT_DATA_ON, true), (fix::THREAT_DATA_OFF, false)] {
            if matches!(args.as_slice(), [a] if a == name) {
                let logs = log_dir();
                let Some(data) = logs.as_deref().and_then(Path::parent) else {
                    return fix::exit_code(ActionOutcome::Failed);
                };
                let threats = data.join("threats");
                return run_threat_data(on, logs.as_deref(), &threats, SystemTime::now());
            }
        }
        // Согласие на проверку обновлений и отзыв (T-0116) — тоже не действие над системой.
        for (name, on) in [
            (fix::UPDATE_CHECKS_ON, true),
            (fix::UPDATE_CHECKS_OFF, false),
        ] {
            if matches!(args.as_slice(), [a] if a == name) {
                let Some(updates) = crate::update_download::default_dir() else {
                    return fix::exit_code(ActionOutcome::Failed);
                };
                return run_update_checks(on, log_dir().as_deref(), &updates, SystemTime::now());
            }
        }
        run(
            &args,
            log_dir().as_deref(),
            SystemTime::now(),
            || {
                crate::com::init()
                    .ok()
                    .map(|c| Arc::new(WinFirewall::new(c)) as Arc<dyn Firewall>)
            },
            STEP_LIMIT,
        )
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
                let _ = fw.status();
                let _ = fw.third_party_on();
                assert_eq!(fw.local(p), Ok(before));
            }
            assert!(log_dir().is_some_and(|d| d.ends_with("GuardianAI\\logs")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::{classify, RawProfile};
    use std::sync::Mutex;

    const NOW: &str = "2026-12-24T10:00:00Z";
    const FAST: Duration = Duration::from_secs(2);

    fn i(p: Profile) -> usize {
        match p {
            Profile::Domain => 0,
            Profile::Private => 1,
            Profile::Public => 2,
        }
    }

    /// Подмена системы: локальная настройка, «политика сверху» (действующее = выкл., если политика держит профиль
    /// выключенным), сбои и зависания. Реальных изменений системы нет.
    #[derive(Default)]
    struct Fake {
        local: Mutex<[bool; 3]>,
        forced_off: [bool; 3],
        third_party: Option<bool>,
        deny_set: bool,
        fail_set: bool,
        /// Зависает чтение состояния начиная с N-го вызова (1 — первое).
        hang_status_from: Option<u32>,
        hang_set: bool,
        statuses: Mutex<u32>,
        sets: Mutex<Vec<(Profile, bool)>>,
    }

    fn hang() {
        thread::sleep(Duration::from_secs(3600));
    }

    impl Firewall for Fake {
        fn status(&self) -> FirewallStatus {
            let n = {
                let mut n = self.statuses.lock().unwrap();
                *n += 1;
                *n
            };
            if self.hang_status_from.is_some_and(|k| n >= k) {
                hang();
            }
            let l = *self.local.lock().unwrap();
            let row = |name: &str, k: usize| RawProfile {
                name: name.into(),
                enabled: Some(u32::from(l[k] && !self.forced_off[k])),
                default_inbound: Some(4),
            };
            classify(&[row("Domain", 0), row("Private", 1), row("Public", 2)])
        }
        fn third_party_on(&self) -> Option<bool> {
            self.third_party
        }
        fn local(&self, p: Profile) -> Result<bool, SysError> {
            Ok(self.local.lock().unwrap()[i(p)])
        }
        fn set_local(&self, p: Profile, on: bool) -> Result<(), SysError> {
            if self.deny_set {
                return Err(SysError::AccessDenied);
            }
            self.sets.lock().unwrap().push((p, on));
            if self.hang_set && on {
                hang();
            }
            if self.fail_set && on {
                return Err(SysError::Failed);
            }
            self.local.lock().unwrap()[i(p)] = on;
            Ok(())
        }
    }

    /// Все профили выключены локально.
    fn off() -> Fake {
        Fake::default()
    }

    fn fix(fw: Fake) -> (Arc<Fake>, ActionOutcome, Vec<(Profile, ActionOutcome)>) {
        let fw = Arc::new(fw);
        let mut rec = Vec::new();
        let o = Fixer::new(fw.clone(), FAST).enable_firewall(NOW, &mut |p, o| rec.push((p, o)));
        (fw, o, rec)
    }

    #[test]
    fn target_comes_from_a_fresh_read_and_the_rules() {
        // Выключены все три профиля, но правила рекомендуют действие только для публичного (FW-001).
        let (fw, o, rec) = fix(off());
        assert_eq!(o, ActionOutcome::Done);
        assert_eq!(*fw.sets.lock().unwrap(), vec![(Profile::Public, true)]);
        assert_eq!(*fw.local.lock().unwrap(), [false, false, true]);
        assert_eq!(rec, vec![(Profile::Public, ActionOutcome::Done)]);
    }

    #[test]
    fn nothing_to_do_changes_nothing() {
        let all_on = Fake {
            local: Mutex::new([true; 3]),
            ..Fake::default()
        };
        let (fw, o, rec) = fix(all_on);
        assert_eq!(o, ActionOutcome::AlreadyDone);
        assert!(fw.sets.lock().unwrap().is_empty() && rec.is_empty());
        // Выключен только частный (FW-002 без рекомендуемого действия) — действие не нужно.
        let private_off = Fake {
            local: Mutex::new([true, false, true]),
            ..Fake::default()
        };
        let (fw, o, _) = fix(private_off);
        assert_eq!(o, ActionOutcome::NotApplicable);
        assert!(fw.sets.lock().unwrap().is_empty());
    }

    #[test]
    fn third_party_firewall_is_left_alone() {
        let (fw, o, rec) = fix(Fake {
            third_party: Some(true),
            ..off()
        });
        assert_eq!(o, ActionOutcome::NotApplicable);
        assert!(fw.sets.lock().unwrap().is_empty() && rec.is_empty());
        assert_eq!(*fw.statuses.lock().unwrap(), 0);
    }

    #[test]
    fn change_that_does_not_take_effect_is_rolled_back_as_not_effective() {
        let (fw, o, rec) = fix(Fake {
            forced_off: [false, false, true],
            ..off()
        });
        assert_eq!(o, ActionOutcome::NotEffective);
        assert_eq!(
            *fw.sets.lock().unwrap(),
            vec![(Profile::Public, true), (Profile::Public, false)]
        );
        assert_eq!(*fw.local.lock().unwrap(), [false; 3]);
        assert_eq!(rec, vec![(Profile::Public, ActionOutcome::NotEffective)]);
    }

    #[test]
    fn failed_or_hung_change_is_rolled_back_and_marked_differently() {
        // Сбой изменения → откат, «откатили после сбоя», а не «не подействовало».
        let (fw, o, rec) = fix(Fake {
            fail_set: true,
            ..off()
        });
        assert_eq!(o, ActionOutcome::RolledBack);
        assert_eq!(
            fw.sets.lock().unwrap().last(),
            Some(&(Profile::Public, false))
        );
        assert_eq!(rec, vec![(Profile::Public, ActionOutcome::RolledBack)]);
        // Зависшее изменение — предел шага, тоже откат.
        let t = std::time::Instant::now();
        let (_, o, _) = fix(Fake {
            hang_set: true,
            ..off()
        });
        assert_eq!(o, ActionOutcome::RolledBack);
        assert!(t.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn hung_verification_is_bounded_and_rolled_back() {
        // Первое чтение (состояние до) отвечает, проверка после изменения зависает.
        let t = std::time::Instant::now();
        let (fw, o, _) = fix(Fake {
            hang_status_from: Some(2),
            ..off()
        });
        assert_eq!(o, ActionOutcome::RolledBack);
        assert_eq!(*fw.local.lock().unwrap(), [false; 3]);
        assert!(t.elapsed() < Duration::from_secs(20));
        // Зависло уже первое чтение — ничего не меняли.
        let (fw, o, rec) = fix(Fake {
            hang_status_from: Some(1),
            ..off()
        });
        assert_eq!(o, ActionOutcome::Failed);
        assert!(fw.sets.lock().unwrap().is_empty() && rec.is_empty());
    }

    #[test]
    fn no_permission_and_policy_change_nothing() {
        let (fw, o, _) = fix(Fake {
            deny_set: true,
            ..off()
        });
        assert_eq!(o, ActionOutcome::NoPermission);
        assert_eq!(*fw.local.lock().unwrap(), [false; 3]);
        let (fw, o, _) = fix(Fake {
            local: Mutex::new([false, false, true]),
            forced_off: [false, false, true],
            ..Fake::default()
        });
        assert_eq!(o, ActionOutcome::ManagedByPolicy);
        assert!(fw.sets.lock().unwrap().is_empty());
    }

    fn tmp(name: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!("guardian-fix-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        journal::tests::exact(d)
    }

    fn args(a: &[&str]) -> Vec<OsString> {
        a.iter().map(OsString::from).collect()
    }

    #[test]
    fn helper_accepts_one_listed_id_and_nothing_else() {
        let dir = tmp("args");
        let touched = std::cell::Cell::new(false);
        for a in [
            &[][..],
            &["enable_firewall", "Public"][..],
            &["disable_firewall"][..],
            &["Enable_Firewall"][..],
            &["enable_firewall;netsh advfirewall set allprofiles state off"][..],
            &["C:\\Windows\\System32\\cmd.exe"][..],
            // Есть в перечне схемы, но не у помощника.
            &["enable_defender_realtime"][..],
            &["update_defender_signatures"][..],
        ] {
            let code = run(
                &args(a),
                Some(&dir),
                SystemTime::now(),
                || {
                    touched.set(true);
                    None
                },
                FAST,
            );
            assert_eq!(code, UNKNOWN_ACTION, "{a:?}");
        }
        assert!(!touched.get(), "до системы дело не дошло");
        assert!(!journal::path(&dir).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_journals_and_limits_rate_and_fails_closed() {
        let dir = tmp("run");
        let a = args(&["enable_firewall"]);
        let fake = || Some(Arc::new(off()) as Arc<dyn Firewall>);
        // Без каталога журнала — ничего не меняем.
        let missing = dir.join("нет");
        assert_eq!(
            run(
                &a,
                Some(&missing),
                SystemTime::now(),
                || panic!("система не трогается"),
                FAST
            ),
            fix::exit_code(ActionOutcome::Failed)
        );
        assert_eq!(
            run(
                &a,
                None,
                SystemTime::now(),
                || panic!("система не трогается"),
                FAST
            ),
            fix::exit_code(ActionOutcome::Failed)
        );
        // COM не поднялся — сбой, но журнал не врёт.
        assert_eq!(
            run(&a, Some(&dir), SystemTime::now(), || None, FAST),
            fix::exit_code(ActionOutcome::Failed)
        );
        assert!(journal::read(&dir).is_empty());
        // Действие → запись в журнале.
        assert_eq!(run(&a, Some(&dir), SystemTime::now(), fake, FAST), 0);
        let log = journal::read(&dir);
        assert_eq!(log.len(), 1);
        assert_eq!(
            (log[0].action_id(), log[0].target(), log[0].outcome()),
            (
                RecordedAction::EnableFirewall,
                ActionTarget::FirewallPublic,
                ActionOutcome::Done
            )
        );
        // Сразу ещё раз — не чаще раза в минуту, систему не трогаем.
        assert_eq!(
            run(
                &a,
                Some(&dir),
                SystemTime::now(),
                || panic!("система не трогается"),
                FAST
            ),
            fix::exit_code(ActionOutcome::TooOften)
        );
        assert_eq!(
            run(
                &a,
                Some(&dir),
                SystemTime::now() + journal::MIN_GAP + Duration::from_secs(1),
                fake,
                FAST
            ),
            0
        );
        assert_eq!(journal::read(&dir).len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn helper_fails_when_log_dir_is_a_link() {
        let base = tmp("run-link");
        let (victim, logs) = (base.join("victim"), base.join("logs"));
        std::fs::create_dir_all(&victim).unwrap();
        journal::tests::link_dir(&victim, &logs);
        let fake = || Some(Arc::new(off()) as Arc<dyn Firewall>);
        assert_eq!(
            run(
                &args(&["enable_firewall"]),
                Some(&logs),
                SystemTime::now(),
                fake,
                FAST
            ),
            fix::exit_code(ActionOutcome::Failed)
        );
        assert!(!journal::path(&victim).exists());
        let _ = std::fs::remove_dir(&logs).or_else(|_| std::fs::remove_file(&logs));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn clear_history_fails_when_reports_or_data_dir_is_a_link() {
        for linked in ["GuardianAI", "reports"] {
            let base = tmp(&format!("clear-link-{linked}"));
            let (data, other) = (base.join("GuardianAI"), base.join("other"));
            let (logs, reports) = (data.join("logs"), data.join("reports"));
            let name = "report-22222222-2222-4222-8222-222222222222.json";
            let kept = if linked == "reports" {
                std::fs::create_dir_all(&logs).unwrap();
                std::fs::create_dir_all(&other).unwrap();
                journal::tests::link_dir(&other, &reports);
                other.join(name)
            } else {
                std::fs::create_dir_all(other.join("logs")).unwrap();
                std::fs::create_dir_all(other.join("reports")).unwrap();
                journal::tests::link_dir(&other, &data);
                other.join("reports").join(name)
            };
            std::fs::write(&kept, "x").unwrap();
            assert_eq!(
                run_clear(Some(&logs), &reports, SystemTime::now()),
                fix::exit_code(ActionOutcome::Failed),
                "{linked}"
            );
            assert!(kept.exists(), "{linked}: вне каталога ничего не удалено");
            let link = if linked == "reports" { &reports } else { &data };
            let _ = std::fs::remove_dir(link).or_else(|_| std::fs::remove_file(link));
            let _ = std::fs::remove_dir_all(&base);
        }
    }

    /// T-0155: согласие даётся и отзывается; отзыв не ждёт минуты между действиями и работает без журнала.
    #[test]
    fn threat_data_consent_is_given_journaled_and_withdrawn() {
        let d = tmp("consent");
        let (logs, threats) = (d.join("logs"), d.join("threats"));
        let now = SystemTime::now();
        let code = fix::exit_code;
        std::fs::create_dir_all(&threats).unwrap();
        // Без журнала согласие не даётся.
        assert_eq!(
            run_threat_data(true, Some(&logs), &threats, now),
            code(ActionOutcome::Failed)
        );
        assert!(!consented(&threats));
        std::fs::create_dir_all(&logs).unwrap();
        for (on, outcome) in [
            (false, ActionOutcome::AlreadyDone),
            (true, ActionOutcome::Done),
            (true, ActionOutcome::AlreadyDone),
            (false, ActionOutcome::Done),
            (true, ActionOutcome::Done),
        ] {
            let got = run_threat_data(on, Some(&logs), &threats, now);
            assert_eq!(got, code(outcome), "{on}");
            assert_eq!(consented(&threats), on);
        }
        let log: Vec<_> = journal::read(&logs)
            .iter()
            .map(|r| (r.action_id(), r.target(), r.outcome()))
            .collect();
        let (on, off, t) = (
            RecordedAction::ThreatDataOn,
            RecordedAction::ThreatDataOff,
            ActionTarget::ThreatData,
        );
        assert_eq!(
            log,
            [
                (off, t, ActionOutcome::AlreadyDone),
                (on, t, ActionOutcome::Done),
                (off, t, ActionOutcome::Done),
                (on, t, ActionOutcome::Done),
            ]
        );
        assert_eq!(
            run_threat_data(false, None, &threats, now),
            code(ActionOutcome::Done)
        );
        assert!(!consented(&threats));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Служба сверяет согласие на каждой части загрузки: её чтение не мешает отозвать согласие.
    #[test]
    fn threat_consent_is_withdrawn_while_the_service_reads_it() {
        let d = tmp("threat-busy");
        let (logs, threats) = (d.join("logs"), d.join("threats"));
        for p in [&logs, &threats] {
            std::fs::create_dir_all(p).unwrap();
        }
        let set = |on| {
            fix::outcome(run_threat_data(
                on,
                Some(&logs),
                &threats,
                SystemTime::now(),
            ))
        };
        assert_eq!(set(true), Some(ActionOutcome::Done));
        let reading = crate::threat_data::open(&threats.join(CONSENT)).unwrap();
        assert_eq!(set(false), Some(ActionOutcome::Done));
        drop(reading);
        assert!(!consented(&threats));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Без служебного файла, который не даёт подменить пустой каталог на junction, согласие не пишется; после записи он
    /// исчезает.
    #[cfg(windows)]
    #[test]
    fn threat_consent_is_written_only_under_the_guard() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = tmp("threat-guard");
        let (logs, threats) = (d.join("logs"), d.join("threats"));
        for p in [&logs, &threats] {
            std::fs::create_dir_all(p).unwrap();
        }
        let set = || {
            fix::outcome(run_threat_data(
                true,
                Some(&logs),
                &threats,
                SystemTime::now(),
            ))
        };
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(false).share_mode(0);
        let taken = o.open(threats.join(journal::GUARD)).unwrap();
        assert_eq!(set(), Some(ActionOutcome::Failed));
        assert!(!threats.join(CONSENT).exists());
        drop(taken);
        assert_eq!(set(), Some(ActionOutcome::Done));
        assert!(consented(&threats) && !threats.join(journal::GUARD).exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn threat_data_consent_is_not_written_through_a_link() {
        let base = tmp("consent-link");
        let (data, other) = (base.join("GuardianAI"), base.join("other"));
        let (logs, threats) = (data.join("logs"), data.join("threats"));
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        journal::tests::link_dir(&other, &threats);
        assert_eq!(
            run_threat_data(true, Some(&logs), &threats, SystemTime::now()),
            fix::exit_code(ActionOutcome::Failed)
        );
        assert!(!other.join(CONSENT).exists());
        let _ = std::fs::remove_dir(&threats).or_else(|_| std::fs::remove_file(&threats));
        let _ = std::fs::remove_dir_all(&base);
    }

    /// T-0116: согласие даётся и отзывается; отзыв не ждёт минуты между действиями и работает без журнала.
    #[test]
    fn update_consent_is_given_journaled_and_withdrawn() {
        let d = tmp("upd-consent");
        let (logs, updates) = (d.join("logs"), d.join("updates"));
        let now = SystemTime::now();
        let code = fix::exit_code;
        std::fs::create_dir_all(&updates).unwrap();
        // Без журнала согласие не даётся.
        assert_eq!(
            run_update_checks(true, Some(&logs), &updates, now),
            code(ActionOutcome::Failed)
        );
        assert!(!update_download::consented(&updates));
        std::fs::create_dir_all(&logs).unwrap();
        for (on, outcome) in [
            (false, ActionOutcome::AlreadyDone),
            (true, ActionOutcome::Done),
            (true, ActionOutcome::AlreadyDone),
            (false, ActionOutcome::Done),
            (true, ActionOutcome::Done),
        ] {
            let got = run_update_checks(on, Some(&logs), &updates, now);
            assert_eq!(got, code(outcome), "{on}");
            assert_eq!(update_download::consented(&updates), on);
        }
        let log: Vec<_> = journal::read(&logs)
            .iter()
            .map(|r| (r.action_id(), r.target(), r.outcome()))
            .collect();
        let (on, off, t) = (
            RecordedAction::UpdateChecksOn,
            RecordedAction::UpdateChecksOff,
            ActionTarget::Updates,
        );
        assert_eq!(
            log,
            [
                (off, t, ActionOutcome::AlreadyDone),
                (on, t, ActionOutcome::Done),
                (off, t, ActionOutcome::Done),
                (on, t, ActionOutcome::Done),
            ]
        );
        assert_eq!(
            run_update_checks(false, None, &updates, now),
            code(ActionOutcome::Done)
        );
        assert!(!update_download::consented(&updates));
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Файл согласия занят другой программой: нельзя удалить — стирается, нельзя и этого — повтор, а если так и не вышло,
    /// помощник не говорит «отозвано». Служба читает файл заново, поэтому «да» не возвращается и после её перезапуска.
    #[cfg(windows)]
    #[test]
    fn update_consent_is_withdrawn_even_if_the_file_is_busy() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = tmp("upd-busy");
        let (logs, updates) = (d.join("logs"), d.join("updates"));
        let now = SystemTime::now();
        for p in [&logs, &updates] {
            std::fs::create_dir_all(p).unwrap();
        }
        let file = updates.join(update_download::CONSENT);
        let hold = |share| {
            let mut o = std::fs::OpenOptions::new();
            o.read(true).share_mode(share).open(&file).unwrap()
        };
        let set = |on| fix::outcome(run_update_checks(on, Some(&logs), &updates, now));
        // Держат без права удаления: содержимое стёрто, файл остался.
        assert_eq!(set(true), Some(ActionOutcome::Done));
        let busy = hold(0x1 | 0x2);
        assert_eq!(set(false), Some(ActionOutcome::Done));
        assert!(!update_download::consented(&updates) && file.exists());
        drop(busy);
        // Стёртый файл не мешает согласиться снова.
        assert_eq!(set(true), Some(ActionOutcome::Done));
        assert!(update_download::consented(&updates));
        // Держат без права и удалять, и писать, но недолго: помогает повтор.
        let busy = hold(0x1);
        let t = thread::spawn(move || {
            thread::sleep(Duration::from_millis(500));
            drop(busy);
        });
        assert_eq!(set(false), Some(ActionOutcome::Done));
        assert!(!update_download::consented(&updates));
        t.join().unwrap();
        // Так и не отпустили: честный сбой.
        assert_eq!(set(true), Some(ActionOutcome::Done));
        let busy = hold(0x1);
        assert_eq!(set(false), Some(ActionOutcome::Failed));
        drop(busy);
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Без служебного файла, который не даёт подменить пустой каталог на junction, согласие не пишется; после записи он
    /// исчезает.
    #[cfg(windows)]
    #[test]
    fn update_consent_is_written_only_under_the_guard() {
        use std::os::windows::fs::OpenOptionsExt;
        let d = tmp("upd-guard");
        let (logs, updates) = (d.join("logs"), d.join("updates"));
        for p in [&logs, &updates] {
            std::fs::create_dir_all(p).unwrap();
        }
        let set = || {
            fix::outcome(run_update_checks(
                true,
                Some(&logs),
                &updates,
                SystemTime::now(),
            ))
        };
        let mut o = std::fs::OpenOptions::new();
        o.write(true).create(true).truncate(false).share_mode(0);
        let taken = o.open(updates.join(journal::GUARD)).unwrap();
        assert_eq!(set(), Some(ActionOutcome::Failed));
        assert!(!updates.join(update_download::CONSENT).exists());
        drop(taken);
        assert_eq!(set(), Some(ActionOutcome::Done));
        assert!(update_download::consented(&updates) && !updates.join(journal::GUARD).exists());
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn update_consent_is_not_written_through_a_link() {
        let base = tmp("upd-consent-link");
        let (data, other) = (base.join("GuardianAI"), base.join("other"));
        let (logs, updates) = (data.join("logs"), data.join("updates"));
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::create_dir_all(&other).unwrap();
        journal::tests::link_dir(&other, &updates);
        assert_eq!(
            run_update_checks(true, Some(&logs), &updates, SystemTime::now()),
            fix::exit_code(ActionOutcome::Failed)
        );
        assert!(!other.join(update_download::CONSENT).exists());
        let _ = std::fs::remove_dir(&updates).or_else(|_| std::fs::remove_file(&updates));
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn rank_prefers_the_alarming_outcome() {
        assert!(rank(ActionOutcome::Failed) > rank(ActionOutcome::Done));
        assert!(rank(ActionOutcome::RolledBack) > rank(ActionOutcome::NotEffective));
    }

    #[test]
    fn clear_history_deletes_reports_and_journals_it() {
        let d = tmp("clear");
        let (logs, reports) = (d.join("logs"), d.join("reports"));
        std::fs::create_dir_all(&logs).unwrap();
        std::fs::create_dir_all(&reports).unwrap();
        let file = reports.join("report-22222222-2222-4222-8222-222222222222.json");
        std::fs::write(&file, "x").unwrap();
        // Без каталога журнала ничего не удаляется.
        let done = fix::exit_code(ActionOutcome::Done);
        assert_ne!(run_clear(None, &reports, SystemTime::now()), done);
        assert!(file.exists());
        assert_eq!(run_clear(Some(&logs), &reports, SystemTime::now()), done);
        assert!(!file.exists());
        let log = journal::read(&logs);
        assert_eq!(log.len(), 1);
        assert_eq!(log[0].action_id(), RecordedAction::ClearHistory);
        std::fs::remove_dir_all(d).unwrap();
    }
}
