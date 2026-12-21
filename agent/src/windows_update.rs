//! Проверка состояния Windows Update. Только чтение: реестр и `RtlGetVersion` — без COM, без запуска поиска и
//! установки обновлений, без сети и сторонних процессов. Модуль ничего не меняет в настройках.
//! Результат ложится в схему отчёта (T-0004) как `SecurityEvent` с компонентом `windows_update`.
//! Версию Windows и конец её поддержки определяем по номеру сборки из ядра (`RtlGetVersion`), а не по строке
//! `ProductName` (её можно подделать); редакция из реестра лишь выбирает срок и никогда не «ужесточает» вердикт.
// data-inventory: DI-004 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, Identity, RawSubject};
use guardian_shared_types::{
    Component, Error, EventKind, SecurityEvent, Severity, SUBJECT_OS_UNSUPPORTED,
    SUBJECT_REBOOT_PENDING, SUBJECT_UPDATES_ACCESS_DISABLED, SUBJECT_UPDATES_DISABLED,
    SUBJECT_UPDATES_INTERNET_BLOCKED, SUBJECT_UPDATES_PAUSED, SUBJECT_UPDATES_REDIRECTED,
    SUBJECT_UPDATE_SERVICE_DISABLED,
};

/// Последняя успешная установка обновлений старше стольких дней — «давно». Microsoft выпускает накопительные
/// обновления безопасности ежемесячно (второй вторник месяца, «Patch Tuesday»); 60 дней — два пропущенных цикла.
const STALE_UPDATE_DAYS: i64 = 60;

/// Сборка 1803 (17134) — первая, где есть служба `WaaSMedicSvc`. До неё её отсутствие штатно и сигнала не даёт.
/// Номер сборки — по данным задачи T-0085; в документации Microsoft нет страницы, где это сказано явно.
const WAAS_MEDIC_SINCE_BUILD: u32 = 17134;
/// Сколько дней действует пауза обновлений от даты начала в политике (`PauseQualityUpdatesStartTime`,
/// `PauseFeatureUpdatesStartTime`): «35 days from the specified start date»
/// (learn.microsoft.com/windows/client-management/mdm/policy-csp-update). Это верно и для функциональных обновлений:
/// «60 days» на той же странице относится к старому флагу `PauseFeatureUpdates` (Windows 10 1607); с 1703 пауза считается
/// как дата начала плюс 35 дней.
const POLICY_PAUSE_DAYS: i64 = 35;

/// Дни с 1970-01-01 для даты григорианского календаря (алгоритм days_from_civil, H. Hinnant).
const fn ymd(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

/// Срок поддержки сборки: окончание обычной поддержки для разных линеек.
struct Support {
    build: u32,
    /// Home/Pro; `Enterprise/Education`; LTSC (если у сборки есть такая линейка).
    home_pro: i64,
    enterprise: i64,
    ltsc: Option<i64>,
}

const fn s(build: u32, home_pro: i64, enterprise: i64, ltsc: Option<i64>) -> Support {
    Support {
        build,
        home_pro,
        enterprise,
        ltsc,
    }
}

/// Окончание обычной поддержки по номеру сборки: **последний день**, когда выходят обновления безопасности
/// (вторник обновлений); со следующего дня сборка не поддерживается. Сверено 2026-12-20 с официальными страницами:
/// - Home/Pro (и Pro Education, Pro for Workstations): [W10-HP] learn.microsoft.com/lifecycle/products/windows-10-home-and-pro,
///   [W11-HP] …/windows-11-home-and-pro;
/// - Enterprise/Education (и IoT Enterprise): [W10-EE] …/windows-10-enterprise-and-education,
///   [W11-EE] …/windows-11-enterprise-and-education;
/// - LTSC/LTSB: [LTSB15] …/windows-10-2015-ltsb (Extended End), [LTSB16] …/windows-10-2016-ltsb (Extended End),
///   [LTSC19] …/windows-10-enterprise-ltsc-2019 (Extended End), [LTSC21] …/windows-10-enterprise-ltsc-2021,
///   [LTSC24] …/windows-11-enterprise-ltsc-2024;
/// - сопоставление «версия → сборка» и даты Windows 11 перекрёстно: Windows release health,
///   learn.microsoft.com/windows/release-health/windows11-release-information и …/release-information (Windows 10).
///
/// Страницы Lifecycle отдают конец суток как «следующий день 06:59:59 UTC» (полночь по тихоокеанскому времени), поэтому
/// в таблице стоит предыдущая календарная дата. Столбцы: Home/Pro, Enterprise/Education, LTSC/LTSB. Расширенные
/// обновления (ESU) здесь не учитываются: их наличие службой не определяется. Сборки вне таблицы не считаются ни
/// поддерживаемыми, ни нет — вердикт «срок неизвестен» (`check_failed`); новую сборку добавляют только вместе со
/// ссылкой на первоисточник.
const SUPPORT: &[Support] = &[
    // 1507: W10-HP 2017-05-09, W10-EE 2017-05-09, LTSB15 2025-10-14.
    s(
        10240,
        ymd(2017, 5, 9),
        ymd(2017, 5, 9),
        Some(ymd(2025, 10, 14)),
    ),
    // 1511: W10-HP 2017-10-10, W10-EE 2017-10-10.
    s(10586, ymd(2017, 10, 10), ymd(2017, 10, 10), None),
    // 1607: W10-HP 2018-04-10, W10-EE 2019-04-09, LTSB16 2026-10-13.
    s(
        14393,
        ymd(2018, 4, 10),
        ymd(2019, 4, 9),
        Some(ymd(2026, 10, 13)),
    ),
    // 1703: W10-HP 2018-10-09, W10-EE 2019-10-08.
    s(15063, ymd(2018, 10, 9), ymd(2019, 10, 8), None),
    // 1709: W10-HP 2019-04-09, W10-EE 2020-10-13.
    s(16299, ymd(2019, 4, 9), ymd(2020, 10, 13), None),
    // 1803: W10-HP 2019-11-12, W10-EE 2021-05-11.
    s(17134, ymd(2019, 11, 12), ymd(2021, 5, 11), None),
    // 1809: W10-HP 2020-11-10, W10-EE 2021-05-11, LTSC19 2029-01-09.
    s(
        17763,
        ymd(2020, 11, 10),
        ymd(2021, 5, 11),
        Some(ymd(2029, 1, 9)),
    ),
    // 1903: W10-HP 2020-12-08, W10-EE 2020-12-08.
    s(18362, ymd(2020, 12, 8), ymd(2020, 12, 8), None),
    // 1909: W10-HP 2021-05-11, W10-EE 2022-05-10.
    s(18363, ymd(2021, 5, 11), ymd(2022, 5, 10), None),
    // 2004: W10-HP 2021-12-14, W10-EE 2021-12-14.
    s(19041, ymd(2021, 12, 14), ymd(2021, 12, 14), None),
    // 20H2: W10-HP 2022-05-10, W10-EE 2023-05-09.
    s(19042, ymd(2022, 5, 10), ymd(2023, 5, 9), None),
    // 21H1: W10-HP 2022-12-13, W10-EE 2022-12-13.
    s(19043, ymd(2022, 12, 13), ymd(2022, 12, 13), None),
    // 21H2: W10-HP 2023-06-13, W10-EE 2024-06-11, LTSC21 2027-01-12.
    s(
        19044,
        ymd(2023, 6, 13),
        ymd(2024, 6, 11),
        Some(ymd(2027, 1, 12)),
    ),
    // 22H2: W10-HP 2025-10-14, W10-EE 2025-10-14.
    s(19045, ymd(2025, 10, 14), ymd(2025, 10, 14), None),
    // Windows 11 21H2: W11-HP 2023-10-10, W11-EE 2024-10-08.
    s(22000, ymd(2023, 10, 10), ymd(2024, 10, 8), None),
    // 22H2: W11-HP 2024-10-08, W11-EE 2025-10-14.
    s(22621, ymd(2024, 10, 8), ymd(2025, 10, 14), None),
    // 23H2: W11-HP 2025-11-11, W11-EE 2026-11-10.
    s(22631, ymd(2025, 11, 11), ymd(2026, 11, 10), None),
    // 24H2: W11-HP 2026-10-13, W11-EE 2027-10-12, LTSC24 2029-10-09.
    s(
        26100,
        ymd(2026, 10, 13),
        ymd(2027, 10, 12),
        Some(ymd(2029, 10, 9)),
    ),
    // 25H2: W11-HP 2027-10-12, W11-EE 2028-10-10.
    s(26200, ymd(2027, 10, 12), ymd(2028, 10, 10), None),
    // 26H2: W11-HP 2028-10-10, W11-EE 2029-10-09 (release health).
    s(26300, ymd(2028, 10, 10), ymd(2029, 10, 9), None),
    // 26H1: W11-HP 2028-03-14, W11-EE 2029-03-13 (release health).
    s(28000, ymd(2028, 3, 14), ymd(2029, 3, 13), None),
];

/// Линейка редакции — только чтобы выбрать срок поддержки.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Edition {
    HomePro,
    Enterprise,
    Ltsc,
    /// Не определена или нестандартная: берём самый поздний срок — предупреждаем только когда уверены.
    Unknown,
    /// Срок известен только из других источников (IoT Enterprise LTSC, серверные редакции): ни «поддерживается»,
    /// ни «не поддерживается» не утверждаем — вердикт «срок неизвестен» (`check_failed`).
    NoTerm,
}

/// По `EditionID` из реестра. Недоверенная строка: любое неизвестное значение — `Unknown`.
pub fn edition_from_id(id: Option<&str>) -> Edition {
    let Some(id) = id else {
        return Edition::Unknown;
    };
    // Enterprise multi-session (`ServerRdsh`) — клиентская Windows, сроки как у Enterprise (release health).
    if id.starts_with("IoTEnterpriseS")
        || (id.starts_with("Server") && !id.starts_with("ServerRdsh"))
    {
        Edition::NoTerm
    } else if id.starts_with("ServerRdsh") {
        Edition::Enterprise
    } else if id.starts_with("EnterpriseS") {
        Edition::Ltsc
    } else if id.starts_with("Enterprise") || id.starts_with("Education") {
        Edition::Enterprise
    } else if id.starts_with("Core") || id.starts_with("Professional") {
        Edition::HomePro
    } else {
        Edition::Unknown
    }
}

/// Значение из реестра. «Не задано» (нет раздела или значения, `ERROR_FILE_NOT_FOUND`) и «неизвестно» (отказ в
/// доступе, неверный тип, любой иной сбой) различаются: неизвестное никогда не считается «в порядке».
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum Val<T> {
    #[default]
    Unknown,
    Unset,
    Set(T),
}

/// Сырые данные (недоверенные: любое поле может не прочитаться).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawUpdate {
    /// `RtlGetVersion`: старшая версия (10 — Windows 10 и 11) и номер сборки.
    pub major: Option<u32>,
    pub build: Option<u32>,
    pub edition: Option<String>,
    /// Политика `NoAutoUpdate` = 1.
    pub policy_no_auto_update: Option<u32>,
    /// Политика `AUOptions` (1 — «никогда не проверять»).
    pub policy_au_options: Option<u32>,
    /// Политику прочитать не удалось (отказ в доступе, неверный тип): «не задана» — это `None` выше, а не это.
    pub policy_unknown: bool,
    /// Тип запуска службы `wuauserv` (4 — отключена). `None` — не прочитано.
    pub service_start: Option<u32>,
    /// День (с 1970-01-01) последней успешной установки пакета обновления. `None` — не найдено.
    pub last_install_day: Option<i64>,
    /// Ждёт ли система перезагрузки. `None` — не удалось определить.
    pub reboot_pending: Option<bool>,
    /// Политика `AU\UseWUServer` (1 — обновления берутся со своего сервера, WSUS).
    pub use_wu_server: Val<u32>,
    /// Задан ли непустой `WUServer` / `WUStatusServer`. Сам адрес не читается: это может быть внутренний хост
    /// организации, в событие и в память службы он не попадает.
    pub wu_server_set: Val<bool>,
    pub wu_status_server_set: Val<bool>,
    /// Политика `DisableWindowsUpdateAccess` (1 — доступ к функциям Windows Update закрыт).
    pub disable_wu_access: Val<u32>,
    /// Тип запуска служб `UsoSvc` и `WaaSMedicSvc` (4 — отключена). Нет службы — неизвестно.
    pub uso_start: Val<u32>,
    pub waas_medic_start: Val<u32>,
    /// Позднейший день окончания паузы обновлений (`UX\Settings\Pause*`). `Unset` — паузы нет.
    pub pause_end_day: Val<i64>,
    /// Политики паузы (`HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate`): флаги `PauseFeatureUpdates`,
    /// `PauseQualityUpdates` (DWORD, 1 — пауза) и даты начала `Pause*UpdatesStartTime` (строка `yyyy-mm-dd`).
    pub policy_pause_feature: Val<u32>,
    pub policy_pause_quality: Val<u32>,
    pub policy_pause_feature_start: Val<i64>,
    pub policy_pause_quality_start: Val<i64>,
    /// Политика `DoNotConnectToWindowsUpdateInternetLocations` (1 — не ходить на публичные адреса Windows Update).
    pub do_not_connect_internet: Val<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OsSupport {
    Supported,
    Unsupported,
    Unknown,
}

fn os_support(raw: &RawUpdate, today: i64) -> OsSupport {
    let (Some(major), Some(build)) = (raw.major, raw.build) else {
        return OsSupport::Unknown;
    };
    if major < 10 {
        return OsSupport::Unsupported; // Windows 7 / 8.1 и старше: поддержка закончилась давно.
    }
    let Some(row) = SUPPORT.iter().find(|r| r.build == build) else {
        return OsSupport::Unknown;
    };
    let end = match edition_from_id(raw.edition.as_deref()) {
        Edition::NoTerm => return OsSupport::Unknown,
        Edition::HomePro => row.home_pro,
        Edition::Enterprise => row.enterprise,
        Edition::Ltsc => row.ltsc.unwrap_or(row.enterprise),
        Edition::Unknown => row.ltsc.unwrap_or(0).max(row.enterprise).max(row.home_pro),
    };
    if today > end {
        OsSupport::Unsupported
    } else {
        OsSupport::Supported
    }
}

/// День с начала эпохи из метки `YYYY-MM-DDT…Z`.
fn day_of(ts: &str) -> Option<i64> {
    let b = ts.as_bytes();
    if b.len() < 10 || b[4] != b'-' || b[7] != b'-' {
        return None;
    }
    let n = |r: std::ops::Range<usize>| ts.get(r)?.parse::<i64>().ok();
    let (y, m, d) = (n(0..4)?, n(5..7)?, n(8..10)?);
    ((1..=12).contains(&m) && (1..=31).contains(&d)).then_some(ymd(y, m, d))
}

/// День окончания паузы по политике: флаг и дата начала. Просроченная пауза — `Unset` (не действует). Флаг 1 без
/// читаемой даты, нечитаемое значение и дата из будущего (позже завтрашнего дня) — `Unknown`: срок неизвестен.
/// Дата начала без флага тоже задаёт паузу: страница политики сама рекомендует именно её (Windows 10 1703 и новее).
fn policy_pause_end(flag: Val<u32>, start: Val<i64>, today: Option<i64>) -> Val<i64> {
    match (start, flag) {
        (Val::Unknown, _) => Val::Unknown,
        (Val::Set(d), _) => match today {
            Some(t) if d > t + 1 => Val::Unknown,
            _ => Val::Set(d + POLICY_PAUSE_DAYS),
        },
        (Val::Unset, Val::Set(0) | Val::Unset) => Val::Unset,
        // Флаг 1 без даты, нечитаемый или странный флаг (не 0 и не 1).
        (Val::Unset, _) => Val::Unknown,
    }
}

impl RawUpdate {
    /// Находки в формате схемы. Исправное состояние — пустой список. `now` — метка `…Z`; `new_id` даёт UUID
    /// события (оба — от вызывающего: модуль сам не ходит за временем и случайностью).
    pub fn to_events(
        &self,
        now: &str,
        mut new_id: impl FnMut() -> String,
    ) -> Result<Vec<SecurityEvent>, Error> {
        let today = day_of(now);
        let mut found: Vec<(EventKind, Severity, Option<&str>)> = Vec::new();
        // Хоть одно не определившееся поле — это «не проверено», а не «всё в порядке».
        let mut unknown = false;

        let support = today.map_or(OsSupport::Unknown, |t| os_support(self, t));
        match support {
            OsSupport::Unsupported => found.push((
                EventKind::ProtectionStateChanged,
                Severity::High,
                Some(SUBJECT_OS_UNSUPPORTED),
            )),
            OsSupport::Unknown => unknown = true,
            OsSupport::Supported => {}
        }

        unknown |= self.policy_unknown;
        match self.service_start {
            None => unknown = true,
            Some(start) => {
                let off = start == 4
                    || self.policy_no_auto_update == Some(1)
                    || self.policy_au_options == Some(1);
                if off {
                    found.push((
                        EventKind::ProtectionStateChanged,
                        Severity::High,
                        Some(SUBJECT_UPDATES_DISABLED),
                    ));
                }
            }
        }

        // Перенаправление на свой сервер: UseWUServer = 1 и задан непустой WUServer/WUStatusServer. Адрес не читаем.
        match self.use_wu_server {
            Val::Unknown => unknown = true,
            Val::Set(1) => match (self.wu_server_set, self.wu_status_server_set) {
                (Val::Set(true), _) | (_, Val::Set(true)) => found.push((
                    EventKind::ProtectionStateChanged,
                    Severity::Medium,
                    Some(SUBJECT_UPDATES_REDIRECTED),
                )),
                (Val::Unknown, _) | (_, Val::Unknown) => unknown = true,
                _ => {}
            },
            Val::Set(_) | Val::Unset => {}
        }
        match self.disable_wu_access {
            Val::Unknown => unknown = true,
            Val::Set(1) => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Medium,
                Some(SUBJECT_UPDATES_ACCESS_DISABLED),
            )),
            Val::Set(_) | Val::Unset => {}
        }
        // Политика «не ходить на публичные адреса» действует только при своём сервере обновлений (документация
        // «Do not connect to any Windows Update Internet locations»): без UseWUServer = 1 это не находка.
        match (self.do_not_connect_internet, self.use_wu_server) {
            (Val::Unknown, _) => unknown = true,
            (Val::Set(n), _) if n > 1 => unknown = true, // странное значение
            (Val::Set(1), Val::Set(1)) => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Low,
                Some(SUBJECT_UPDATES_INTERNET_BLOCKED),
            )),
            _ => {}
        }
        // Служба не найдена (`Unset`) — неизвестно: на поддерживаемой Windows обе службы есть. Исключение — `WaaSMedicSvc`
        // на сборках до 1803: её там нет штатно. Номер сборки не прочитан — вывода не делаем и проверку не скрываем.
        let medic_may_be_absent = self.build.is_some_and(|b| b < WAAS_MEDIC_SINCE_BUILD);
        let svc = [self.uso_start, self.waas_medic_start];
        if self.uso_start == Val::Unknown
            || self.uso_start == Val::Unset
            || self.waas_medic_start == Val::Unknown
            || (self.waas_medic_start == Val::Unset && !medic_may_be_absent)
        {
            unknown = true;
        }
        if svc.contains(&Val::Set(4)) {
            found.push((
                EventKind::ProtectionStateChanged,
                Severity::High,
                Some(SUBJECT_UPDATE_SERVICE_DISABLED),
            ));
        }
        // Пауза из «Параметров» и из политик. Действующая пауза не скрывается нечитаемым соседним значением.
        let pauses = [
            self.pause_end_day,
            policy_pause_end(
                self.policy_pause_feature,
                self.policy_pause_feature_start,
                today,
            ),
            policy_pause_end(
                self.policy_pause_quality,
                self.policy_pause_quality_start,
                today,
            ),
        ];
        let mut paused = false;
        for p in pauses {
            match (p, today) {
                (Val::Unknown, _) | (Val::Set(_), None) => unknown = true,
                (Val::Set(end), Some(t)) if end >= t => paused = true,
                _ => {}
            }
        }
        if paused {
            found.push((
                EventKind::ProtectionStateChanged,
                Severity::Low,
                Some(SUBJECT_UPDATES_PAUSED),
            ));
        }

        match (self.last_install_day, today) {
            (Some(last), Some(t)) if t - last >= STALE_UPDATE_DAYS => {
                found.push((EventKind::UpdateMissing, Severity::Medium, None))
            }
            (Some(_), Some(_)) => {}
            _ => unknown = true,
        }

        match self.reboot_pending {
            Some(true) => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Low,
                Some(SUBJECT_REBOOT_PENDING),
            )),
            Some(false) => {}
            None => unknown = true,
        }

        if unknown {
            found.push((EventKind::CheckFailed, Severity::Info, None));
        }
        found
            .into_iter()
            .map(|(kind, sev, subject)| event(kind, sev, subject, now, new_id()))
            .collect()
    }
}

fn event(
    kind: EventKind,
    sev: Severity,
    subject: Option<&str>,
    now: &str,
    id: String,
) -> Result<SecurityEvent, Error> {
    let subject = subject.map(|n| RawSubject {
        name: n.to_owned(),
        publisher: None,
        path: None,
    });
    // `anonymized: true` ставит только `anonymize::event`; subject — наша константа, путей и имён нет.
    anonymize::event(
        id,
        now.to_owned(),
        kind,
        Component::WindowsUpdate,
        sev,
        subject,
        &Identity::default(),
    )
}

/// Результат чтения → события. Сбой чтения не теряется: вместо пустого списка — событие «не удалось проверить»
/// (текст ошибки в событие не попадает).
pub fn events_from_check<E>(
    result: Result<RawUpdate, E>,
    now: &str,
    mut new_id: impl FnMut() -> String,
) -> Result<Vec<SecurityEvent>, Error> {
    match result {
        Ok(r) => r.to_events(now, new_id),
        Err(_) => Ok(vec![event(
            EventKind::CheckFailed,
            Severity::Info,
            None,
            now,
            new_id(),
        )?]),
    }
}

#[cfg(windows)]
pub use win::collect;

#[cfg(windows)]
mod win {
    use super::*;
    use std::io;
    use std::mem::zeroed;
    use std::ptr::null_mut;
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    };
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    const NT_CURRENT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    const POLICY_AU: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    const POLICY_WU: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    const UX_SETTINGS: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
    const USOSVC: &str = r"SYSTEM\CurrentControlSet\Services\UsoSvc";
    const WAASMEDICSVC: &str = r"SYSTEM\CurrentControlSet\Services\WaaSMedicSvc";
    const WUAUSERV: &str = r"SYSTEM\CurrentControlSet\Services\wuauserv";
    const AUTO_UPDATE: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update";
    const CBS: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing";
    const CBS_PACKAGES: &str =
        r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages";
    /// Верхняя граница числа пакетов CBS при обходе (на обычной системе — несколько тысяч).
    const MAX_KEYS: u32 = 50_000;
    /// `CurrentState` пакета CBS «установлен».
    const CBS_INSTALLED: u32 = 112;
    /// Дней между 1601-01-01 (эпоха FILETIME) и 1970-01-01.
    const FILETIME_DAYS_TO_UNIX: i64 = 134_774;
    const ERROR_FILE_NOT_FOUND_RC: u32 = 2;

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn from_wide(w: &[u16]) -> String {
        let n = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..n])
    }

    /// Открывает раздел HKLM на чтение; `Err(код)` — код ошибки Win32.
    fn open(path: &str) -> Result<HKEY, u32> {
        let p = wide(path);
        let mut k: HKEY = null_mut();
        // SAFETY: p заканчивается нулём, k — выходной параметр; ключ закрывается вызывающим.
        let rc = unsafe {
            RegOpenKeyExW(
                HKEY_LOCAL_MACHINE,
                p.as_ptr(),
                0,
                KEY_READ | KEY_WOW64_64KEY,
                &mut k,
            )
        };
        if rc == ERROR_SUCCESS {
            Ok(k)
        } else {
            Err(rc)
        }
    }

    fn dword(key: HKEY, name: &str) -> Option<u32> {
        let (mut v, mut size, mut ty) = (0u32, 4u32, 0u32);
        let n = wide(name);
        // SAFETY: v — буфер на 4 байта.
        let rc = unsafe {
            RegQueryValueExW(
                key,
                n.as_ptr(),
                null_mut(),
                &mut ty,
                (&mut v as *mut u32).cast(),
                &mut size,
            )
        };
        (rc == ERROR_SUCCESS && ty == REG_DWORD).then_some(v)
    }

    fn string(key: HKEY, name: &str) -> Option<String> {
        let mut buf = [0u16; 128];
        let mut size = (buf.len() * 2) as u32;
        let mut ty = 0u32;
        let n = wide(name);
        // SAFETY: buf/size/ty валидны, size — размер buf в байтах.
        let rc = unsafe {
            RegQueryValueExW(
                key,
                n.as_ptr(),
                null_mut(),
                &mut ty,
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        (rc == ERROR_SUCCESS && ty == REG_SZ)
            .then(|| from_wide(&buf[..(size as usize / 2).min(buf.len())]))
    }

    /// Значение DWORD из раздела; нет раздела или значения — `None`.
    fn dword_at(path: &str, name: &str) -> Option<u32> {
        let k = open(path).ok()?;
        let v = dword(k, name);
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        v
    }

    /// Политика: `Ok(None)` — не задана (нет раздела или значения), `Ok(Some)` — DWORD, `Err` — отказ в доступе,
    /// неверный тип или иной сбой («неизвестно», а не «не задана»).
    fn policy_dword(name: &str) -> Result<Option<u32>, ()> {
        let k = match open(POLICY_AU) {
            Ok(k) => k,
            Err(ERROR_FILE_NOT_FOUND_RC) => return Ok(None),
            Err(_) => return Err(()),
        };
        let (mut v, mut size, mut ty) = (0u32, 4u32, 0u32);
        let n = wide(name);
        // SAFETY: v — буфер на 4 байта.
        let rc = unsafe {
            RegQueryValueExW(
                k,
                n.as_ptr(),
                null_mut(),
                &mut ty,
                (&mut v as *mut u32).cast(),
                &mut size,
            )
        };
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        match rc {
            ERROR_SUCCESS if ty == REG_DWORD => Ok(Some(v)),
            ERROR_FILE_NOT_FOUND_RC => Ok(None),
            _ => Err(()),
        }
    }

    /// Читает значение в `buf` (пустой `buf` — только тип и размер). `Ok(None)` — нет раздела или значения,
    /// `Err` — любой иной сбой (в том числе `ERROR_MORE_DATA`).
    fn query(path: &str, name: &str, buf: &mut [u8]) -> Result<Option<(u32, u32)>, ()> {
        let k = match open(path) {
            Ok(k) => k,
            Err(ERROR_FILE_NOT_FOUND_RC) => return Ok(None),
            Err(_) => return Err(()),
        };
        let n = wide(name);
        let (mut ty, mut size) = (0u32, buf.len() as u32);
        let data = if buf.is_empty() {
            null_mut()
        } else {
            buf.as_mut_ptr()
        };
        // SAFETY: data либо null, либо указывает на buf из size байт; n заканчивается нулём.
        let rc = unsafe { RegQueryValueExW(k, n.as_ptr(), null_mut(), &mut ty, data, &mut size) };
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        match rc {
            ERROR_SUCCESS => Ok(Some((ty, size))),
            ERROR_FILE_NOT_FOUND_RC => Ok(None),
            _ => Err(()),
        }
    }

    fn read_dword(path: &str, name: &str) -> Val<u32> {
        let mut b = [0u8; 4];
        match query(path, name, &mut b) {
            Ok(None) => Val::Unset,
            Ok(Some((REG_DWORD, 4))) => Val::Set(u32::from_le_bytes(b)),
            _ => Val::Unknown,
        }
    }

    /// Задана ли непустая строка. Содержимое не читается — только тип и размер.
    fn read_nonempty(path: &str, name: &str) -> Val<bool> {
        match query(path, name, &mut []) {
            Ok(None) => Val::Unset,
            // Размер в байтах включает завершающий ноль (2 байта у UTF-16).
            Ok(Some((REG_SZ | REG_EXPAND_SZ, size))) => Val::Set(size > 2),
            _ => Val::Unknown,
        }
    }

    /// Строка-метка времени `YYYY-MM-DDT…` → день с начала эпохи. Нечитаемое или неразобранное — неизвестно.
    fn read_day(path: &str, name: &str) -> Val<i64> {
        let mut b = [0u8; 128];
        match query(path, name, &mut b) {
            Ok(None) => Val::Unset,
            Ok(Some((REG_SZ, size))) => {
                let n = (size as usize).min(b.len()) / 2;
                let w: Vec<u16> = (0..n)
                    .map(|i| u16::from_le_bytes([b[2 * i], b[2 * i + 1]]))
                    .collect();
                day_of(&from_wide(&w)).map_or(Val::Unknown, Val::Set)
            }
            _ => Val::Unknown,
        }
    }

    /// Позднейший конец паузы по трём значениям; любое неизвестное делает итог неизвестным.
    fn pause_end() -> Val<i64> {
        let vals = [
            "PauseUpdatesExpiryTime",
            "PauseFeatureUpdatesEndTime",
            "PauseQualityUpdatesEndTime",
        ]
        .map(|n| read_day(UX_SETTINGS, n));
        if vals.contains(&Val::Unknown) {
            return Val::Unknown;
        }
        vals.iter()
            .filter_map(|v| if let Val::Set(d) = v { Some(*d) } else { None })
            .max()
            .map_or(Val::Unset, Val::Set)
    }

    /// Есть ли раздел: `Some(false)` — его нет (штатно), `None` — не удалось определить (например, нет доступа).
    fn key_exists(path: &str) -> Option<bool> {
        match open(path) {
            Ok(k) => {
                // SAFETY: k открыт выше.
                unsafe { RegCloseKey(k) };
                Some(true)
            }
            Err(ERROR_FILE_NOT_FOUND_RC) => Some(false),
            Err(_) => None,
        }
    }

    /// `(старшая версия, сборка)` из ядра.
    fn os_version() -> Option<(u32, u32)> {
        // SAFETY: структура обнулена, размер указан; RtlGetVersion только заполняет её.
        let mut v: OSVERSIONINFOW = unsafe { zeroed() };
        v.dwOSVersionInfoSize = size_of::<OSVERSIONINFOW>() as u32;
        // SAFETY: v валидна на время вызова.
        let status = unsafe { RtlGetVersion(&mut v) };
        (status >= 0).then_some((v.dwMajorVersion, v.dwBuildNumber))
    }

    /// День последней установки ежемесячного накопительного обновления: установленные пакеты CBS
    /// `Package_for_RollupFix*`. Пакеты .NET и стека обслуживания не считаются: свежий .NET не должен делать
    /// проверку «зелёной». `None` — раздела нет или подходящих пакетов не найдено.
    fn last_install_day() -> Option<i64> {
        let k = open(CBS_PACKAGES).ok()?;
        let mut best: Option<u64> = None;
        for i in 0..MAX_KEYS {
            let mut name = [0u16; 256];
            let mut len = name.len() as u32;
            // SAFETY: name/len валидны; остальные выходные параметры не нужны.
            let rc = unsafe {
                RegEnumKeyExW(
                    k,
                    i,
                    name.as_mut_ptr(),
                    &mut len,
                    null_mut(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                break;
            }
            if rc != ERROR_SUCCESS {
                continue;
            }
            let sub = from_wide(&name[..len as usize]);
            if !sub.starts_with("Package_for_RollupFix") {
                continue;
            }
            let Ok(pk) = open(&format!("{CBS_PACKAGES}\\{sub}")) else {
                continue;
            };
            if dword(pk, "CurrentState") == Some(CBS_INSTALLED) {
                if let (Some(hi), Some(lo)) =
                    (dword(pk, "InstallTimeHigh"), dword(pk, "InstallTimeLow"))
                {
                    best = best.max(Some((u64::from(hi) << 32) | u64::from(lo)));
                }
            }
            // SAFETY: pk открыт выше.
            unsafe { RegCloseKey(pk) };
        }
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        // FILETIME — 100-нс интервалы с 1601 г.; в сутках 864·10⁹ таких интервалов.
        best.map(|t| (t / 864_000_000_000) as i64 - FILETIME_DAYS_TO_UNIX)
    }

    /// Читает состояние Windows Update. Ошибка — только если не прочиталось вообще ничего осмысленного;
    /// отдельные нечитаемые поля остаются `None` и дают событие «не удалось проверить».
    pub fn collect() -> io::Result<RawUpdate> {
        let version = os_version();
        let nt = open(NT_CURRENT).ok();
        let edition = nt.and_then(|k| string(k, "EditionID"));
        if let Some(k) = nt {
            // SAFETY: k открыт выше.
            unsafe { RegCloseKey(k) };
        }
        let service_start = dword_at(WUAUSERV, "Start");
        if version.is_none() && service_start.is_none() {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        let reboot = [
            key_exists(&format!("{AUTO_UPDATE}\\RebootRequired")),
            key_exists(&format!("{CBS}\\RebootPending")),
        ];
        let no_auto = policy_dword("NoAutoUpdate");
        let au_options = policy_dword("AUOptions");
        Ok(RawUpdate {
            major: version.map(|v| v.0),
            build: version.map(|v| v.1),
            edition,
            policy_no_auto_update: no_auto.unwrap_or(None),
            policy_au_options: au_options.unwrap_or(None),
            policy_unknown: no_auto.is_err() || au_options.is_err(),
            service_start,
            use_wu_server: read_dword(POLICY_AU, "UseWUServer"),
            wu_server_set: read_nonempty(POLICY_WU, "WUServer"),
            wu_status_server_set: read_nonempty(POLICY_WU, "WUStatusServer"),
            disable_wu_access: read_dword(POLICY_WU, "DisableWindowsUpdateAccess"),
            uso_start: read_dword(USOSVC, "Start"),
            waas_medic_start: read_dword(WAASMEDICSVC, "Start"),
            pause_end_day: pause_end(),
            policy_pause_feature: read_dword(POLICY_WU, "PauseFeatureUpdates"),
            policy_pause_quality: read_dword(POLICY_WU, "PauseQualityUpdates"),
            policy_pause_feature_start: read_day(POLICY_WU, "PauseFeatureUpdatesStartTime"),
            policy_pause_quality_start: read_day(POLICY_WU, "PauseQualityUpdatesStartTime"),
            do_not_connect_internet: read_dword(
                POLICY_WU,
                "DoNotConnectToWindowsUpdateInternetLocations",
            ),
            last_install_day: last_install_day(),
            reboot_pending: if reboot.contains(&Some(true)) {
                Some(true)
            } else if reboot.contains(&None) {
                None
            } else {
                Some(false)
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: &str = "2026-12-20T10:00:00Z";

    fn today() -> i64 {
        day_of(NOW).unwrap()
    }

    /// Здоровая Windows 11 24H2 Home/Pro (поддержка до 2026-10-13 — на «сегодня» уже закончилась, поэтому берём
    /// 25H2, 26200, до 2027-10-12).
    fn healthy() -> RawUpdate {
        RawUpdate {
            major: Some(10),
            build: Some(26200),
            edition: Some("Professional".into()),
            policy_no_auto_update: None,
            policy_au_options: None,
            policy_unknown: false,
            use_wu_server: Val::Unset,
            wu_server_set: Val::Unset,
            wu_status_server_set: Val::Unset,
            disable_wu_access: Val::Unset,
            uso_start: Val::Set(3),
            waas_medic_start: Val::Set(3),
            pause_end_day: Val::Unset,
            policy_pause_feature: Val::Unset,
            policy_pause_quality: Val::Unset,
            policy_pause_feature_start: Val::Unset,
            policy_pause_quality_start: Val::Unset,
            do_not_connect_internet: Val::Unset,
            service_start: Some(3),
            last_install_day: Some(today() - 5),
            reboot_pending: Some(false),
        }
    }

    fn events(r: &RawUpdate) -> Vec<(EventKind, Severity, Option<String>)> {
        let mut n = 0u32;
        r.to_events(NOW, || {
            n += 1;
            format!("00000000-0000-4000-8000-{n:012}")
        })
        .expect("события проходят схему")
        .iter()
        .map(|e| {
            (
                e.kind(),
                e.severity(),
                e.subject().map(|s| s.name().to_owned()),
            )
        })
        .collect()
    }

    /// Метки событий; сбой проверки (kind `check_failed`, subject нет) — условная метка `CHECK_FAILED`.
    const CHECK_FAILED: &str = "<check_failed>";

    fn subjects(r: &RawUpdate) -> Vec<String> {
        events(r)
            .into_iter()
            .filter_map(|e| {
                if e.0 == EventKind::CheckFailed {
                    Some(CHECK_FAILED.to_owned())
                } else {
                    e.2
                }
            })
            .collect()
    }

    #[test]
    fn ymd_matches_known_dates() {
        assert_eq!(ymd(1970, 1, 1), 0);
        assert_eq!(ymd(2000, 3, 1), 11_017);
        assert_eq!(ymd(2026, 12, 20), 20_807);
        assert_eq!(day_of(NOW), Some(20_807));
        assert_eq!(day_of("вчера"), None);
    }

    #[test]
    fn healthy_has_no_findings() {
        assert!(events(&healthy()).is_empty());
    }

    #[test]
    fn disabled_by_policy_or_service() {
        for f in [
            |r: &mut RawUpdate| r.policy_no_auto_update = Some(1),
            |r: &mut RawUpdate| r.policy_au_options = Some(1),
            |r: &mut RawUpdate| r.service_start = Some(4),
        ] {
            let mut r = healthy();
            f(&mut r);
            assert_eq!(subjects(&r), [SUBJECT_UPDATES_DISABLED]);
        }
        // Политика «уведомлять» (2) и NoAutoUpdate=0 — не выключено.
        let mut r = healthy();
        r.policy_au_options = Some(2);
        r.policy_no_auto_update = Some(0);
        assert!(events(&r).is_empty());
    }

    #[test]
    fn stale_after_threshold() {
        let mut r = healthy();
        r.last_install_day = Some(today() - (STALE_UPDATE_DAYS - 1));
        assert!(events(&r).is_empty());
        r.last_install_day = Some(today() - STALE_UPDATE_DAYS);
        assert_eq!(
            events(&r),
            [(EventKind::UpdateMissing, Severity::Medium, None)]
        );
    }

    #[test]
    fn reboot_pending_is_low() {
        let mut r = healthy();
        r.reboot_pending = Some(true);
        assert_eq!(
            events(&r),
            [(
                EventKind::ProtectionStateChanged,
                Severity::Low,
                Some(SUBJECT_REBOOT_PENDING.into())
            )]
        );
    }

    #[test]
    fn unsupported_by_build_not_by_product_name() {
        // Windows 10 22H2, поддержка закончилась 2025-10-14; строка ProductName в расчёте не участвует.
        let mut r = healthy();
        r.build = Some(19045);
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED]);
        // Windows 7 / 8.1.
        r.major = Some(6);
        r.build = Some(7601);
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED]);
    }

    #[test]
    fn edition_selects_the_term_and_unknown_never_over_claims() {
        let mut r = healthy();
        // 22631 (23H2): Home/Pro закончилась 2025-11-11, Enterprise — 2026-11-10: обе уже в прошлом.
        r.build = Some(22631);
        for e in ["Professional", "Enterprise", "Education", "Foo"] {
            r.edition = Some(e.into());
            assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED], "{e}");
        }
        // 26100 (24H2): Home/Pro закончилась 2026-10-13, Enterprise ещё поддерживается до 2027-10-12.
        r.build = Some(26100);
        r.edition = Some("Core".into());
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED]);
        for e in ["Enterprise", "EnterpriseS", "IoTEnterprise", "Unknown?"] {
            r.edition = Some(e.into());
            assert!(events(&r).is_empty(), "{e}");
        }
        r.edition = None;
        assert!(events(&r).is_empty());
        // LTSC 2019 (17763) поддерживается дольше обычных редакций.
        r.build = Some(17763);
        r.edition = Some("EnterpriseS".into());
        assert!(events(&r).is_empty());
        r.edition = Some("Professional".into());
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED]);
    }

    #[test]
    fn unknown_inputs_are_check_failed_once() {
        let check = |r: &RawUpdate| {
            let ev = events(r);
            assert_eq!(ev.len(), 1, "{ev:?}");
            assert_eq!(ev[0].1, Severity::Info);
            assert_eq!(ev[0].0, EventKind::CheckFailed);
            assert_eq!(ev[0].2, None);
        };
        check(&RawUpdate::default());
        let mut r = healthy();
        r.build = Some(30000); // сборка новее таблицы
        check(&r);
        r = healthy();
        r.last_install_day = None;
        check(&r);
        r = healthy();
        r.service_start = None;
        check(&r);
        r = healthy();
        r.reboot_pending = None;
        check(&r);
    }

    #[test]
    fn read_failure_becomes_check_failed_event() {
        let ev = events_from_check::<()>(Err(()), NOW, || {
            "00000000-0000-4000-8000-000000000001".into()
        })
        .unwrap();
        assert_eq!(ev.len(), 1);
        assert_eq!(ev[0].kind(), EventKind::CheckFailed);
        assert!(ev[0].subject().is_none());
        assert_eq!(ev[0].component(), Component::WindowsUpdate);
    }

    #[test]
    fn unreadable_policy_is_check_failed_not_healthy() {
        let mut r = healthy();
        r.policy_unknown = true;
        assert_eq!(subjects(&r), [CHECK_FAILED]);
        // «Не задана» (None без policy_unknown) — штатно, находок нет.
        r.policy_unknown = false;
        assert!(events(&r).is_empty());
    }

    #[test]
    fn iot_ltsc_and_server_editions_have_unknown_term() {
        let mut r = healthy();
        r.build = Some(19044);
        for e in [
            "IoTEnterpriseS",
            "ServerStandard",
            "ServerDatacenter",
            "ServerRdsh1",
        ] {
            r.edition = Some(e.into());
            let expect = if e == "ServerRdsh1" {
                // Enterprise multi-session: срок как у Enterprise (2024-06-11) — уже в прошлом.
                vec![SUBJECT_OS_UNSUPPORTED]
            } else {
                vec![CHECK_FAILED]
            };
            assert_eq!(subjects(&r), expect, "{e}");
        }
    }

    #[test]
    fn redirect_to_own_server_is_flagged_without_address() {
        let mut r = healthy();
        r.use_wu_server = Val::Set(1);
        r.wu_server_set = Val::Set(true);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_REDIRECTED]);
        // Только WUStatusServer тоже считается.
        r.wu_server_set = Val::Unset;
        r.wu_status_server_set = Val::Set(true);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_REDIRECTED]);
        // UseWUServer = 0 или пустой/незаданный адрес — не перенаправлено.
        r.use_wu_server = Val::Set(0);
        assert!(events(&r).is_empty());
        r.use_wu_server = Val::Set(1);
        r.wu_status_server_set = Val::Set(false);
        assert!(events(&r).is_empty());
        // Нечитаемый адрес при включённом флаге — неизвестно; нечитаемый флаг — тоже.
        r.wu_server_set = Val::Unknown;
        assert_eq!(subjects(&r), [CHECK_FAILED]);
        r = healthy();
        r.use_wu_server = Val::Unknown;
        assert_eq!(subjects(&r), [CHECK_FAILED]);
    }

    #[test]
    fn disabled_access_policy() {
        let mut r = healthy();
        r.disable_wu_access = Val::Set(1);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_ACCESS_DISABLED]);
        r.disable_wu_access = Val::Set(0);
        assert!(events(&r).is_empty());
        r.disable_wu_access = Val::Unknown;
        assert_eq!(subjects(&r), [CHECK_FAILED]);
    }

    #[test]
    fn disabled_update_services() {
        for f in [
            |r: &mut RawUpdate| r.uso_start = Val::Set(4),
            |r: &mut RawUpdate| r.waas_medic_start = Val::Set(4),
        ] {
            let mut r = healthy();
            f(&mut r);
            assert_eq!(subjects(&r), [SUBJECT_UPDATE_SERVICE_DISABLED]);
        }
        // Обе отключены — одно событие. Нет службы или нечитаемо — неизвестно.
        let mut r = healthy();
        r.uso_start = Val::Set(4);
        r.waas_medic_start = Val::Set(4);
        assert_eq!(subjects(&r), [SUBJECT_UPDATE_SERVICE_DISABLED]);
        for v in [Val::Unset, Val::Unknown] {
            let mut r = healthy();
            r.waas_medic_start = v;
            assert_eq!(subjects(&r), [CHECK_FAILED]);
        }
    }

    #[test]
    fn pause_active_expired_and_unknown() {
        let mut r = healthy();
        r.pause_end_day = Val::Set(today() + 10);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_PAUSED]);
        r.pause_end_day = Val::Set(today());
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_PAUSED]);
        r.pause_end_day = Val::Set(today() - 1); // пауза истекла
        assert!(events(&r).is_empty());
        r.pause_end_day = Val::Unknown;
        assert_eq!(subjects(&r), [CHECK_FAILED]);
    }

    #[test]
    fn policy_pause_active_expired_and_unknown() {
        let d = |n: i64| Val::Set(today() + n);
        // Флаг + дата начала: пауза 35 дней от даты. Проверяем и «качество», и «функции».
        type Set = fn(&mut RawUpdate, Val<u32>, Val<i64>);
        let setters: [Set; 2] = [
            |r, f, s| {
                r.policy_pause_quality = f;
                r.policy_pause_quality_start = s;
            },
            |r, f, s| {
                r.policy_pause_feature = f;
                r.policy_pause_feature_start = s;
            },
        ];
        for set in setters {
            let mut r = healthy();
            set(&mut r, Val::Set(1), d(-10));
            assert_eq!(subjects(&r), [SUBJECT_UPDATES_PAUSED]);
            set(&mut r, Val::Set(1), d(-POLICY_PAUSE_DAYS)); // последний день паузы
            assert_eq!(subjects(&r), [SUBJECT_UPDATES_PAUSED]);
            set(&mut r, Val::Set(1), d(-POLICY_PAUSE_DAYS - 1)); // просрочена: не пауза
            assert!(events(&r).is_empty());
            set(&mut r, Val::Unset, d(-1)); // только дата — тоже пауза
            assert_eq!(subjects(&r), [SUBJECT_UPDATES_PAUSED]);
            // Флаг без даты, нечитаемый флаг или дата, дата из будущего, странный флаг — «не удалось проверить».
            for (f, s) in [
                (Val::Set(1), Val::Unset),
                (Val::Unknown, Val::Unset),
                (Val::Set(7), Val::Unset),
                (Val::Set(1), Val::Unknown),
                (Val::Set(1), d(30)),
            ] {
                set(&mut r, f, s);
                assert_eq!(subjects(&r), [CHECK_FAILED], "{f:?} {s:?}");
            }
            // Флаг 0 без даты — паузы нет.
            set(&mut r, Val::Set(0), Val::Unset);
            assert!(events(&r).is_empty());
        }
        // Действующая пауза не скрывается нечитаемым соседним значением.
        let mut r = healthy();
        r.policy_pause_quality = Val::Set(1);
        r.policy_pause_quality_start = d(-1);
        r.policy_pause_feature = Val::Unknown;
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_PAUSED, CHECK_FAILED]);
        // Обе паузы (политика и «Параметры») — одно событие.
        r = healthy();
        r.pause_end_day = Val::Set(today() + 3);
        r.policy_pause_quality = Val::Set(1);
        r.policy_pause_quality_start = d(-1);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_PAUSED]);
    }

    #[test]
    fn no_internet_locations_policy_needs_own_server() {
        let mut r = healthy();
        r.do_not_connect_internet = Val::Set(1);
        // Без своего сервера политика не действует (документация) — не находка.
        assert!(events(&r).is_empty());
        r.use_wu_server = Val::Set(1);
        r.wu_server_set = Val::Set(true);
        assert_eq!(
            subjects(&r),
            [SUBJECT_UPDATES_REDIRECTED, SUBJECT_UPDATES_INTERNET_BLOCKED]
        );
        r.do_not_connect_internet = Val::Set(0);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_REDIRECTED]);
        // Нечитаемое или странное значение — «не удалось проверить».
        for v in [Val::Unknown, Val::Set(2)] {
            let mut r = healthy();
            r.do_not_connect_internet = v;
            assert_eq!(subjects(&r), [CHECK_FAILED]);
        }
    }

    #[test]
    fn missing_waas_medic_is_normal_before_1803_only() {
        let mut r = healthy();
        r.waas_medic_start = Val::Unset;
        // Новая сборка: службы нет — неизвестно.
        assert_eq!(subjects(&r), [CHECK_FAILED]);
        // До 1803 (17134) службы нет штатно (10240 — 1507, 15063 — 1703); других проблем нет — только «срок поддержки» этих сборок давно вышел.
        for b in [10240, 15063] {
            r.build = Some(b);
            assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED], "{b}");
        }
        r.build = Some(17134);
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED, CHECK_FAILED]);
        // Номер сборки не прочитан — вывода не делаем, проверку не скрываем.
        r.build = None;
        assert_eq!(subjects(&r), [CHECK_FAILED]);
        // Нечитаемая служба — неизвестно и на старой сборке; отключённая UsoSvc ловится как раньше.
        r.build = Some(10240);
        r.waas_medic_start = Val::Unknown;
        assert!(subjects(&r).contains(&CHECK_FAILED.to_owned()));
        r.waas_medic_start = Val::Unset;
        r.uso_start = Val::Set(4);
        assert!(subjects(&r).contains(&SUBJECT_UPDATE_SERVICE_DISABLED.to_owned()));
    }

    #[test]
    fn last_supported_day_is_still_supported() {
        // Windows 10 22H2: последний день обновлений 2025-10-14 (W10-HP).
        let mut r = healthy();
        r.build = Some(19045);
        let at = |r: &RawUpdate, day: i64| os_support(r, day);
        assert_eq!(at(&r, ymd(2025, 10, 14)), OsSupport::Supported);
        assert_eq!(at(&r, ymd(2025, 10, 15)), OsSupport::Unsupported);
        // Новейшие сборки из release health поддерживаются, а не «неизвестны».
        for b in [26200, 26300, 28000] {
            r.build = Some(b);
            assert_eq!(at(&r, today()), OsSupport::Supported, "{b}");
        }
    }

    #[test]
    fn bad_timestamp_is_rejected_by_schema() {
        assert!(healthy().to_events("вчера", || "x".into()).is_err());
    }

    /// Живое чтение только на чтение; ничего не меняет и не обращается к сети.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        let r = super::collect().expect("чтение состояния Windows Update");
        assert!(r.build.is_some_and(|b| b >= 10240));
        assert!(r.service_start.is_some());
    }
}
