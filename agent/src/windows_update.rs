//! Проверка состояния Windows Update. Только чтение: реестр, `RtlGetVersion` и (только на Windows 10 22H2) статус
//! лицензий ESU через `slc.dll` — без COM, без запуска поиска и установки обновлений, без сети и сторонних процессов.
//! Модуль ничего не меняет в настройках.
//! Результат ложится в схему отчёта (T-0004) как `SecurityEvent` с компонентом `windows_update`.
//! Версию Windows и конец её поддержки определяем по номеру сборки из ядра (`RtlGetVersion`), а не по строке
//! `ProductName` (её можно подделать); редакция из реестра лишь выбирает срок и никогда не «ужесточает» вердикт.
// data-inventory: DI-004 (docs/DATA_INVENTORY.md)

use crate::anonymize::{self, Identity, RawSubject};
use guardian_shared_types::{
    Component, Error, EventKind, IncompleteReason, SecurityEvent, Severity, SUBJECT_OS_ESU_2027,
    SUBJECT_OS_ESU_2028, SUBJECT_OS_ESU_LTSB_2027, SUBJECT_OS_ESU_LTSB_2028,
    SUBJECT_OS_ESU_LTSB_2029, SUBJECT_OS_ESU_LTSC_2028, SUBJECT_OS_ESU_LTSC_2029,
    SUBJECT_OS_ESU_LTSC_2030, SUBJECT_OS_ESU_UNKNOWN, SUBJECT_OS_UNSUPPORTED,
    SUBJECT_REBOOT_PENDING, SUBJECT_UPDATES_ACCESS_DISABLED, SUBJECT_UPDATES_BLOCKED_FIREWALL,
    SUBJECT_UPDATES_BLOCKED_HOSTS, SUBJECT_UPDATES_DISABLED, SUBJECT_UPDATES_INTERNET_BLOCKED,
    SUBJECT_UPDATES_PAUSED, SUBJECT_UPDATES_REDIRECTED, SUBJECT_UPDATES_SERVER_MISSING,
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

/// Источник паузы через MDM (`PausedQualityStatus`, `PausedFeatureStatus` в `UpdatePolicy\Settings`) в лабораторной ВМ
/// **не подтверждён** (T-0093): покрывают ли эти значения паузу, заданную через MDM/PolicyManager, и какие значения они
/// принимают — предположение. Пока `false`, значения читаются, но на вердикт не влияют. После проверки в ВМ
/// (сценарий — docs/TEST_LAB.md, S4) переключить на `true`.
const MDM_PAUSE_SOURCE_VERIFIED: bool = false;

/// Домены Windows Update: запись в `hosts` на адрес-заглушку для них (или их поддомена) закрывает обновления.
/// Список — основные адреса из документации Microsoft «Windows Update endpoints»; полным не является.
#[cfg(any(windows, test))]
const UPDATE_DOMAINS: &[&str] = &[
    "windowsupdate.com",
    "windowsupdate.microsoft.com",
    "update.microsoft.com",
    "delivery.mp.microsoft.com",
];

/// Службы обновлений, для которых блокирующее правило брандмауэра считается остановкой обновлений.
#[cfg(any(windows, test))]
const UPDATE_SERVICES: &[&str] = &["wuauserv", "usosvc", "bits", "waasmedicsvc"];

/// Верхняя граница размера читаемого `hosts` (файлы со списками блокировки бывают в несколько МБ).
#[cfg(windows)]
const HOSTS_MAX_BYTES: usize = 8 * 1024 * 1024;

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
    /// Расширенные обновления безопасности (ESU) для этой сборки.
    esu: Option<Esu>,
}

/// Год корпоративной программы ESU.
#[derive(Clone, Copy)]
struct EsuYear {
    /// Последний день обновлений по лицензии этого года.
    end: i64,
    /// Activation ID лицензии этого года ([ESU-ID]).
    #[cfg_attr(not(windows), allow(dead_code))]
    sku: u128,
    /// Метка события «ESU подтверждены»: дату пользователю называет правило с этой меткой. `None` — год закончился до
    /// выпуска Guardian, подтверждать им нечего.
    label: Option<&'static str>,
}

#[derive(Clone, Copy)]
struct Esu {
    /// Ревизия (UBR) первого обновления, вышедшего только по ESU. Ревизия ниже — после окончания поддержки ни одного
    /// исправления безопасности не установлено.
    first_ubr: u32,
    /// Номер `first_ubr` опубликован. `false` — это лишь нижняя граница: обновление ESU по ревизии не узнать, поэтому
    /// даже лицензия ESU не подтверждает.
    first_known: bool,
    /// Последний день домашней программы: для редакции Home другой программы нет. `None` — домашней программы нет.
    home_end: Option<i64>,
    /// Корпоративная программа, год 1, 2, 3.
    years: [EsuYear; 3],
}

const fn s(build: u32, home_pro: i64, enterprise: i64, ltsc: Option<i64>) -> Support {
    Support {
        build,
        home_pro,
        enterprise,
        ltsc,
        esu: None,
    }
}

/// ESU для Windows 10 22H2. Сверено 2027-01-02:
/// - [ESU-HOME] www.microsoft.com/windows/extended-security-updates: домашняя программа — до 2027-10-12;
/// - [ESU-FAQ] learn.microsoft.com/lifecycle/faq/extended-security-updates: корпоративная — 2026-10-13, 2027-10-12,
///   2028-10-10 (годы 1, 2, 3);
/// - [ESU-ID] learn.microsoft.com/windows/whats-new/enable-extended-security-updates: Activation ID лицензий по годам;
/// - [W10-RI] learn.microsoft.com/windows/release-health/release-information: октябрь 2025 (19045.6456) — последнее
///   ежемесячное обновление для всех; 19045.6466 (KB5071959, вне графика) — для не подключённых к ESU; 19045.6575
///   (KB5068781, 2025-11-11) — первое обновление ESU.
const ESU_22H2: Esu = Esu {
    first_ubr: 6575,
    first_known: true,
    home_end: Some(ymd(2027, 10, 12)),
    years: [
        EsuYear {
            end: ymd(2026, 10, 13),
            sku: 0xf520e45e_7413_4a34_a497_d2765967d094,
            label: None,
        },
        EsuYear {
            end: ymd(2027, 10, 12),
            sku: 0x1043add5_23b1_4afb_9a0f_64343c8f3f8d,
            label: Some(SUBJECT_OS_ESU_2027),
        },
        EsuYear {
            end: ymd(2028, 10, 10),
            sku: 0x83d49986_add3_41d7_ba33_87c7bfb5c0fb,
            label: Some(SUBJECT_OS_ESU_2028),
        },
    ],
};

/// ESU для Enterprise LTSB 2016 и LTSC 2021 — только для этих редакций ([`esu_for`]). Сверено 2027-01-02:
/// - даты — [LTSB16] и [LTSC21] (ниже), таблицы Extended Security Update;
/// - [ESU-LTSC] learn.microsoft.com/windows/whats-new/ltsc/enable-extended-security-updates-windows-10-ltsb-2016:
///   Activation ID. Год 2 для LTSC 2021 записан там двумя способами: `daf5daa7f-…` и `af5daa7f-…`. Верен второй: в
///   первой группе GUID восемь знаков, и под этим ID лицензию «Client-LTSC-ESU-Year2» знает сама Windows 10 22H2;
/// - [W10-RI]: октябрь 2026 (14393.9612) — последнее обновление безопасности для всех; 14393.9615 (KB5134123, вне
///   графика) — без исправлений безопасности и без условия ESU; 14393.9688 (KB5131291, 2026-11-10) — первое по ESU.
const ESU_LTSB_2016: Esu = Esu {
    first_ubr: 9688,
    first_known: true,
    home_end: None,
    years: [
        EsuYear {
            end: ymd(2027, 10, 12),
            sku: 0x1b7dbf52_c417_4134_8d68_259906682e61,
            label: Some(SUBJECT_OS_ESU_LTSB_2027),
        },
        EsuYear {
            end: ymd(2028, 10, 10),
            sku: 0xdeb6f308_6dff_4148_9d6f_eb2bd2fee619,
            label: Some(SUBJECT_OS_ESU_LTSB_2028),
        },
        EsuYear {
            end: ymd(2029, 10, 9),
            sku: 0xf2571710_2c24_4677_8fb5_a07d41d3c1aa,
            label: Some(SUBJECT_OS_ESU_LTSB_2029),
        },
    ],
};

/// См. [`ESU_LTSB_2016`]. Первое обновление только по ESU ещё не вышло (ожидается после 2027-01-12), его номер не
/// угадываем: 7944 — нижняя граница, всё опубликованное до 2027-01-02 (последнее — 19044.7943) вышло для всех. До
/// номера лицензия ESU не подтверждает: результат — «не удалось определить». Когда он появится в [W10-RI], вписать его и
/// поставить `first_known: true` (T-0236, #492).
const ESU_LTSC_2021: Esu = Esu {
    first_ubr: 7944,
    first_known: false,
    home_end: None,
    years: [
        EsuYear {
            end: ymd(2028, 1, 11),
            sku: 0x61bb581b_6025_4115_9fa6_58dd2c494622,
            label: Some(SUBJECT_OS_ESU_LTSC_2028),
        },
        EsuYear {
            end: ymd(2029, 1, 9),
            sku: 0xaf5daa7f_d111_43a5_b374_9fe573bffbd8,
            label: Some(SUBJECT_OS_ESU_LTSC_2029),
        },
        EsuYear {
            end: ymd(2030, 1, 8),
            sku: 0xaacc1401_305e_4ba2_8110_5aae1894c880,
            label: Some(SUBJECT_OS_ESU_LTSC_2030),
        },
    ],
};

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
/// обновления (ESU) — отдельно: [`ESU_22H2`], [`ESU_LTSB_2016`], [`ESU_LTSC_2021`]. Сборки вне таблицы не считаются ни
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
    Support {
        esu: Some(ESU_LTSB_2016),
        ..s(
            14393,
            ymd(2018, 4, 10),
            ymd(2019, 4, 9),
            Some(ymd(2026, 10, 13)),
        )
    },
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
    Support {
        esu: Some(ESU_LTSC_2021),
        ..s(
            19044,
            ymd(2023, 6, 13),
            ymd(2024, 6, 11),
            Some(ymd(2027, 1, 12)),
        )
    },
    // 22H2: W10-HP 2025-10-14, W10-EE 2025-10-14.
    Support {
        esu: Some(ESU_22H2),
        ..s(19045, ymd(2025, 10, 14), ymd(2025, 10, 14), None)
    },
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
    /// Ревизия сборки (`UBR`, HKLM): какое накопительное обновление установлено.
    pub ubr: Val<u32>,
    /// Последний год корпоративной ESU (1, 2, 3), лицензия которого активирована. `Unset` — таких лицензий нет (это не
    /// «ESU нет»: домашняя программа и облачные подписки здесь не видны) или сборке ESU не положены. `Unknown` — служба
    /// лицензирования не ответила.
    pub esu_year: Val<u32>,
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
    /// Тип запуска служб `BITS`, `CryptSvc`, `TrustedInstaller` (4 — отключена; «по требованию» — штатно).
    pub bits_start: Val<u32>,
    pub crypt_start: Val<u32>,
    pub installer_start: Val<u32>,
    /// Кандидаты на источник паузы через MDM: `UpdatePolicy\Settings\PausedQualityStatus` / `PausedFeatureStatus`.
    /// Учитываются только при `MDM_PAUSE_SOURCE_VERIFIED`.
    pub mdm_pause_quality: Val<u32>,
    pub mdm_pause_feature: Val<u32>,
    /// В `hosts` есть запись-заглушка для домена Windows Update. Содержимое файла не сохраняется — только признак.
    /// `Unset` — файла нет (штатно).
    pub hosts_blocks_updates: Val<bool>,
    /// Есть активное исходящее блокирующее правило брандмауэра для службы обновлений. Правила не сохраняются.
    pub firewall_blocks_updates: Val<bool>,
}

/// Адрес-заглушка: пустой или loopback, в том числе IPv4 внутри IPv6 (`::ffff:127.0.0.1`).
#[cfg(any(windows, test))]
fn is_sinkhole(ip: std::net::IpAddr) -> bool {
    let ip = match ip {
        std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, std::net::IpAddr::V4),
        v4 => v4,
    };
    ip.is_loopback() || ip.is_unspecified()
}

/// Содержимое `hosts` → блокирует ли он домены Windows Update. Заглушка (`0.0.0.0`, `::`, `127.*`, `::1`) для
/// такого домена — `Set(true)`; запись на реальный адрес (прокси, зеркало организации) и посторонние домены —
/// `Set(false)`; адрес, который не разобрался, при домене Windows Update — `Unknown` (находка важнее неизвестного).
#[cfg(any(windows, test))]
fn hosts_blocks_updates(bytes: &[u8]) -> Val<bool> {
    let mut unknown = false;
    for line in String::from_utf8_lossy(bytes).lines() {
        let line = line.split('#').next().unwrap_or("");
        let mut parts = line.split_whitespace();
        let Some(addr) = parts.next() else {
            continue;
        };
        let hits = parts.any(|h| {
            let h = h.trim_end_matches('.').to_ascii_lowercase();
            UPDATE_DOMAINS
                .iter()
                .any(|d| h == *d || h.ends_with(&format!(".{d}")))
        });
        if !hits {
            continue;
        }
        match addr
            .split('%')
            .next()
            .unwrap_or(addr)
            .parse::<std::net::IpAddr>()
        {
            Ok(ip) if is_sinkhole(ip) => return Val::Set(true),
            Ok(_) => {}
            Err(_) => unknown = true,
        }
    }
    if unknown {
        Val::Unknown
    } else {
        Val::Set(false)
    }
}

/// Правило брандмауэра (`v2.x|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|…`) → блокирует ли оно исходящие
/// подключения службы обновлений: `Svc` — служба обновлений; либо `Svc=*`, либо службы нет и программа — `svchost.exe`
/// (все службы), но только без ограничения по удалённым адресам. Порты (`RPort*`, поле может повторяться): правило с
/// портами блокирует, если среди них 80, 443 или диапазон/маска; непонятный синтаксис считается блокирующим. Правила,
/// суженные по протоколу (кроме TCP) и т. п., блокировкой не считаются. Адреса (`RA4`/`RA6`): сужением считаются
/// только одиночные хосты, частные диапазоны и `LocalSubnet`/`Intranet` ([`ra_scope`]); широкий диапазон, `Internet`,
/// `DefaultGateway` — блокировка; нечитаемое или неожиданное значение — `Unknown` (если остальное правило блокирует).
/// Вторым значением — число одиночных публичных адресов, если правило «узкое» (`Set(false)` из-за адресов), иначе 0:
/// предел [`RA_MAX_SINGLE_PUBLIC`] считается по всем правилам вместе ([`firewall_rules_block_updates`]).
/// Адреса из правила наружу не выходят (DI-004).
#[cfg(any(windows, test))]
fn firewall_rule_blocks_updates(rule: &str) -> (Val<bool>, usize) {
    let (mut block, mut active, mut out) = (false, false, false);
    let (mut svc, mut app_svchost) = (None::<String>, false);
    let (mut app_seen, mut narrow) = (false, false);
    let (mut ports_seen, mut ports_hit) = (false, false);
    let mut addr = RaScope::Absent;
    let mut singles = 0;
    for f in rule.split('|') {
        let Some((k, v)) = f.split_once('=') else {
            continue;
        };
        let k = k.to_ascii_lowercase();
        match k.as_str() {
            "action" => block = v.eq_ignore_ascii_case("block"),
            "active" => active = v.eq_ignore_ascii_case("true"),
            "dir" => out = v.eq_ignore_ascii_case("out"),
            "svc" => svc = Some(v.to_ascii_lowercase()),
            "app" => {
                app_seen = true;
                app_svchost = v.to_ascii_lowercase().ends_with("\\svchost.exe");
            }
            // Правило, суженное по протоколу (кроме TCP), локальному порту, пакету или пользователю, не «всё исходящее».
            "protocol" => narrow |= v != "6",
            "lport" | "lport2_10" | "apppkgid" | "luauth" | "lowner" | "ruauth" => narrow = true,
            "ra4" | "ra6" => addr = addr.merge(ra_scope(v, &mut singles)),
            _ if k.starts_with("rport") => {
                ports_seen = true;
                ports_hit |= v.split(',').any(|p| {
                    let p = p.trim();
                    !p.bytes().all(|b| b.is_ascii_digit()) || matches!(p, "80" | "443")
                });
            }
            _ => {}
        }
    }
    let scope = !narrow
        && match svc.as_deref() {
            Some(s) => s == "*" || UPDATE_SERVICES.contains(&s),
            // Без службы: правило для всех программ или для svchost.exe (в нём работают службы обновлений).
            None => !app_seen || app_svchost,
        };
    if !(block && active && out && scope && (!ports_seen || ports_hit)) {
        return (Val::Set(false), 0);
    }
    match addr {
        RaScope::Absent | RaScope::Wide => (Val::Set(true), 0),
        // Больше RA_MAX_SINGLE_PUBLIC одиночных публичных адресов — уже не «узко» (на всё правило, RA4 и RA6 вместе).
        RaScope::Narrow if singles <= RA_MAX_SINGLE_PUBLIC => (Val::Set(false), singles),
        RaScope::Narrow | RaScope::Unknown => (Val::Unknown, 0),
    }
}

/// Все правила брандмауэра (`None` — нечитаемое или не просмотренное) → есть ли блокирующее для службы обновлений.
/// Блокирующее важнее всего; иначе нечитаемое правило или больше [`RA_MAX_SINGLE_PUBLIC`] одиночных публичных адресов
/// во всех «узких» правилах вместе (обход предела дроблением на правила, T-0119) — `Unknown`.
#[cfg(any(windows, test))]
fn firewall_rules_block_updates(rules: impl IntoIterator<Item = Option<String>>) -> Val<bool> {
    let (mut unknown, mut singles) = (false, 0);
    for rule in rules {
        match rule.as_deref().map(firewall_rule_blocks_updates) {
            Some((Val::Set(true), _)) => return Val::Set(true),
            Some((Val::Set(false), n)) => singles += n,
            _ => unknown = true,
        }
    }
    if unknown || singles > RA_MAX_SINGLE_PUBLIC {
        Val::Unknown
    } else {
        Val::Set(false)
    }
}

/// Итог разбора удалённых адресов правила. `Wide` сильнее `Unknown`, `Unknown` сильнее `Narrow`.
#[cfg(any(windows, test))]
#[derive(Clone, Copy, PartialEq, Eq)]
enum RaScope {
    Absent,
    Narrow,
    Unknown,
    Wide,
}

#[cfg(any(windows, test))]
impl RaScope {
    fn merge(self, o: Self) -> Self {
        use RaScope::*;
        match (self, o) {
            (Absent, x) | (x, Absent) => x,
            (Wide, _) | (_, Wide) => Wide,
            (Unknown, _) | (_, Unknown) => Unknown,
            _ => Narrow,
        }
    }
}

/// Пределы разбора недоверенного текста правила: больше — «неизвестно», без обхода всей строки.
#[cfg(any(windows, test))]
const RA_MAX_LEN: usize = 4096;
#[cfg(any(windows, test))]
const RA_MAX_ITEMS: usize = 64;
/// Больше одиночных публичных адресов в правиле — не сужение (похоже на обход), а «неизвестно».
#[cfg(any(windows, test))]
const RA_MAX_SINGLE_PUBLIC: usize = 4;

/// Значение `RA4`/`RA6` (список через запятую) → сужает ли оно правило. Сужение — только одиночные хосты, диапазоны
/// и подсети внутри частных блоков (10/8, 172.16/12, 192.168/16, fc00::/7, fe80::/10), `LocalSubnet`, `Intranet`.
#[cfg(any(windows, test))]
fn ra_scope(v: &str, singles: &mut usize) -> RaScope {
    if v.len() > RA_MAX_LEN {
        return RaScope::Unknown;
    }
    let mut n = 0;
    let mut res = RaScope::Narrow;
    // Длина уже ограничена RA_MAX_LEN, поэтому разбираем всё: после 64 элементов широкий элемент всё равно ищем.
    for item in v.split(',') {
        n += 1;
        let t = item.trim();
        res = res.merge(ra_item(t));
        *singles += is_single_public(t) as usize;
    }
    if n > RA_MAX_ITEMS && res != RaScope::Wide {
        return RaScope::Unknown;
    }
    res
}

/// Одиночный публичный адрес: хост (`a`, `a/полный префикс`, `a-a`) вне частных блоков.
#[cfg(any(windows, test))]
fn is_single_public(t: &str) -> bool {
    use std::net::IpAddr;
    let ip = |s: &str| s.trim().parse::<IpAddr>().ok();
    let host = if let Some((a, b)) = t.split_once('-') {
        ip(a).zip(ip(b)).and_then(|(a, b)| (a == b).then_some(a))
    } else if let Some((a, m)) = t.split_once('/') {
        ip(a).filter(|a| prefix_len(*a, m.trim()) == Some(if a.is_ipv4() { 32 } else { 128 }))
    } else {
        ip(t)
    };
    host.is_some_and(|a| private_block(a).is_none())
}

#[cfg(any(windows, test))]
fn ra_item(t: &str) -> RaScope {
    use std::net::IpAddr;
    let kw = t.to_ascii_lowercase();
    match kw.as_str() {
        "localsubnet" | "intranet" => return RaScope::Narrow,
        "internet" | "defaultgateway" => return RaScope::Wide,
        _ => {}
    }
    let ip = |s: &str| s.trim().parse::<IpAddr>().ok();
    if let Some((a, b)) = t.split_once('-') {
        ip(a)
            .zip(ip(b))
            .map_or(RaScope::Unknown, |(a, b)| range_scope(a, b))
    } else if let Some((a, m)) = t.split_once('/') {
        ip(a)
            .and_then(|a| prefix_len(a, m.trim()).map(|p| net_scope(a, p)))
            .unwrap_or(RaScope::Unknown)
    } else {
        ip(t).map_or(RaScope::Unknown, |_| RaScope::Narrow)
    }
}

/// Длина префикса: число (`/24`, `/64`) или непрерывная маска IPv4 (`/255.255.255.0`).
#[cfg(any(windows, test))]
fn prefix_len(a: std::net::IpAddr, m: &str) -> Option<u32> {
    let max = if a.is_ipv4() { 32 } else { 128 };
    if let Ok(n) = m.parse::<u32>() {
        return (n <= max).then_some(n);
    }
    let mask = u32::from(m.parse::<std::net::Ipv4Addr>().ok()?);
    (a.is_ipv4() && mask.leading_ones() + mask.trailing_zeros() == 32).then(|| mask.leading_ones())
}

/// Частные блоки: (адрес как число, длина префикса). IPv4 — в нижних 32 битах.
#[cfg(any(windows, test))]
fn private_block(ip: std::net::IpAddr) -> Option<(u128, u32)> {
    use std::net::IpAddr::*;
    match ip {
        V4(a) => {
            let o = a.octets();
            let blk = match o {
                [10, ..] => (10u32 << 24, 8),
                [172, 16..=31, ..] => (0xAC10_0000, 12),
                [192, 168, ..] => (0xC0A8_0000, 16),
                _ => return None,
            };
            Some((blk.0 as u128, blk.1))
        }
        V6(a) => {
            let x = u128::from(a);
            match () {
                _ if x >> 121 == 0x7E => Some((0xFC << 120, 7)),
                _ if x >> 118 == 0x3FA => Some((0xFE80 << 112, 10)),
                _ => None,
            }
        }
    }
}

#[cfg(any(windows, test))]
fn num(ip: std::net::IpAddr) -> u128 {
    match ip {
        std::net::IpAddr::V4(a) => u32::from(a) as u128,
        std::net::IpAddr::V6(a) => u128::from(a),
    }
}

/// Подсеть `a/p`: хост (полный префикс) — сужение; иначе вся подсеть должна лежать в одном частном блоке.
#[cfg(any(windows, test))]
fn net_scope(a: std::net::IpAddr, p: u32) -> RaScope {
    let bits = if a.is_ipv4() { 32 } else { 128 };
    if p == bits {
        return RaScope::Narrow;
    }
    match private_block(a) {
        Some((_, bp)) if p >= bp => RaScope::Narrow,
        _ => RaScope::Wide,
    }
}

/// Диапазон `a-b`: одиночный хост или оба конца в одном частном блоке, иначе широкий; перевёрнутый — неизвестен.
#[cfg(any(windows, test))]
fn range_scope(a: std::net::IpAddr, b: std::net::IpAddr) -> RaScope {
    if a.is_ipv4() != b.is_ipv4() || num(a) > num(b) {
        return RaScope::Unknown;
    }
    if a == b {
        return RaScope::Narrow;
    }
    match (private_block(a), private_block(b)) {
        (Some(x), Some(y)) if x == y => RaScope::Narrow,
        _ => RaScope::Wide,
    }
}

/// Пауза через MDM по кандидатам-значениям (предположение: 0 — нет паузы, 1 — пауза; иное — неизвестно).
fn mdm_pause(v: Val<u32>) -> Val<bool> {
    match v {
        Val::Unset | Val::Set(0) => Val::Set(false),
        Val::Set(1) => Val::Set(true),
        Val::Set(_) | Val::Unknown => Val::Unknown,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OsSupport {
    Supported,
    /// Обычная поддержка закончилась, действует лицензия ESU; внутри — метка события с датой окончания.
    Esu(&'static str),
    /// Обычная поддержка закончилась, есть ли ESU — определить не удалось.
    EsuUnknown,
    Unsupported,
    Unknown,
}

/// Программа ESU для сборки и редакции. У сборок с линейкой LTSB/LTSC она только для этой линейки: обычным редакциям
/// ничего не даёт. Нераспознанной редакции тоже: пока линейка не подтверждена, ESU не засчитываются.
fn esu_for(build: u32, edition: Option<&str>) -> Option<&'static Esu> {
    let row = SUPPORT.iter().find(|r| r.build == build)?;
    if row.ltsc.is_some() && edition_from_id(edition) != Edition::Ltsc {
        return None;
    }
    row.esu.as_ref()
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
    if today <= end {
        return OsSupport::Supported;
    }
    esu_for(build, raw.edition.as_deref())
        .map_or(OsSupport::Unsupported, |e| esu_support(raw, e, today))
}

/// Обычная поддержка закончилась: есть ли ESU. Решают установленные обновления: ревизия ниже первой ESU — исправления не
/// приходят, даже если лицензия активирована, остаётся `os_unsupported`. Подтверждает ESU только такая ревизия вместе с
/// действующей лицензией корпоративной программы из службы лицензирования Windows. Домашнюю программу документированно
/// узнать нельзя, а её следы в HKCU меняет сам пользователь, поэтому их не читаем. Одно обновление ESU без лицензии
/// подписку не доказывает (его можно поставить вручную) — это «не удалось определить», как и непрочитанная ревизия.
/// Без домашней программы (LTSB/LTSC) неопределённости нет: ответ «лицензии нет» значит, что ESU нет, при любой ревизии.
fn esu_support(raw: &RawUpdate, esu: &Esu, today: i64) -> OsSupport {
    let year = match raw.esu_year {
        Val::Set(n @ 1..=3) => Some(&esu.years[n as usize - 1]),
        _ => None,
    };
    if esu.home_end.is_none() && raw.esu_year == Val::Unset {
        return OsSupport::Unsupported;
    }
    let home = raw
        .edition
        .as_deref()
        .is_some_and(|e| e.starts_with("Core"));
    // Последний день: по лицензии последнего оплаченного года, без неё — последней возможной программы.
    let end = match year {
        Some(y) => y.end,
        None => esu.home_end.filter(|_| home).unwrap_or(esu.years[2].end),
    };
    if today > end {
        return OsSupport::Unsupported;
    }
    match (raw.ubr, year.and_then(|y| y.label)) {
        (Val::Set(u), _) if u < esu.first_ubr => OsSupport::Unsupported,
        (Val::Set(_), Some(label)) if esu.first_known => OsSupport::Esu(label),
        _ => OsSupport::EsuUnknown,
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

/// Какое поле [`RawUpdate`] дало «неизвестно» и тем самым `check_failed` (кроме [`Self::EsuLicense`]). Только фиксированное имя варианта: значения,
/// пути и тексты ОС в причину не попадают (журнал службы публичен для локальных администраторов, DI-004).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnknownField {
    OsSupport,
    PolicyUnknown,
    ServiceStart,
    UseWuServer,
    WuServerSet,
    DisableWuAccess,
    DoNotConnectInternet,
    UsoStart,
    WaasMedicStart,
    BitsStart,
    CryptStart,
    InstallerStart,
    PauseEndDay,
    PolicyPauseFeature,
    PolicyPauseQuality,
    MdmPauseQuality,
    MdmPauseFeature,
    HostsBlocksUpdates,
    LastInstallDay,
    RebootPending,
    /// Служба лицензирования не ответила про ESU. Не `check_failed` и не «неполно»: неизвестно только наличие ESU, его
    /// отмечает `os_esu_unknown` (T-0206). Строка журнала отличает сбой от «подписку определить нельзя».
    EsuLicense,
}

impl UnknownField {
    /// Строка журнала службы: фиксированная, по одной на поле.
    pub const fn log_line(self) -> &'static str {
        match self {
            Self::OsSupport => "windows_update: unknown OsSupport",
            Self::PolicyUnknown => "windows_update: unknown PolicyUnknown",
            Self::ServiceStart => "windows_update: unknown ServiceStart",
            Self::UseWuServer => "windows_update: unknown UseWuServer",
            Self::WuServerSet => "windows_update: unknown WuServerSet",
            Self::DisableWuAccess => "windows_update: unknown DisableWuAccess",
            Self::DoNotConnectInternet => "windows_update: unknown DoNotConnectInternet",
            Self::UsoStart => "windows_update: unknown UsoStart",
            Self::WaasMedicStart => "windows_update: unknown WaasMedicStart",
            Self::BitsStart => "windows_update: unknown BitsStart",
            Self::CryptStart => "windows_update: unknown CryptStart",
            Self::InstallerStart => "windows_update: unknown InstallerStart",
            Self::PauseEndDay => "windows_update: unknown PauseEndDay",
            Self::PolicyPauseFeature => "windows_update: unknown PolicyPauseFeature",
            Self::PolicyPauseQuality => "windows_update: unknown PolicyPauseQuality",
            Self::MdmPauseQuality => "windows_update: unknown MdmPauseQuality",
            Self::MdmPauseFeature => "windows_update: unknown MdmPauseFeature",
            Self::HostsBlocksUpdates => "windows_update: unknown HostsBlocksUpdates",
            Self::LastInstallDay => "windows_update: unknown LastInstallDay",
            Self::RebootPending => "windows_update: unknown RebootPending",
            Self::EsuLicense => "windows_update: unknown EsuLicense",
        }
    }
}

/// Что дописать в журнал службы: набор причин `check_failed` в журнал идёт только когда он изменился с прошлой
/// проверки (повторные проверки с тем же набором журнал не растят). Возвращает новые строки и запоминает набор.
pub fn journal_lines(last: &mut Vec<UnknownField>, now: &[UnknownField]) -> Vec<&'static str> {
    if last.as_slice() == now {
        return Vec::new();
    }
    *last = now.to_vec();
    now.iter().map(|f| f.log_line()).collect()
}

impl RawUpdate {
    /// Результат неполон: правила брандмауэра не прочитались (признак «серверы закрыты брандмауэром» не проверен).
    /// Это не «здорово»: компонент не отмечается проверенным, а находки по остальным признакам сохраняются.
    /// Молчание службы лицензирования сюда не входит: иначе уведомления о других находках терялись бы (T-0206).
    pub fn is_incomplete(&self) -> bool {
        self.firewall_blocks_updates == Val::Unknown
    }

    /// Находки в формате схемы. Исправное состояние — пустой список. `now` — метка `…Z`; `new_id` даёт UUID
    /// события (оба — от вызывающего: модуль сам не ходит за временем и случайностью).
    pub fn to_events(
        &self,
        now: &str,
        new_id: impl FnMut() -> String,
    ) -> Result<Vec<SecurityEvent>, Error> {
        self.to_events_with(now, new_id, MDM_PAUSE_SOURCE_VERIFIED)
    }

    fn to_events_with(
        &self,
        now: &str,
        new_id: impl FnMut() -> String,
        mdm_verified: bool,
    ) -> Result<Vec<SecurityEvent>, Error> {
        self.analyze(now, new_id, mdm_verified).map(|(e, _)| e)
    }

    /// Находки и поля, давшие «неизвестно»: причины `check_failed` и, отдельно от него, [`UnknownField::EsuLicense`].
    fn analyze(
        &self,
        now: &str,
        mut new_id: impl FnMut() -> String,
        mdm_verified: bool,
    ) -> Result<(Vec<SecurityEvent>, Vec<UnknownField>), Error> {
        let today = day_of(now);
        let mut found: Vec<(EventKind, Severity, Option<&str>)> = Vec::new();
        // Хоть одно не определившееся поле — это «не проверено», а не «всё в порядке».
        let mut unknown: Vec<UnknownField> = Vec::new();

        let support = today.map_or(OsSupport::Unknown, |t| os_support(self, t));
        match support {
            OsSupport::Unsupported => found.push((
                EventKind::ProtectionStateChanged,
                Severity::High,
                Some(SUBJECT_OS_UNSUPPORTED),
            )),
            OsSupport::Esu(label) => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Info,
                Some(label),
            )),
            // Не `check_failed`: остальные признаки обновлений проверены, неизвестно только наличие ESU.
            OsSupport::EsuUnknown => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Medium,
                Some(SUBJECT_OS_ESU_UNKNOWN),
            )),
            OsSupport::Unknown => unknown.push(UnknownField::OsSupport),
            OsSupport::Supported => {}
        }

        if self.policy_unknown {
            unknown.push(UnknownField::PolicyUnknown);
        }
        match self.service_start {
            None => unknown.push(UnknownField::ServiceStart),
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
            Val::Unknown => unknown.push(UnknownField::UseWuServer),
            Val::Set(1) => match (self.wu_server_set, self.wu_status_server_set) {
                (Val::Set(true), _) | (_, Val::Set(true)) => found.push((
                    EventKind::ProtectionStateChanged,
                    Severity::Medium,
                    Some(SUBJECT_UPDATES_REDIRECTED),
                )),
                (Val::Unknown, _) | (_, Val::Unknown) => unknown.push(UnknownField::WuServerSet),
                // Свой сервер включён, а адреса нет: Windows некуда ходить за обновлениями.
                _ => found.push((
                    EventKind::ProtectionStateChanged,
                    Severity::Medium,
                    Some(SUBJECT_UPDATES_SERVER_MISSING),
                )),
            },
            Val::Set(0) | Val::Unset => {}
            Val::Set(_) => unknown.push(UnknownField::UseWuServer), // странное значение — не «всё в порядке»
        }
        match self.disable_wu_access {
            Val::Unknown => unknown.push(UnknownField::DisableWuAccess),
            Val::Set(1) => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Medium,
                Some(SUBJECT_UPDATES_ACCESS_DISABLED),
            )),
            Val::Set(0) | Val::Unset => {}
            Val::Set(_) => unknown.push(UnknownField::DisableWuAccess),
        }
        // Политика «не ходить на публичные адреса» действует только при своём сервере обновлений (документация
        // «Do not connect to any Windows Update Internet locations»): без UseWUServer = 1 это не находка.
        match (self.do_not_connect_internet, self.use_wu_server) {
            (Val::Unknown, _) => unknown.push(UnknownField::DoNotConnectInternet),
            (Val::Set(n), _) if n > 1 => unknown.push(UnknownField::DoNotConnectInternet), // странное значение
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
        if self.uso_start == Val::Unknown || self.uso_start == Val::Unset {
            unknown.push(UnknownField::UsoStart);
        }
        if self.waas_medic_start == Val::Unknown
            || (self.waas_medic_start == Val::Unset && !medic_may_be_absent)
        {
            unknown.push(UnknownField::WaasMedicStart);
        }
        // BITS, CryptSvc, TrustedInstaller: «по требованию» (3) и «автоматически» (2) — штатно, находка только при 4.
        // Нет службы, нечитаемо или тип вне 0..=4 — неизвестно.
        let deps = [self.bits_start, self.crypt_start, self.installer_start];
        for (v, f) in deps.iter().zip([
            UnknownField::BitsStart,
            UnknownField::CryptStart,
            UnknownField::InstallerStart,
        ]) {
            if matches!(v, Val::Unknown | Val::Unset | Val::Set(5..)) {
                unknown.push(f);
            }
        }
        if svc.contains(&Val::Set(4)) || deps.contains(&Val::Set(4)) {
            found.push((
                EventKind::ProtectionStateChanged,
                Severity::High,
                Some(SUBJECT_UPDATE_SERVICE_DISABLED),
            ));
        }
        // Пауза из «Параметров» и из политик. Действующая пауза не скрывается нечитаемым соседним значением.
        let pauses = [
            (self.pause_end_day, UnknownField::PauseEndDay),
            (
                policy_pause_end(
                    self.policy_pause_feature,
                    self.policy_pause_feature_start,
                    today,
                ),
                UnknownField::PolicyPauseFeature,
            ),
            (
                policy_pause_end(
                    self.policy_pause_quality,
                    self.policy_pause_quality_start,
                    today,
                ),
                UnknownField::PolicyPauseQuality,
            ),
        ];
        let mut paused = false;
        if mdm_verified {
            for (v, f) in [
                (self.mdm_pause_quality, UnknownField::MdmPauseQuality),
                (self.mdm_pause_feature, UnknownField::MdmPauseFeature),
            ] {
                match mdm_pause(v) {
                    Val::Set(true) => paused = true,
                    Val::Unknown => unknown.push(f),
                    _ => {}
                }
            }
        }
        for (p, f) in pauses {
            match (p, today) {
                (Val::Unknown, _) | (Val::Set(_), None) => unknown.push(f),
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

        // Косвенная блокировка серверов обновлений: hosts и правила брандмауэра. Нечитаемое — неизвестно.
        // Нечитаемый `hosts` — `check_failed`. Нечитаемые правила брандмауэра — не `check_failed` всего компонента, а
        // «неполно» (`is_incomplete`): остальные признаки остаются в силе, но компонент не считается проверенным.
        if self.hosts_blocks_updates == Val::Unknown {
            unknown.push(UnknownField::HostsBlocksUpdates);
        }
        // T-0195: у каждого способа своё событие — отметка «это нормально» об одном не скрывает другой.
        for (blocks, label) in [
            (self.hosts_blocks_updates, SUBJECT_UPDATES_BLOCKED_HOSTS),
            (
                self.firewall_blocks_updates,
                SUBJECT_UPDATES_BLOCKED_FIREWALL,
            ),
        ] {
            if blocks == Val::Set(true) {
                found.push((
                    EventKind::ProtectionStateChanged,
                    Severity::Medium,
                    Some(label),
                ));
            }
        }

        match (self.last_install_day, today) {
            (Some(last), Some(t)) if t - last >= STALE_UPDATE_DAYS => {
                found.push((EventKind::UpdateMissing, Severity::Medium, None))
            }
            (Some(_), Some(_)) => {}
            _ => unknown.push(UnknownField::LastInstallDay),
        }

        match self.reboot_pending {
            Some(true) => found.push((
                EventKind::ProtectionStateChanged,
                Severity::Low,
                Some(SUBJECT_REBOOT_PENDING),
            )),
            Some(false) => {}
            None => unknown.push(UnknownField::RebootPending),
        }

        if !unknown.is_empty() {
            found.push((EventKind::CheckFailed, Severity::Info, None));
        }
        // После `check_failed`: сбой службы лицензирования его не вызывает.
        if self.esu_year == Val::Unknown {
            unknown.push(UnknownField::EsuLicense);
        }
        let events = found
            .into_iter()
            .map(|(kind, sev, subject)| event(kind, sev, subject, now, new_id()))
            .collect::<Result<Vec<_>, _>>()?;
        unknown.sort();
        unknown.dedup();
        Ok((events, unknown))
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

/// Результат чтения → часть отчёта: события, «проверено» и «неполно» в одном месте, чтобы ни один вызывающий не
/// мог забыть про неполный результат. Правила брандмауэра не прочитались — компонент «неполон», не «проверен».
pub fn report_part<E>(
    result: Result<RawUpdate, E>,
    now: &str,
    new_id: impl FnMut() -> String,
) -> Result<crate::part::ReportPart, Error> {
    report_part_noting(result, now, new_id, |_| {})
}

/// То же, что [`report_part`]; `note` получает непрочитанные поля ([`UnknownField`]; пусто — их нет). `Err` сборщика
/// полей не даёт: `check_failed` там от сбоя чтения целиком, а не от одного поля.
pub fn report_part_noting<E>(
    result: Result<RawUpdate, E>,
    now: &str,
    mut new_id: impl FnMut() -> String,
    note: impl FnOnce(&[UnknownField]),
) -> Result<crate::part::ReportPart, Error> {
    let partial = result.as_ref().is_ok_and(RawUpdate::is_incomplete);
    let checked = (result.is_ok() && !partial).then_some(Component::WindowsUpdate);
    let events = match &result {
        Ok(r) => {
            let (events, unknown) = r.analyze(now, &mut new_id, MDM_PAUSE_SOURCE_VERIFIED)?;
            note(&unknown);
            events
        }
        Err(_) => {
            note(&[]);
            events_from_check(result, now, new_id)?
        }
    };
    Ok(crate::part::ReportPart {
        foreign: vec![],
        events,
        checked,
        incomplete: partial
            .then_some((Component::WindowsUpdate, IncompleteReason::SourceUnread))
            .into_iter()
            .collect(),
    })
}

#[cfg(windows)]
pub use win::{collect, esu_license};
#[cfg(windows)]
pub(crate) use win::{read_dword, read_short_string};

#[cfg(windows)]
mod win {
    use super::*;
    use std::io::{self, Read};
    use std::mem::zeroed;
    use std::ptr::{null, null_mut};
    use windows_sys::core::GUID;
    use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
    use windows_sys::Win32::Foundation::{LocalFree, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::Security::Authentication::Identity::{
        SLClose, SLGetLicensingStatusInformation, SLOpen, SL_E_PRODUCT_SKU_NOT_INSTALLED,
        SL_LICENSING_STATUS, SL_LICENSING_STATUS_LICENSED,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, HKEY,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    };
    use windows_sys::Win32::System::SystemInformation::OSVERSIONINFOW;

    const NT_CURRENT: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    const POLICY_AU: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU";
    const POLICY_WU: &str = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate";
    const UX_SETTINGS: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings";
    const USOSVC: &str = r"SYSTEM\CurrentControlSet\Services\UsoSvc";
    const WAASMEDICSVC: &str = r"SYSTEM\CurrentControlSet\Services\WaaSMedicSvc";
    const WUAUSERV: &str = r"SYSTEM\CurrentControlSet\Services\wuauserv";
    const BITS: &str = r"SYSTEM\CurrentControlSet\Services\BITS";
    const CRYPTSVC: &str = r"SYSTEM\CurrentControlSet\Services\CryptSvc";
    const TRUSTEDINSTALLER: &str = r"SYSTEM\CurrentControlSet\Services\TrustedInstaller";
    /// Кандидат на источник паузы через MDM (не подтверждён, см. `MDM_PAUSE_SOURCE_VERIFIED`).
    const UPDATE_POLICY_SETTINGS: &str = r"SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings";
    const TCPIP_PARAMS: &str = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters";
    const FIREWALL_RULES: &str =
        r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules";
    /// Предел числа правил брандмауэра при обходе и размера одного правила (в `u16`).
    const MAX_RULES: u32 = 20_000;
    const RULE_U16: usize = 8192;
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

    pub(crate) fn read_dword(path: &str, name: &str) -> Val<u32> {
        let mut b = [0u8; 4];
        match query(path, name, &mut b) {
            Ok(None) => Val::Unset,
            Ok(Some((REG_DWORD, 4))) => Val::Set(u32::from_le_bytes(b)),
            _ => Val::Unknown,
        }
    }

    /// Короткая строка `REG_SZ` (до 31 знака); длиннее или другого типа — неизвестно.
    pub(crate) fn read_short_string(path: &str, name: &str) -> Val<String> {
        let mut b = [0u8; 64];
        match query(path, name, &mut b) {
            Ok(None) => Val::Unset,
            Ok(Some((REG_SZ, size))) => {
                let w: Vec<u16> = b[..(size as usize).min(b.len())]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .collect();
                Val::Set(from_wide(&w))
            }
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

    /// Есть ли в `hosts` запись-заглушка для домена Windows Update. Файла нет — `Unset`; не открылся, слишком
    /// большой или нечитаем — `Unknown`. Сохраняется только признак.
    fn hosts_blocks() -> Val<bool> {
        let Some(root) = crate::update::windows_dir() else {
            return Val::Unknown;
        };
        // Каталог hosts задаёт `Tcpip\Parameters\DataBasePath` (штатно %SystemRoot%\System32\drivers\etc): читаем
        // тот файл, который реально использует система. Нечитаемое значение — неизвестно.
        let mut buf = [0u8; 1024];
        let dir = match query(TCPIP_PARAMS, "DataBasePath", &mut buf) {
            Ok(None) => root.join(r"System32\drivers\etc"),
            Ok(Some((REG_SZ | REG_EXPAND_SZ, size))) => {
                let n = (size as usize).min(buf.len()) / 2;
                let w: Vec<u16> = (0..n)
                    .map(|i| u16::from_le_bytes([buf[2 * i], buf[2 * i + 1]]))
                    .collect();
                let raw = from_wide(&w);
                let root = root.to_string_lossy();
                let expanded = match raw.to_ascii_lowercase().find("%systemroot%") {
                    Some(at) => format!("{}{}{}", &raw[..at], root, &raw[at + 12..]),
                    None => raw,
                };
                // Только локальный путь с буквой диска: UNC, `\\?\`, устройства и относительные пути — неизвестно.
                let b = expanded.as_bytes();
                if expanded.contains('%')
                    || !(b.len() >= 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\")
                {
                    return Val::Unknown;
                }
                std::path::PathBuf::from(expanded)
            }
            _ => return Val::Unknown,
        };
        let f = match std::fs::File::open(dir.join("hosts")) {
            Ok(f) => f,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Val::Unset,
            Err(_) => return Val::Unknown,
        };
        let mut buf = Vec::new();
        if f.take(HOSTS_MAX_BYTES as u64 + 1)
            .read_to_end(&mut buf)
            .is_err()
            || buf.len() > HOSTS_MAX_BYTES
        {
            return Val::Unknown;
        }
        hosts_blocks_updates(&buf)
    }

    /// Есть ли блокирующее правило брандмауэра для службы обновлений. Раздела нет — `Unset`; любое нечитаемое
    /// правило, отказ в доступе или превышение предела — `Unknown` (если блокирующее найдено, оно важнее).
    fn firewall_blocks() -> Val<bool> {
        let k = match open(FIREWALL_RULES) {
            Ok(k) => k,
            Err(ERROR_FILE_NOT_FOUND_RC) => return Val::Unset,
            Err(_) => return Val::Unknown,
        };
        let mut data = vec![0u16; RULE_U16];
        let mut i = 0;
        // Правила по одному; `None` — нечитаемое, а также предел MAX_RULES (не все правила просмотрены).
        let rules = std::iter::from_fn(|| {
            if i > MAX_RULES {
                return None;
            }
            i += 1;
            if i > MAX_RULES {
                return Some(None);
            }
            let mut name = [0u16; 512];
            let mut nlen = name.len() as u32;
            let mut dsize = (data.len() * 2) as u32;
            let mut ty = 0u32;
            // SAFETY: буферы и их размеры валидны.
            let rc = unsafe {
                RegEnumValueW(
                    k,
                    i - 1,
                    name.as_mut_ptr(),
                    &mut nlen,
                    null_mut(),
                    &mut ty,
                    data.as_mut_ptr().cast(),
                    &mut dsize,
                )
            };
            if rc == ERROR_NO_MORE_ITEMS {
                return None;
            }
            Some(
                (rc == ERROR_SUCCESS && ty == REG_SZ)
                    .then(|| from_wide(&data[..(dsize as usize / 2).min(data.len())])),
            )
        });
        let v = firewall_rules_block_updates(rules);
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        v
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

    /// Application ID Windows (`ApplicationID` её лицензий в `SoftwareLicensingProduct`).
    const WINDOWS_APP: GUID = GUID::from_u128(0x55c92734_d682_4d71_983e_d6ec3f16059f);

    /// Активирована ли лицензия `sku`. Служба вместе с нужной записью отдаёт и другие лицензии Windows, в том числе
    /// активированную основную, поэтому смотрим только свою. Своей записи нет — `None`.
    pub(super) fn licensed(all: &[SL_LICENSING_STATUS], sku: u128) -> Option<bool> {
        let g = GUID::from_u128(sku);
        let key = |g: &GUID| (g.data1, g.data2, g.data3, g.data4);
        all.iter()
            .find(|s| key(&s.SkuId) == key(&g))
            .map(|s| s.eStatus == SL_LICENSING_STATUS_LICENSED)
    }

    /// Последний год ESU с активированной лицензией — статус лицензий из службы лицензирования Windows (`sppsvc`, локально;
    /// запрос может её запустить, она «по требованию»). Ключ продукта не читается. Активированная лицензия важнее
    /// нечитаемой соседней; иначе любой сбой — `Unknown`.
    fn esu_year(esu: &Esu) -> Val<u32> {
        let mut h = null_mut();
        // SAFETY: h — выходной параметр; закрывается ниже.
        if unsafe { SLOpen(&mut h) } < 0 {
            return Val::Unknown;
        }
        let mut res = Val::Unset;
        for (n, y) in (1u32..).zip(&esu.years) {
            let sku = GUID::from_u128(y.sku);
            let (mut count, mut list) = (0u32, null_mut::<SL_LICENSING_STATUS>());
            // SAFETY: h открыт выше; WINDOWS_APP, sku, count и list живут до конца вызова, имя права должно быть NULL.
            let hr = unsafe {
                SLGetLicensingStatusInformation(
                    h,
                    &WINDOWS_APP,
                    &sku,
                    null(),
                    &mut count,
                    &mut list,
                )
            };
            let on = if hr == SL_E_PRODUCT_SKU_NOT_INSTALLED {
                Some(false)
            } else if hr >= 0 && !list.is_null() {
                // SAFETY: при успехе list указывает на count записей.
                licensed(
                    unsafe { std::slice::from_raw_parts(list, count as usize) },
                    y.sku,
                )
            } else {
                None
            };
            // SAFETY: list — null (допустимо) или память, выделенная функцией; освобождаем один раз.
            unsafe { LocalFree(list.cast()) };
            match on {
                Some(true) => res = Val::Set(n),
                None if res == Val::Unset => res = Val::Unknown,
                _ => {}
            }
        }
        // SAFETY: h открыт выше.
        unsafe { SLClose(h) };
        res
    }

    /// Запрос лицензий ESU для Windows 10 22H2 на любой сборке: им тест службы проверяет, отвечает ли служба
    /// лицензирования под учётной записью службы Guardian (T-0206, `tests/service_lifecycle.rs`).
    #[doc(hidden)]
    pub fn esu_license() -> Val<u32> {
        esu_year(&ESU_22H2)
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
        let esu_year = version
            .and_then(|v| esu_for(v.1, edition.as_deref()))
            .map_or(Val::Unset, esu_year);
        Ok(RawUpdate {
            major: version.map(|v| v.0),
            build: version.map(|v| v.1),
            edition,
            ubr: read_dword(NT_CURRENT, "UBR"),
            esu_year,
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
            bits_start: read_dword(BITS, "Start"),
            crypt_start: read_dword(CRYPTSVC, "Start"),
            installer_start: read_dword(TRUSTEDINSTALLER, "Start"),
            mdm_pause_quality: read_dword(UPDATE_POLICY_SETTINGS, "PausedQualityStatus"),
            mdm_pause_feature: read_dword(UPDATE_POLICY_SETTINGS, "PausedFeatureStatus"),
            hosts_blocks_updates: hosts_blocks(),
            firewall_blocks_updates: firewall_blocks(),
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
            ubr: Val::Set(6456),
            esu_year: Val::Unset,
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
            bits_start: Val::Set(3),
            crypt_start: Val::Set(2),
            installer_start: Val::Set(3),
            mdm_pause_quality: Val::Unset,
            mdm_pause_feature: Val::Unset,
            hosts_blocks_updates: Val::Set(false),
            firewall_blocks_updates: Val::Set(false),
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
        // UseWUServer = 0 — не перенаправлено; пустой/незаданный адрес при UseWUServer = 1 — «адрес не задан».
        r.use_wu_server = Val::Set(0);
        assert!(events(&r).is_empty());
        r.use_wu_server = Val::Set(1);
        r.wu_status_server_set = Val::Set(false);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_SERVER_MISSING]);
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
        r.edition = Some("Enterprise".into());
        assert_eq!(at(&r, ymd(2025, 10, 15)), OsSupport::Unsupported);
        // Новейшие сборки из release health поддерживаются, а не «неизвестны».
        for b in [26200, 26300, 28000] {
            r.build = Some(b);
            assert_eq!(at(&r, today()), OsSupport::Supported, "{b}");
        }
    }

    #[test]
    fn use_wu_server_without_address_and_odd_values() {
        // UseWUServer = 1 без адреса: Windows некуда ходить — находка.
        let mut r = healthy();
        r.use_wu_server = Val::Set(1);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_SERVER_MISSING]);
        r.wu_server_set = Val::Set(false);
        r.wu_status_server_set = Val::Set(false);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_SERVER_MISSING]);
        // Корпоративный ПК со своим сервером: только «идут со своего сервера», без «адрес не задан».
        r.wu_server_set = Val::Set(true);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_REDIRECTED]);
        // Значение больше 1 — неизвестно, не «в порядке».
        for v in [2, 7, u32::MAX] {
            let mut r = healthy();
            r.use_wu_server = Val::Set(v);
            assert_eq!(subjects(&r), [CHECK_FAILED], "UseWUServer={v}");
            let mut r = healthy();
            r.disable_wu_access = Val::Set(v);
            assert_eq!(
                subjects(&r),
                [CHECK_FAILED],
                "DisableWindowsUpdateAccess={v}"
            );
        }
    }

    #[test]
    fn dependency_services_disabled_on_demand_is_fine() {
        type Set = fn(&mut RawUpdate, Val<u32>);
        let setters: [Set; 3] = [
            |r, v| r.bits_start = v,
            |r, v| r.crypt_start = v,
            |r, v| r.installer_start = v,
        ];
        for set in setters {
            // Отключена — находка (общая с UsoSvc/WaaSMedicSvc), одним событием.
            let mut r = healthy();
            set(&mut r, Val::Set(4));
            assert_eq!(subjects(&r), [SUBJECT_UPDATE_SERVICE_DISABLED]);
            r.uso_start = Val::Set(4);
            assert_eq!(subjects(&r), [SUBJECT_UPDATE_SERVICE_DISABLED]);
            // По требованию (3), автоматически (2), с задержкой, при загрузке (0, 1) — штатно.
            for ok in [0, 1, 2, 3] {
                let mut r = healthy();
                set(&mut r, Val::Set(ok));
                assert!(events(&r).is_empty(), "Start={ok}");
            }
            // Нет службы, нечитаемо или значение вне 0..=4 — неизвестно.
            for v in [Val::Unset, Val::Unknown, Val::Set(5)] {
                let mut r = healthy();
                set(&mut r, v);
                assert_eq!(subjects(&r), [CHECK_FAILED], "{v:?}");
            }
        }
    }

    #[test]
    fn hosts_only_sinkholed_update_domains_count() {
        let hosts = |t: &str| hosts_blocks_updates(t.as_bytes()) == Val::Set(true);
        // Посторонние записи, комментарии и пустой файл — не находка.
        assert!(!hosts(""));
        assert!(!hosts(
            "# 127.0.0.1 windowsupdate.com\n127.0.0.1 localhost\n::1 localhost\n"
        ));
        assert!(!hosts("0.0.0.0 ads.example.com tracker.example.net\n"));
        assert!(!hosts("192.168.1.10 nas intranet.corp\n"));
        // Домен-двойник не совпадает по суффиксу.
        assert!(!hosts(
            "0.0.0.0 notwindowsupdate.com update.microsoft.com.evil.example\n"
        ));
        // Запись на реальный адрес (прокси/зеркало организации) — не заглушка.
        assert!(!hosts("10.0.0.5 download.windowsupdate.com\n"));
        // Заглушки для доменов Windows Update (в том числе поддомены, регистр, комментарий в конце строки).
        for l in [
            "0.0.0.0 windowsupdate.microsoft.com",
            "127.0.0.1\tDownload.WindowsUpdate.com # блок",
            "::1 fe2.update.microsoft.com",
            "0.0.0.0 localhost delivery.mp.microsoft.com.",
            "127.0.0.53 update.microsoft.com",
        ] {
            assert!(hosts(l), "{l}");
        }
        assert!(hosts(
            "127.0.0.1 localhost\r\n0.0.0.0 sls.update.microsoft.com\r\n"
        ));
        assert!(hosts("::ffff:127.0.0.1 download.windowsupdate.com"));
        // Адрес, который не разобрался, при домене Windows Update — неизвестно, а не «в порядке».
        assert_eq!(
            hosts_blocks_updates(b"zero download.windowsupdate.com"),
            Val::Unknown
        );
        assert_eq!(
            hosts_blocks_updates(b"zero example.com\n10.0.0.5 update.microsoft.com"),
            Val::Set(false)
        );
        // Находка важнее неизвестного соседа.
        assert_eq!(
            hosts_blocks_updates(b"zero update.microsoft.com\n0.0.0.0 update.microsoft.com"),
            Val::Set(true)
        );
    }

    #[test]
    fn firewall_only_active_outbound_block_for_update_service_counts() {
        let fw = |r: &str| firewall_rule_blocks_updates(r).0 == Val::Set(true);
        let base = "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|Name=x|";
        assert!(fw(base));
        assert!(fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=443|Svc=UsoSvc|"
        ));
        assert!(fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|RPort=80,443|Svc=BITS|"
        ));
        // Разрешающее, неактивное, входящее правило и правило для чужой службы — не находка.
        assert!(!fw("v2.31|Action=Allow|Active=TRUE|Dir=Out|Svc=wuauserv|"));
        assert!(!fw("v2.31|Action=Block|Active=FALSE|Dir=Out|Svc=wuauserv|"));
        assert!(!fw("v2.31|Action=Block|Active=TRUE|Dir=In|Svc=wuauserv|"));
        assert!(!fw("v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=Spooler|"));
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|App=C:\\Games\\game.exe|Name=Block game|"
        ));
        // Узкий список портов без 80/443 (например, только почта) обновления не закрывает.
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|RPort=25|Svc=wuauserv|"
        ));
        // Поле портов повторяется: учитываются все; диапазон и непонятный синтаксис — блокирующие.
        assert!(fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|RPort=25|RPort=443|Svc=wuauserv|"
        ));
        assert!(fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|RPort2_10=1-1024|Svc=wuauserv|"
        ));
        assert!(fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|RPort=any|Svc=wuauserv|"
        ));
        // Все службы (`Svc=*` или svchost.exe без службы) закрывают и обновления, если нет ограничения по адресам.
        assert!(fw("v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=*|"));
        assert!(fw(
            r"v2.31|Action=Block|Active=TRUE|Dir=Out|App=C:\Windows\System32\svchost.exe|"
        ));
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=*|RA4=203.0.113.7|"
        ));
        assert!(!fw(
            r"v2.31|Action=Block|Active=TRUE|Dir=Out|App=C:\Windows\System32\svchost.exe|RA4=10.1.1.1|"
        ));
        // Без службы и без программы (всё исходящее) — тоже закрывает обновления; суженное правило — нет.
        assert!(fw("v2.31|Action=Block|Active=TRUE|Dir=Out|Name=all|"));
        assert!(fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Protocol=6|Name=tcp|"
        ));
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Protocol=1|Name=icmp|"
        ));
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|LPort=5000|Name=x|"
        ));
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|AppPkgId=S-1-15-2-1|Name=x|"
        ));
        // Служба обновлений, но правило сужено по адресу или протоколу (не TCP) — блокировкой обновлений не считается.
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|RA4=10.0.0.5|"
        ));
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|Protocol=17|"
        ));
        assert!(!fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=BITS|RA6=fe80::1|"
        ));
        assert!(fw(
            "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|Protocol=6|"
        ));
        assert!(!fw(""));
        assert!(!fw("мусор без разделителей"));
    }

    #[test]
    fn firewall_address_scope_narrows_only_for_hosts_and_private_ranges() {
        let r = |ra: &str| {
            firewall_rule_blocks_updates(&format!(
                "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|{ra}|"
            ))
            .0
        };
        // Корпоративное правило против одного адреса, частные диапазоны, LocalSubnet — не находка.
        for ok in [
            "RA4=203.0.113.7",
            "RA4=203.0.113.7/255.255.255.255",
            "RA4=10.0.0.0/255.0.0.0",
            "RA4=172.16.0.1-172.31.255.255",
            "RA4=192.168.1.0/24,10.1.1.1",
            "RA6=fe80::/10",
            "RA6=fd00::1-fd00::ffff",
            "RA6=2001:db8::5",
            "RA4=LocalSubnet",
            "RA4=Intranet,10.0.0.5",
        ] {
            assert_eq!(r(ok), Val::Set(false), "{ok}");
        }
        // Широкий диапазон, маска короче /16 вне частных блоков, Internet/DefaultGateway — находка.
        for bad in [
            "RA4=1.0.0.0-223.255.255.255",
            "RA4=0.0.0.0/0",
            "RA4=192.0.0.0/255.0.0.0",
            "RA4=192.168.0.0/15",
            "RA4=172.0.0.0/8",
            "RA4=10.0.0.1-11.0.0.1",
            "RA4=Internet",
            "RA4=DefaultGateway",
            "RA4=10.0.0.5,Internet",
            "RA6=::/0",
            "RA6=2001:db8::/32",
        ] {
            assert_eq!(r(bad), Val::Set(true), "{bad}");
        }
        // Нечитаемое и неожиданное — «неизвестно»; широкое рядом с мусором остаётся находкой.
        for odd in [
            "RA4=",
            "RA4=мусор",
            "RA4=10.0.0.5-",
            "RA4=10.0.0.9-10.0.0.1",
            "RA4=10.0.0.0/255.0.255.0",
            "RA4=10.0.0.0/33",
            "RA4=DNS",
        ] {
            assert_eq!(r(odd), Val::Unknown, "{odd}");
        }
        assert_eq!(r("RA4=мусор,Internet"), Val::Set(true));
        // До 4 одиночных публичных адресов — узко; больше (в сумме по RA4 и RA6) — «неизвестно», широкое остаётся находкой.
        assert_eq!(r("RA4=1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4"), Val::Set(false));
        assert_eq!(
            r("RA4=1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5"),
            Val::Unknown
        );
        assert_eq!(
            r("RA4=1.1.1.1,2.2.2.2,3.3.3.3|RA6=2001:db8::1,2001:db8::2"),
            Val::Unknown
        );
        assert_eq!(
            r("RA4=1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5,Internet"),
            Val::Set(true)
        );
        assert_eq!(
            r("RA4=10.0.0.1,10.0.0.2,10.0.0.3,10.0.0.4,10.0.0.5"),
            Val::Set(false)
        );
        // Больше 64 элементов: широкий элемент среди них — находка, иначе «неизвестно».
        let p = vec!["10.0.0.1"; 70].join(",");
        assert_eq!(r(&format!("RA4={p}")), Val::Unknown);
        assert_eq!(r(&format!("RA4={p},Internet")), Val::Set(true));
        assert_eq!(r(&format!("RA4={p},0.0.0.0/0")), Val::Set(true));
        // Мусор в правиле, которое и так не блокирует, неизвестностью не становится.
        assert_eq!(
            firewall_rule_blocks_updates(
                "v2.31|Action=Allow|Active=TRUE|Dir=Out|Svc=wuauserv|RA4=мусор|"
            )
            .0,
            Val::Set(false)
        );
    }

    #[test]
    fn firewall_single_public_limit_counts_across_rules() {
        let rule = |ra: &str| {
            Some(format!(
                "v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|RA4={ra}|"
            ))
        };
        let all = |rules: Vec<Option<String>>| firewall_rules_block_updates(rules);
        // T-0119: предел не обходится дроблением адресов на несколько правил.
        assert_eq!(
            all(vec![
                rule("203.0.113.1,203.0.113.2,203.0.113.3"),
                rule("203.0.113.4,203.0.113.5")
            ]),
            Val::Unknown
        );
        assert_eq!(
            all(vec![
                rule("203.0.113.1,203.0.113.2"),
                rule("203.0.113.3,203.0.113.4")
            ]),
            Val::Set(false)
        );
        // Адреса неблокирующих правил в сумму не идут.
        let allow =
            "v2.31|Action=Allow|Active=TRUE|Dir=Out|Svc=wuauserv|RA4=203.0.113.1,203.0.113.2|";
        assert_eq!(
            all(vec![
                Some(allow.into()),
                rule("203.0.113.3,203.0.113.4,203.0.113.5,203.0.113.6")
            ]),
            Val::Set(false)
        );
        // Блокирующее правило важнее неизвестного; нечитаемое правило — «неизвестно»; правил нет — чисто.
        let five = "203.0.113.1,203.0.113.2,203.0.113.3,203.0.113.4,203.0.113.5";
        assert_eq!(
            all(vec![rule(five), None, rule("Internet")]),
            Val::Set(true)
        );
        assert_eq!(all(vec![None]), Val::Unknown);
        assert_eq!(all(vec![]), Val::Set(false));
    }

    #[test]
    fn firewall_address_parsing_survives_untrusted_text() {
        let long = "9".repeat(100_000);
        let many = vec!["10.0.0.1"; 10_000].join(",");
        for v in [
            long.clone(),
            many,
            format!("{long}-{long}"),
            format!("{long}/{long}"),
            ",".repeat(5000),
            "-/-,/,-".into(),
            "\u{0}\u{ffff}///---".into(),
            "::ffff:1.2.3.4/999999999999".into(),
        ] {
            let rule =
                format!("v2.31|Action=Block|Active=TRUE|Dir=Out|Svc=wuauserv|RA4={v}|RA6={v}|");
            assert_eq!(firewall_rule_blocks_updates(&rule).0, Val::Unknown);
        }
    }

    #[test]
    fn indirect_blocking_is_flagged_and_unknown_is_check_failed() {
        let mut r = healthy();
        r.hosts_blocks_updates = Val::Set(true);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_BLOCKED_HOSTS]);
        // Оба способа сразу — по событию на способ.
        r.firewall_blocks_updates = Val::Set(true);
        assert_eq!(
            subjects(&r),
            [
                SUBJECT_UPDATES_BLOCKED_HOSTS,
                SUBJECT_UPDATES_BLOCKED_FIREWALL
            ]
        );
        r.hosts_blocks_updates = Val::Set(false);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_BLOCKED_FIREWALL]);
        // Файла hosts нет или раздела правил нет — штатно.
        let mut r = healthy();
        r.hosts_blocks_updates = Val::Unset;
        r.firewall_blocks_updates = Val::Unset;
        assert!(events(&r).is_empty());
        // Нечитаемое — не «в порядке»; найденная блокировка не скрывается нечитаемым соседом.
        r.hosts_blocks_updates = Val::Unknown;
        assert_eq!(subjects(&r), [CHECK_FAILED]);
        r.firewall_blocks_updates = Val::Set(true);
        assert_eq!(
            subjects(&r),
            [SUBJECT_UPDATES_BLOCKED_FIREWALL, CHECK_FAILED]
        );
        // Нечитаемые правила брандмауэра: не check_failed, а «неполно»; другие находки не теряются.
        let mut r = healthy();
        r.firewall_blocks_updates = Val::Unknown;
        assert!(events(&r).is_empty() && r.is_incomplete());
        r.hosts_blocks_updates = Val::Set(true);
        assert_eq!(subjects(&r), [SUBJECT_UPDATES_BLOCKED_HOSTS]);
        assert!(!healthy().is_incomplete());
    }

    #[test]
    fn mdm_pause_candidates_are_ignored_until_verified() {
        let ev = |r: &RawUpdate, verified: bool| {
            r.to_events_with(
                NOW,
                || "00000000-0000-4000-8000-000000000001".into(),
                verified,
            )
            .unwrap()
            .iter()
            .map(|e| e.subject().map(|s| s.name().to_owned()))
            .collect::<Vec<_>>()
        };
        let mut r = healthy();
        r.mdm_pause_quality = Val::Set(1);
        r.mdm_pause_feature = Val::Unknown;
        // Источник не подтверждён в ВМ: значения читаются, но вердикта не меняют.
        assert!(events(&r).is_empty());
        assert!(ev(&r, false).is_empty());
        // После подтверждения: 1 — пауза, нечитаемое и странное — неизвестно, 0/нет — ничего.
        r.mdm_pause_feature = Val::Unset;
        assert_eq!(ev(&r, true), [Some(SUBJECT_UPDATES_PAUSED.to_owned())]);
        r.mdm_pause_quality = Val::Set(0);
        assert!(ev(&r, true).is_empty());
        for v in [Val::Unknown, Val::Set(2)] {
            r.mdm_pause_feature = v;
            assert_eq!(ev(&r, true), [None]);
        }
    }

    #[test]
    fn report_part_never_checks_an_incomplete_component() {
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        let part = |r: &RawUpdate| report_part::<()>(Ok(r.clone()), NOW, id).unwrap();
        let p = part(&healthy());
        assert_eq!(p.checked, Some(Component::WindowsUpdate));
        assert!(p.incomplete.is_empty());
        let mut r = healthy();
        r.firewall_blocks_updates = Val::Unknown;
        let p = part(&r);
        assert_eq!(p.checked, None);
        assert_eq!(
            p.incomplete,
            [(Component::WindowsUpdate, IncompleteReason::SourceUnread)]
        );
        let p = report_part::<()>(Err(()), NOW, id).unwrap();
        assert_eq!((p.checked, p.incomplete), (None, vec![]));
        assert_eq!(p.events.len(), 1);
    }

    #[test]
    fn unknown_fields_are_reported_by_field_name_only() {
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        let mut fields = None;
        let mut r = healthy();
        r.service_start = None;
        r.bits_start = Val::Set(7);
        let p = report_part_noting::<()>(Ok(r), NOW, id, |f| fields = Some(f.to_vec())).unwrap();
        assert!(p.events.iter().any(|e| e.kind() == EventKind::CheckFailed));
        let f = fields.unwrap();
        assert_eq!(f, [UnknownField::ServiceStart, UnknownField::BitsStart]);
        // Строка журнала — фиксированная, без значений (7 из `bits_start` в неё не попадает).
        for l in f.iter().map(|f| f.log_line()) {
            assert!(l.starts_with("windows_update: unknown "));
            assert!(!l.bytes().any(|b| b.is_ascii_digit()));
        }
        // Здоровое состояние причин не даёт.
        let mut none = None;
        report_part_noting::<()>(Ok(healthy()), NOW, id, |f| none = Some(f.to_vec())).unwrap();
        assert_eq!(none, Some(vec![]));
    }

    #[test]
    fn err_from_collect_is_check_failed_not_checked_not_incomplete() {
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        let mut called = false;
        let p = report_part_noting::<()>(Err(()), NOW, id, |f| {
            called = true;
            assert!(f.is_empty());
        })
        .unwrap();
        assert!(called);
        assert_eq!((p.checked, p.incomplete), (None, vec![]));
        assert_eq!(p.events.len(), 1);
        assert_eq!(p.events[0].kind(), EventKind::CheckFailed);
    }

    #[test]
    fn journal_does_not_grow_from_repeats() {
        let mut last = Vec::new();
        let set = [UnknownField::ServiceStart, UnknownField::BitsStart];
        assert_eq!(journal_lines(&mut last, &set).len(), 2);
        for _ in 0..100 {
            assert!(journal_lines(&mut last, &set).is_empty());
        }
        assert_eq!(
            journal_lines(&mut last, &[UnknownField::RebootPending]).len(),
            1
        );
        assert!(journal_lines(&mut last, &[]).is_empty());
        assert_eq!(journal_lines(&mut last, &set).len(), 2);
    }

    #[test]
    fn bad_timestamp_is_rejected_by_schema() {
        assert!(healthy().to_events("вчера", || "x".into()).is_err());
    }

    fn win10(edition: &str, ubr: Val<u32>, esu_year: Val<u32>) -> RawUpdate {
        RawUpdate {
            build: Some(19045),
            edition: Some(edition.into()),
            ubr,
            esu_year,
            ..healthy()
        }
    }

    #[test]
    fn esu_license_is_confirmed_until_its_last_day() {
        for (year, end, label) in [
            (2, ymd(2027, 10, 12), SUBJECT_OS_ESU_2027),
            (3, ymd(2028, 10, 10), SUBJECT_OS_ESU_2028),
        ] {
            // Лицензия подтверждает ESU только вместе с установленным обновлением ESU.
            for (ubr, last_day) in [
                (Val::Set(6575), OsSupport::Esu(label)),
                (Val::Set(7943), OsSupport::Esu(label)),
                (Val::Set(6574), OsSupport::Unsupported),
                (Val::Set(6456), OsSupport::Unsupported),
                (Val::Unknown, OsSupport::EsuUnknown),
                (Val::Unset, OsSupport::EsuUnknown),
            ] {
                let r = win10("Professional", ubr, Val::Set(year));
                assert_eq!(os_support(&r, end), last_day, "{ubr:?}");
                assert_eq!(os_support(&r, end + 1), OsSupport::Unsupported, "{ubr:?}");
            }
        }
        let r = win10("Professional", Val::Set(7943), Val::Set(2));
        assert_eq!(
            events(&r),
            [(
                EventKind::ProtectionStateChanged,
                Severity::Info,
                Some(SUBJECT_OS_ESU_2027.into())
            )]
        );
        // Оплачен только первый год: он закончился 2026-10-13.
        let r = win10("Professional", Val::Set(7943), Val::Set(1));
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED]);
        // Другим сборкам лицензия ESU ничего не даёт.
        let r = RawUpdate {
            build: Some(19044),
            ..win10("Professional", Val::Set(7943), Val::Set(3))
        };
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED]);
    }

    #[test]
    fn esu_absent_when_no_fix_after_end_of_support() {
        for ubr in [5000, 6456, 6466, 6574] {
            for lic in [Val::Unset, Val::Unknown] {
                let r = win10("Core", Val::Set(ubr), lic);
                assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED], "{ubr}");
            }
        }
    }

    #[test]
    fn esu_unknown_is_neither_high_nor_silent_and_ends_with_the_program() {
        for (ubr, lic) in [
            (Val::Set(6575), Val::Unset),
            (Val::Set(7943), Val::Unknown),
            (Val::Unknown, Val::Unset),
            (Val::Unset, Val::Unset),
            (Val::Set(7943), Val::Set(4)), // такого года нет
        ] {
            let r = win10("Core", ubr, lic);
            assert_eq!(
                events(&r),
                [(
                    EventKind::ProtectionStateChanged,
                    Severity::Medium,
                    Some(SUBJECT_OS_ESU_UNKNOWN.into())
                )]
            );
        }
        // Домашняя программа — до 2027-10-12, у остальных редакций возможна корпоративная до 2028-10-10.
        for (edition, end) in [
            ("Core", ymd(2027, 10, 12)),
            ("CoreSingleLanguage", ymd(2027, 10, 12)),
            ("Professional", ymd(2028, 10, 10)),
            ("Enterprise", ymd(2028, 10, 10)),
        ] {
            let r = win10(edition, Val::Set(7943), Val::Unset);
            assert_eq!(os_support(&r, end), OsSupport::EsuUnknown, "{edition}");
            assert_eq!(os_support(&r, end + 1), OsSupport::Unsupported, "{edition}");
        }
    }

    /// Сборка LTSB/LTSC с ESU, первая ревизия, с которой обновления могут быть только по ESU, конец обычной поддержки и
    /// годы 1, 2, 3.
    type LtscEsu = (u32, u32, i64, [(i64, &'static str); 3]);
    const LTSC_ESU: [LtscEsu; 2] = [
        (
            14393,
            9688,
            ymd(2026, 10, 13),
            [
                (ymd(2027, 10, 12), SUBJECT_OS_ESU_LTSB_2027),
                (ymd(2028, 10, 10), SUBJECT_OS_ESU_LTSB_2028),
                (ymd(2029, 10, 9), SUBJECT_OS_ESU_LTSB_2029),
            ],
        ),
        (
            19044,
            7944,
            ymd(2027, 1, 12),
            [
                (ymd(2028, 1, 11), SUBJECT_OS_ESU_LTSC_2028),
                (ymd(2029, 1, 9), SUBJECT_OS_ESU_LTSC_2029),
                (ymd(2030, 1, 8), SUBJECT_OS_ESU_LTSC_2030),
            ],
        ),
    ];

    fn ltsc(build: u32, edition: &str, ubr: Val<u32>, esu_year: Val<u32>) -> RawUpdate {
        RawUpdate {
            build: Some(build),
            ..win10(edition, ubr, esu_year)
        }
    }

    /// Программа ESU сборки, как если бы номер первого обновления уже опубликовали.
    fn published(build: u32) -> Esu {
        Esu {
            first_known: true,
            ..*esu_for(build, Some("EnterpriseS")).unwrap()
        }
    }

    #[test]
    fn ltsc_esu_license_is_confirmed_until_its_last_day() {
        for (build, first, free, years) in LTSC_ESU {
            let esu = published(build);
            for edition in ["EnterpriseS", "EnterpriseSN"] {
                for (n, (end, label)) in (1..).zip(years) {
                    let lic = Val::Set(n);
                    let r = ltsc(build, edition, Val::Set(first), lic);
                    assert_eq!(os_support(&r, free), OsSupport::Supported);
                    for day in [free + 1, end] {
                        assert_eq!(esu_support(&r, &esu, day), OsSupport::Esu(label));
                    }
                    assert_eq!(os_support(&r, end + 1), OsSupport::Unsupported);
                    // Лицензия есть, обновлений ESU нет; ревизия не прочиталась.
                    let r = ltsc(build, edition, Val::Set(first - 1), lic);
                    assert_eq!(os_support(&r, free + 1), OsSupport::Unsupported);
                    let r = ltsc(build, edition, Val::Unknown, lic);
                    assert_eq!(os_support(&r, end), OsSupport::EsuUnknown);
                }
            }
        }
    }

    /// Номер первого обновления ESU для LTSC 2021 не опубликован: лицензия ESU не подтверждает ни в один из годов, а
    /// ревизия, вышедшая для всех, по-прежнему значит, что исправлений нет. У LTSB 2016 номер известен.
    #[test]
    fn ltsc_2021_license_is_not_enough_until_the_first_esu_update_is_known() {
        let (_, _, free, years) = LTSC_ESU[1];
        for (n, (end, _)) in (1..).zip(years) {
            for ubr in [7944, 60_000] {
                let r = ltsc(19044, "EnterpriseS", Val::Set(ubr), Val::Set(n));
                for day in [free + 1, end] {
                    assert_eq!(os_support(&r, day), OsSupport::EsuUnknown, "{ubr}");
                }
            }
            let r = ltsc(19044, "EnterpriseS", Val::Set(7943), Val::Set(n));
            assert_eq!(os_support(&r, free + 1), OsSupport::Unsupported);
        }
        let (build, first, free, years) = LTSC_ESU[0];
        let r = ltsc(build, "EnterpriseS", Val::Set(first), Val::Set(1));
        assert_eq!(os_support(&r, free + 1), OsSupport::Esu(years[0].1));
    }

    /// Домашней программы у LTSB/LTSC нет: ответ «лицензии нет» — это «ESU нет» при любой ревизии, сразу после срока.
    #[test]
    fn ltsc_without_license_is_unsupported_at_any_revision() {
        for (build, first, free, years) in LTSC_ESU {
            for ubr in [
                Val::Set(first - 1),
                Val::Set(first),
                Val::Set(60_000),
                Val::Unset,
                Val::Unknown,
            ] {
                let r = ltsc(build, "EnterpriseS", ubr, Val::Unset);
                assert_eq!(os_support(&r, free), OsSupport::Supported, "{ubr:?}");
                for day in [free + 1, years[2].0] {
                    assert_eq!(os_support(&r, day), OsSupport::Unsupported, "{ubr:?}");
                }
            }
        }
    }

    /// Служба лицензирования не ответила: ESU не подтверждается, срок — до конца третьего года.
    #[test]
    fn ltsc_licensing_failure_is_unknown_until_the_program_ends() {
        for (build, first, free, years) in LTSC_ESU {
            for ubr in [Val::Set(first), Val::Unknown] {
                let r = ltsc(build, "EnterpriseS", ubr, Val::Unknown);
                for day in [free + 1, years[2].0] {
                    assert_eq!(os_support(&r, day), OsSupport::EsuUnknown, "{build}");
                }
                assert_eq!(os_support(&r, years[2].0 + 1), OsSupport::Unsupported);
            }
            let r = ltsc(build, "EnterpriseS", Val::Set(first - 1), Val::Unknown);
            assert_eq!(os_support(&r, free), OsSupport::Supported);
            assert_eq!(os_support(&r, free + 1), OsSupport::Unsupported);
        }
    }

    /// ESU этих сборок — только для LTSB/LTSC: остальным редакциям ни лицензия, ни обновления ничего не дают.
    #[test]
    fn ltsc_esu_does_not_apply_to_other_editions() {
        for (build, ..) in LTSC_ESU {
            for edition in [
                "Core",
                "Professional",
                "Enterprise",
                "Education",
                "ServerRdsh",
            ] {
                for lic in [Val::Set(1), Val::Set(3), Val::Unset, Val::Unknown] {
                    let r = ltsc(build, edition, Val::Set(60_000), lic);
                    assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED], "{build} {edition}");
                }
            }
            // IoT Enterprise LTSC: срок по-прежнему неизвестен.
            let r = ltsc(build, "IoTEnterpriseS", Val::Set(60_000), Val::Set(3));
            assert_eq!(subjects(&r), [CHECK_FAILED]);
        }
    }

    /// Редакция не прочиталась или нестандартная: срок берётся самый поздний, но программы ESU у неё нет.
    #[test]
    fn ltsc_esu_does_not_apply_to_unrecognized_edition() {
        for (build, _, free, _) in LTSC_ESU {
            for edition in [None, Some("Foo")] {
                assert!(esu_for(build, edition).is_none(), "{build} {edition:?}");
                for lic in [Val::Set(3), Val::Unset, Val::Unknown] {
                    let r = RawUpdate {
                        edition: edition.map(Into::into),
                        ..ltsc(build, "", Val::Set(60_000), lic)
                    };
                    assert_eq!(os_support(&r, free), OsSupport::Supported);
                    assert_eq!(os_support(&r, free + 1), OsSupport::Unsupported);
                }
            }
        }
    }

    #[test]
    fn ltsc_esu_does_not_hide_other_findings() {
        for (build, first, free, years) in LTSC_ESU {
            let mut r = ltsc(build, "EnterpriseS", Val::Set(first), Val::Set(3));
            r.service_start = Some(4);
            r.last_install_day = Some(free - STALE_UPDATE_DAYS);
            let id = || "00000000-0000-4000-8000-000000000001".to_owned();
            let ev = r.to_events("2027-01-13T10:00:00Z", id).unwrap();
            assert!(ev.iter().any(|e| e.kind() == EventKind::UpdateMissing));
            let names: Vec<_> = ev
                .iter()
                .filter_map(|e| Some(e.subject()?.name()))
                .collect();
            // Для LTSC 2021 номер первого обновления ESU ещё не известен.
            let esu = if build == 19044 {
                SUBJECT_OS_ESU_UNKNOWN
            } else {
                years[2].1
            };
            assert_eq!(names, [esu, SUBJECT_UPDATES_DISABLED], "{build}");
        }
    }

    /// Сбой службы лицензирования и домашняя ESU дают одну находку, но сбой виден в журнале.
    /// Компонент при этом проверен (T-0206): неизвестно только наличие ESU, остальное прочитано.
    #[test]
    fn licensing_failure_is_journaled_and_component_stays_checked() {
        let id = || "00000000-0000-4000-8000-000000000001".to_owned();
        for (lic, failed) in [(Val::Unknown, true), (Val::Unset, false)] {
            let r = win10("Core", Val::Set(7943), lic);
            assert_eq!(subjects(&r), [SUBJECT_OS_ESU_UNKNOWN]);
            let mut fields = None;
            let p =
                report_part_noting::<()>(Ok(r), NOW, id, |f| fields = Some(f.to_vec())).unwrap();
            assert!(p.incomplete.is_empty());
            assert_eq!(p.checked, Some(Component::WindowsUpdate));
            let want = if failed {
                vec![UnknownField::EsuLicense]
            } else {
                vec![]
            };
            assert_eq!(fields, Some(want));
        }
    }

    #[test]
    fn esu_does_not_hide_other_findings() {
        let mut r = win10("Professional", Val::Set(7943), Val::Set(2));
        r.service_start = Some(4);
        r.pause_end_day = Val::Set(today() + 7);
        r.last_install_day = Some(today() - STALE_UPDATE_DAYS);
        let ev = events(&r);
        assert!(ev.iter().any(|e| e.0 == EventKind::UpdateMissing));
        let names: Vec<_> = ev.into_iter().filter_map(|e| e.2).collect();
        assert_eq!(
            names,
            [
                SUBJECT_OS_ESU_2027,
                SUBJECT_UPDATES_DISABLED,
                SUBJECT_UPDATES_PAUSED
            ]
        );
    }

    /// Служба лицензирования отдаёт список: активированная Windows в нём не должна сойти за лицензию ESU.
    #[cfg(windows)]
    #[test]
    fn only_the_esu_license_itself_counts() {
        use windows_sys::core::GUID;
        use windows_sys::Win32::Security::Authentication::Identity::SL_LICENSING_STATUS;
        let item = |id, status| SL_LICENSING_STATUS {
            SkuId: GUID::from_u128(id),
            eStatus: status,
            ..Default::default()
        };
        let sku = ESU_22H2.years[1].sku;
        assert_eq!(win::licensed(&[item(1, 1), item(sku, 0)], sku), Some(false));
        assert_eq!(win::licensed(&[item(1, 0), item(sku, 1)], sku), Some(true));
        // Льготный период и «уведомление» — не активирована.
        for st in [2, 3] {
            assert_eq!(win::licensed(&[item(sku, st)], sku), Some(false));
        }
        assert_eq!(win::licensed(&[item(1, 1)], sku), None);
        assert_eq!(win::licensed(&[], sku), None);
    }

    /// Лицензии каждой программы свои: лицензия ESU другой сборки не подходит ни к одному году.
    #[test]
    fn esu_license_of_another_build_is_not_accepted() {
        let programs = [
            esu_for(19045, Some("Enterprise")),
            esu_for(14393, Some("EnterpriseS")),
            esu_for(19044, Some("EnterpriseS")),
        ]
        .map(Option::unwrap);
        let skus: Vec<u128> = programs
            .iter()
            .flat_map(|p| p.years.iter().map(|y| y.sku))
            .collect();
        let mut unique = skus.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), 9);
        // Запрос идёт только по своей программе, у остальных редакций этих сборок его нет вовсе.
        for build in [14393, 19044] {
            for e in ["Core", "Professional", "Enterprise", "IoTEnterpriseS"] {
                assert!(esu_for(build, Some(e)).is_none(), "{build} {e}");
            }
        }
        #[cfg(windows)]
        for own in &skus {
            use windows_sys::core::GUID;
            use windows_sys::Win32::Security::Authentication::Identity::SL_LICENSING_STATUS;
            let others: Vec<_> = skus
                .iter()
                .filter(|s| *s != own)
                .map(|s| SL_LICENSING_STATUS {
                    SkuId: GUID::from_u128(*s),
                    eStatus: 1,
                    ..Default::default()
                })
                .collect();
            assert_eq!(win::licensed(&others, *own), None);
        }
    }

    /// Следы домашней ESU в профиле пользователя меняет сам пользователь. Модуль читает реестр одной функцией `open` и
    /// только из HKLM, поэтому такое значение до вердикта не доходит, и без лицензии `os_unsupported` остаётся.
    #[test]
    fn user_writable_values_never_confirm_esu() {
        let src = include_str!("windows_update.rs");
        let code = src.split("\nmod tests {").next().unwrap();
        for bad in ["HKEY_CURRENT_USER", "HKEY_USERS", "RegOpenCurrentUser"] {
            assert!(!code.contains(bad), "{bad}");
        }
        assert_eq!(code.matches("RegOpenKeyExW(").count(), 1);
        let r = win10("Core", Val::Set(6466), Val::Unset);
        assert_eq!(subjects(&r), [SUBJECT_OS_UNSUPPORTED]);
    }

    /// Живое чтение только на чтение; ничего не меняет и не обращается к сети.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        let r = super::collect().expect("чтение состояния Windows Update");
        assert!(r.build.is_some_and(|b| b >= 10240));
        assert!(r.service_start.is_some());
        assert!(matches!(r.ubr, Val::Set(_)));
        // Видно с `--nocapture`: так проверяют ESU на настоящей Windows 10.
        eprintln!("ESU: {:?} {:?} {:?}", r.build, r.ubr, r.esu_year);
    }
}
