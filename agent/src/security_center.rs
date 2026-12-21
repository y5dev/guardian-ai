//! Сторонние антивирус и брандмауэр из Центра безопасности Windows (WSC). Только чтение: WMI-классы
//! `AntiVirusProduct` и `FirewallProduct` (`ROOT\SecurityCenter2`) через COM — без PowerShell, без регистрации и
//! изменения продуктов. Безопасность COM задаёт `com::init`; модуль сам `CoInitializeSecurity` не вызывает.
//!
//! Регистрацию в WSC может подделать любая программа с правами администратора, поэтому регистрация сама по себе ничего
//! не доказывает. Продукт считается **подтверждённым**, только если одновременно:
//! - `productState` — «включён», а у антивируса ещё и «базы актуальны»;
//! - его исполняемый файл (`pathToSignedProductExe` или `pathToSignedReportingExe`) лежит в `Program Files` системного
//!   диска (каталог, куда пишут только администраторы), но не в каталогах самого Defender (его `MsMpEng.exe` работает
//!   и в пассивном режиме — подделка не должна «подтверждаться» им);
//! - **движок** продукта запущен: работающая служба Win32 из диспетчера служб (SCM), исполняемый файл которой —
//!   **этот же путь** (имя без пути не доверие). Интерфейс, который пользователь запускает сам, — не служба: после
//!   удаления антивируса в WSC может остаться запись «включён и актуален», а `pathToSignedProductExe` часто указывает
//!   на такой интерфейс;
//! - если подпись проверялась (`signature::inspect`) — она действительна и подписант не Microsoft (сторонний продукт
//!   Microsoft не подписывает). Без проверки подписи классификация работает, подпись — дополнительное условие;
//! - служба движка — защищённый процесс уровня antimalware: так запускается служба антивируса с ELAM-подписью, как
//!   требует регистрация в WSC через документированный API; обычная подписанная программа так не запустится. Уровень
//!   берётся у самого процесса (`GetProcessInformation(ProcessProtectionLevelInfo)`, процесс открывается только с
//!   `PROCESS_QUERY_LIMITED_INFORMATION`); если процесс открыть нельзя (служба SYSTEM, а мы — обычный пользователь
//!   или LocalService), — из защищённого запуска службы в SCM (`SERVICE_CONFIG_LAUNCH_PROTECTED`). Всё остальное,
//!   включая непрочитанный уровень, — не PPL («неизвестно» ≠ «защищён»).
//!
//! Прошёл всё, кроме PPL, — **подтверждён частично** (`Verdict::Partial`): легитимные продукты без PPL бывают, поэтому
//! это не тревога, но и не полное подтверждение — в оценке low с пометкой (DEF-007 / FW-004), а не info.
//! Не прошёл остальное — «не подтверждён», и Defender/брандмауэр оцениваются как при выключенной защите. Сбой чтения WSC — это
//! `Unavailable` («не удалось проверить»), а не «стороннего продукта нет».
//! `displayName` и пути — недоверенный текст: имя обрезается, обезличивается (`redact`) и проходит проверку схемы
//! (`SafeText`), пути — только через `anonymize::normalize_path`. В события и subject правил они не попадают.
// data-inventory: DI-019 (docs/DATA_INVENTORY.md)

use crate::anonymize::{normalize_path, redact, Identity};
use crate::signature::{FileTrust, SignatureStatus};
use guardian_shared_types::Subject;

/// Больше записей одного вида не разбираем: регистрацию мог раздуть кто угодно с правами администратора.
const MAX_PRODUCTS: usize = 16;
const MAX_NAME_CHARS: usize = 128;
/// Так в WSC зарегистрирован сам Defender (не путь к файлу). Узнаём его только по этому значению, не по имени.
const DEFENDER_PATH: &str = "windowsdefender://";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Antivirus,
    Firewall,
}

/// Сырая запись WSC (недоверенная: любое поле может отсутствовать или быть подделано).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawProduct {
    pub name: Option<String>,
    pub product_exe: Option<String>,
    pub reporting_exe: Option<String>,
    pub state: Option<u32>,
}

/// Почему продукт не подтверждён (или что подтверждён).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Confirmed,
    /// `productState` не «включён и актуален» (или его нет).
    StateNotOk,
    /// Ни один путь продукта не разобран или лежит вне `Program Files`.
    UntrustedPath,
    /// Движок не запущен: нет работающей службы с путём продукта — например, запущен только интерфейс пользователем.
    NotRunning,
    /// Подпись проверялась и не действительна (или проверить не удалось), нет издателя или издатель — Microsoft.
    BadSignature,
    /// Всё подтверждено, кроме защищённого процесса (PPL antimalware): уровень защиты другой или не прочитан.
    Partial,
}

/// Работающая служба Win32 из SCM.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    pub pid: u32,
    /// Исполняемый файл службы после `normalize_path`.
    pub path: String,
    /// `SERVICE_CONFIG_LAUNCH_PROTECTED`; `None` — не прочитан.
    pub launch_protected: Option<u32>,
}

/// `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` (уровень процесса) и `SERVICE_LAUNCH_PROTECTED_ANTIMALWARE_LIGHT` (запуск
/// службы) — оба 3.
const ANTIMALWARE_LIGHT: u32 = 3;

/// PPL antimalware: уровень процесса, если прочитан, иначе защищённый запуск службы. Оба неизвестны или любой другой
/// уровень (в т. ч. `PROTECTION_LEVEL_NONE`) — нет.
pub fn is_antimalware_ppl(process: Option<u32>, launch: Option<u32>) -> bool {
    process.or(launch) == Some(ANTIMALWARE_LIGHT)
}

/// Исполняемый файл из командной строки службы (`lpBinaryPathName`): в кавычках — до закрывающей; без кавычек — до
/// первого `.exe` включительно (путь с пробелами без кавычек не режется на `C:\Program`), без `.exe` — первое слово.
pub fn service_exe(cmd: &str) -> Option<&str> {
    let cmd = cmd.trim();
    let exe = if let Some(rest) = cmd.strip_prefix('"') {
        rest.split('"').next()?
    } else if let Some(i) = cmd.to_ascii_lowercase().find(".exe") {
        &cmd[..i + 4]
    } else {
        cmd.split(' ').next()?
    };
    (!exe.is_empty()).then_some(exe)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Product {
    pub kind: Kind,
    /// Имя для показа: обрезано, обезличено, прошло `SafeText`; иначе `None`. Не идентификатор и не сигнал доверия.
    pub name: Option<String>,
    /// Обезличенный путь исполняемого файла продукта.
    pub path: Option<String>,
    pub verdict: Verdict,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThirdParty {
    /// WSC не прочитан (сбой, нет прав, нет WSC на сервере) или проверка не запускалась.
    Unknown,
    /// Сторонних продуктов этого вида не зарегистрировано.
    None,
    /// Зарегистрирован, но активность не подтверждена — оценивается как выключенная защита.
    Unconfirmed,
    /// Подтверждён всем, кроме защищённого процесса (PPL antimalware): пометка low, не полная защита.
    Partial,
    Confirmed,
}

/// Тип Windows. На серверных редакциях Центра безопасности нет, и пассивный Defender при стороннем антивирусе там
/// норма; на клиентских «Центр не прочитан» оценивается не мягче, чем «сторонний не подтверждён».
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Host {
    Client,
    Server,
}

/// `wProductType` из ядра (`RtlGetVersion`, `OSVERSIONINFOEXW`): 1 — рабочая станция, 2 — контроллер домена,
/// 3 — сервер. Не определён или неизвестное значение — клиентская Windows (строже).
pub fn host_from_product_type(t: Option<u8>) -> Host {
    match t {
        Some(2 | 3) => Host::Server,
        _ => Host::Client,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecurityCenter {
    Checked(Vec<Product>),
    /// «Не удалось проверить» — штатный статус, не «нет стороннего продукта».
    Unavailable,
}

impl SecurityCenter {
    pub fn third_party(&self, kind: Kind) -> ThirdParty {
        let SecurityCenter::Checked(all) = self else {
            return ThirdParty::Unknown;
        };
        let mut of_kind = all.iter().filter(|p| p.kind == kind).peekable();
        if of_kind.peek().is_none() {
            ThirdParty::None
        } else {
            let v: Vec<Verdict> = of_kind.map(|p| p.verdict).collect();
            if v.contains(&Verdict::Confirmed) {
                ThirdParty::Confirmed
            } else if v.contains(&Verdict::Partial) {
                ThirdParty::Partial
            } else {
                ThirdParty::Unconfirmed
            }
        }
    }
}

/// `productState` (`WSC_SECURITY_PRODUCT_STATE` в битах 12–15, `WSC_SECURITY_SIGNATURE_STATUS` в битах 4–7):
/// включён = 1; базы актуальны = 0. Для брандмауэра признак баз не определён и не проверяется.
fn state_ok(kind: Kind, s: u32) -> bool {
    let on = (s >> 12) & 0xF == 1;
    let fresh = (s >> 4) & 0xF == 0;
    on && (kind == Kind::Firewall || fresh)
}

/// Каталоги Defender внутри `Program Files`: их файлы работают и при пассивном Defender, сторонним продуктом не являются.
const DEFENDER_DIRS: [&str; 2] = [
    "windows defender\\",
    "windows defender advanced threat protection\\",
];

/// Путь в `Program Files` системного диска, вне каталогов Defender (после нормализатора: `..`, переменные и регистр
/// уже разобраны).
fn trusted_location(norm: &str, sd: char) -> bool {
    let p = norm.to_lowercase();
    let sd = sd.to_ascii_lowercase();
    [r"\program files\", r"\program files (x86)\"]
        .iter()
        .filter_map(|d| p.strip_prefix(&format!("{sd}:{d}")))
        .any(|rest| !rest.is_empty() && !DEFENDER_DIRS.iter().any(|x| rest.starts_with(x)))
}

/// Подпись действительна и выдана не Microsoft (издатель — из проверенной цепочки, уже санитизирован).
fn signer_ok(t: &FileTrust) -> bool {
    t.signature == SignatureStatus::Signed
        && t.publisher
            .as_deref()
            .is_some_and(|p| !p.trim().to_lowercase().starts_with("microsoft"))
}

fn exe(p: &Option<String>) -> Option<&str> {
    p.as_deref().map(|s| s.trim().trim_matches('"'))
}

fn clean_name(raw: Option<&str>, id: &Identity) -> Option<String> {
    let short: String = raw?.trim().chars().take(MAX_NAME_CHARS).collect();
    let name = redact(&short, id);
    Subject::new(name.clone(), None, None).ok().map(|_| name)
}

/// Чистая классификация. `services` — работающие службы (пути нормализованы с тем же `id`); `sig` — хеш и подпись
/// файла по обезличенному пути в `Program Files` (`None` — подпись не проверялась); `probe` — уровень защиты процесса
/// по PID и ожидаемому обезличенному пути (на Windows — `win::probe`, сверяет путь, чтобы PID не подменился;
/// `None` — процесс не открыт или уровень не прочитан).
pub fn classify(
    rows: &[(Kind, RawProduct)],
    services: &[Service],
    id: &Identity,
    sig: &mut dyn FnMut(&str) -> Option<FileTrust>,
    probe: &mut dyn FnMut(u32, &str) -> Option<u32>,
) -> SecurityCenter {
    let mut out = Vec::new();
    for kind in [Kind::Antivirus, Kind::Firewall] {
        let rows = rows.iter().filter(|(k, _)| *k == kind).map(|(_, r)| r);
        for r in rows.take(MAX_PRODUCTS) {
            if exe(&r.product_exe).is_some_and(|p| p.eq_ignore_ascii_case(DEFENDER_PATH)) {
                continue; // сам Defender — его состояние читает defender.rs
            }
            let paths: Vec<String> = [exe(&r.product_exe), exe(&r.reporting_exe)]
                .into_iter()
                .flatten()
                .filter_map(|p| normalize_path(p, id))
                .collect();
            let trusted: Vec<&String> = paths
                .iter()
                .filter(|p| trusted_location(p, id.system_drive))
                .collect();
            // Движок: работающая служба с путём продукта. Среди нескольких — защищённая первой.
            let mut engines: Vec<(&String, bool)> = Vec::new();
            for p in &trusted {
                let key = p.to_lowercase();
                for s in services.iter().filter(|s| s.path.to_lowercase() == key) {
                    engines.push((p, is_antimalware_ppl(probe(s.pid, p), s.launch_protected)));
                }
            }
            engines.sort_by_key(|(_, ppl)| !ppl);
            let live = engines.first().copied();
            let verdict = if !r.state.is_some_and(|s| state_ok(kind, s)) {
                Verdict::StateNotOk
            } else if trusted.is_empty() {
                Verdict::UntrustedPath
            } else if let Some((p, ppl)) = live {
                match sig(p) {
                    Some(t) if !signer_ok(&t) => Verdict::BadSignature,
                    _ if ppl => Verdict::Confirmed,
                    _ => Verdict::Partial,
                }
            } else {
                Verdict::NotRunning
            };
            let live = live.map(|(p, _)| p);
            out.push(Product {
                kind,
                name: clean_name(r.name.as_deref(), id),
                path: live.cloned().or_else(|| paths.first().cloned()),
                verdict,
            });
        }
    }
    SecurityCenter::Checked(out)
}

#[cfg(windows)]
pub use win::{collect, host, probe, services};

#[cfg(windows)]
mod win {
    use super::*;
    use crate::signature::{inspect, TrustCache};
    use serde::Deserialize;
    use std::path::Path;
    use wmi::WMIConnection;

    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Row {
        display_name: Option<String>,
        path_to_signed_product_exe: Option<String>,
        path_to_signed_reporting_exe: Option<String>,
        product_state: Option<u32>,
    }

    /// Тип Windows по `wProductType` из ядра, а не по строке редакции из реестра (её подделать проще).
    pub fn host() -> Host {
        use std::mem::{size_of, zeroed};
        use windows_sys::Wdk::System::SystemServices::RtlGetVersion;
        use windows_sys::Win32::System::SystemInformation::{OSVERSIONINFOEXW, OSVERSIONINFOW};
        // SAFETY: структура обнулена, размер указан как у расширенной; RtlGetVersion только заполняет её и по
        // dwOSVersionInfoSize понимает, что ей передан OSVERSIONINFOEXW.
        let mut v: OSVERSIONINFOEXW = unsafe { zeroed() };
        v.dwOSVersionInfoSize = size_of::<OSVERSIONINFOEXW>() as u32;
        // SAFETY: v валидна на время вызова; OSVERSIONINFOEXW начинается с полей OSVERSIONINFOW.
        let status =
            unsafe { RtlGetVersion((&mut v as *mut OSVERSIONINFOEXW).cast::<OSVERSIONINFOW>()) };
        host_from_product_type((status >= 0).then_some(v.wProductType))
    }

    const FIELDS: &str =
        "displayName, pathToSignedProductExe, pathToSignedReportingExe, productState";

    /// Читает WSC и проверяет активность продуктов. Никогда не падает: сбой WMI (нет прав, нет WSC на сервере) или
    /// списка процессов — `Unavailable`. `ComSecurity` — безопасность COM процесса уже задана (`com::init`).
    pub fn collect(_com: &crate::com::ComSecurity, id: &Identity) -> SecurityCenter {
        let rows = WMIConnection::with_namespace_path("ROOT\\SecurityCenter2").and_then(|con| {
            let q = |class: &str| con.raw_query::<Row>(format!("SELECT {FIELDS} FROM {class}"));
            Ok([
                (Kind::Antivirus, q("AntiVirusProduct")?),
                (Kind::Firewall, q("FirewallProduct")?),
            ])
        });
        let (Ok(rows), Some(running)) = (rows, services(id)) else {
            return SecurityCenter::Unavailable;
        };
        let rows: Vec<(Kind, RawProduct)> = rows
            .into_iter()
            .flat_map(|(k, v)| v.into_iter().map(move |r| (k, r)))
            .map(|(k, r)| {
                (
                    k,
                    RawProduct {
                        name: r.display_name,
                        product_exe: r.path_to_signed_product_exe,
                        reporting_exe: r.path_to_signed_reporting_exe,
                        state: r.product_state,
                    },
                )
            })
            .collect();
        let mut cache = TrustCache::default();
        // Путь в Program Files обезличивать нечего: нормализованный путь и есть путь к файлу.
        classify(
            &rows,
            &running,
            id,
            &mut |p| Some(inspect(Path::new(p), &mut cache)),
            &mut |pid, want| probe(pid, want, id),
        )
    }

    /// Работающие службы Win32 с путём исполняемого файла и защищённым запуском. Только чтение: SCM открывается с
    /// `SC_MANAGER_ENUMERATE_SERVICE`, служба — с `SERVICE_QUERY_CONFIG` (доступно обычному пользователю). Служба, чью
    /// конфигурацию прочитать нельзя, пропускается; сбой перечисления — `None`.
    pub fn services(id: &Identity) -> Option<Vec<Service>> {
        use std::ptr::null;
        use windows_sys::Win32::Foundation::{GetLastError, ERROR_MORE_DATA};
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW,
            ENUM_SERVICE_STATUS_PROCESSW, SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE,
            SERVICE_ACTIVE, SERVICE_RUNNING, SERVICE_WIN32,
        };
        // SAFETY: локальный SCM, только право перечисления; дескриптор закрывается ниже.
        let scm = unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_ENUMERATE_SERVICE) };
        if scm.is_null() {
            return None;
        }
        let mut out = Vec::new();
        let mut buf: Vec<u64> = vec![0; 8 * 1024]; // u64 — выравнивание для структур с указателями
        let mut resume = 0u32;
        let mut done = false;
        // ponytail: не больше 64 порций — иначе SCM ведёт себя странно, считаем сбоем.
        for _ in 0..64 {
            let (mut needed, mut count) = (0u32, 0u32);
            // SAFETY: буфер и его размер в байтах валидны; resume — продолжение между вызовами.
            let ok = unsafe {
                EnumServicesStatusExW(
                    scm,
                    SC_ENUM_PROCESS_INFO,
                    SERVICE_WIN32,
                    SERVICE_ACTIVE,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                    &mut needed,
                    &mut count,
                    &mut resume,
                    null(),
                )
            } != 0;
            // SAFETY: читается сразу после вызова.
            if !ok && unsafe { GetLastError() } != ERROR_MORE_DATA {
                break;
            }
            // SAFETY: SCM записал в начало буфера `count` структур; строки, на которые они указывают, — в том же буфере.
            let items = unsafe {
                std::slice::from_raw_parts(
                    buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(),
                    count as usize,
                )
            };
            for e in items {
                let st = e.ServiceStatusProcess;
                if st.dwCurrentState == SERVICE_RUNNING && st.dwProcessId != 0 {
                    out.extend(service(scm, e.lpServiceName, st.dwProcessId, id));
                }
            }
            if ok {
                done = true;
                break;
            }
            if count == 0 {
                if needed as usize <= buf.len() * 8 {
                    break;
                }
                buf.resize(needed as usize / 8 + 1, 0);
            }
        }
        // SAFETY: scm получен от OpenSCManagerW и не закрыт.
        unsafe { CloseServiceHandle(scm) };
        done.then_some(out)
    }

    fn service(
        scm: windows_sys::Win32::System::Services::SC_HANDLE,
        name: windows_sys::core::PWSTR,
        pid: u32,
        id: &Identity,
    ) -> Option<Service> {
        use std::ptr::null_mut;
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, OpenServiceW, QueryServiceConfig2W, QueryServiceConfigW,
            QUERY_SERVICE_CONFIGW, SERVICE_CONFIG_LAUNCH_PROTECTED, SERVICE_LAUNCH_PROTECTED_INFO,
            SERVICE_QUERY_CONFIG,
        };
        // SAFETY: имя — строка из буфера перечисления; только право чтения конфигурации.
        let h = unsafe { OpenServiceW(scm, name, SERVICE_QUERY_CONFIG) };
        if h.is_null() {
            return None;
        }
        let mut needed = 0u32;
        // SAFETY: запрос размера с пустым буфером.
        unsafe { QueryServiceConfigW(h, null_mut(), 0, &mut needed) };
        let mut path = None;
        if needed > 0 && needed <= 64 * 1024 {
            let mut buf: Vec<u64> = vec![0; needed as usize / 8 + 1];
            // SAFETY: буфер не меньше запрошенного размера, выровнен под QUERY_SERVICE_CONFIGW.
            let ok = unsafe {
                QueryServiceConfigW(
                    h,
                    buf.as_mut_ptr().cast(),
                    (buf.len() * 8) as u32,
                    &mut needed,
                )
            } != 0;
            // SAFETY: при успехе буфер начинается со структуры, строки — внутри буфера и завершены нулём.
            let cmd = ok
                .then(|| unsafe { &*buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>() })
                .filter(|c| !c.lpBinaryPathName.is_null())
                .map(|c| unsafe { wide(c.lpBinaryPathName) });
            path = cmd.and_then(|c| service_exe(&c).and_then(|e| normalize_path(e, id)));
        }
        let mut info = SERVICE_LAUNCH_PROTECTED_INFO {
            dwLaunchProtected: 0,
        };
        // SAFETY: info — буфер нужного размера, размер передан.
        let launch_protected = (unsafe {
            QueryServiceConfig2W(
                h,
                SERVICE_CONFIG_LAUNCH_PROTECTED,
                (&mut info as *mut SERVICE_LAUNCH_PROTECTED_INFO).cast(),
                size_of::<SERVICE_LAUNCH_PROTECTED_INFO>() as u32,
                &mut needed,
            )
        } != 0)
            .then_some(info.dwLaunchProtected);
        // SAFETY: h получен от OpenServiceW и не закрыт.
        unsafe { CloseServiceHandle(h) };
        Some(Service {
            pid,
            path: path?,
            launch_protected,
        })
    }

    /// Строка UTF-16 до нуля.
    ///
    /// # Safety
    /// `p` — валидная строка, завершённая нулём.
    unsafe fn wide(p: *const u16) -> String {
        let mut n = 0;
        // SAFETY: по контракту функции строка завершена нулём.
        while unsafe { *p.add(n) } != 0 {
            n += 1;
        }
        // SAFETY: n символов перед нулём — часть той же строки.
        String::from_utf16_lossy(unsafe { std::slice::from_raw_parts(p, n) })
    }

    /// Уровень защиты процесса. Открывается только с `PROCESS_QUERY_LIMITED_INFORMATION`; путь образа сверяется с
    /// ожидаемым (PID мог смениться после снимка), а пока дескриптор открыт, PID не переиспользуется. Любой сбой —
    /// `None` («неизвестно», а не «защищён»).
    pub fn probe(pid: u32, want: &str, id: &Identity) -> Option<u32> {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetProcessInformation, OpenProcess, ProcessProtectionLevelInfo,
            QueryFullProcessImageNameW, PROCESS_PROTECTION_LEVEL_INFORMATION,
            PROCESS_QUERY_LIMITED_INFORMATION,
        };
        if pid == 0 {
            return None;
        }
        // SAFETY: минимальное право; дескриптор закрывается ниже.
        let h = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
        if h.is_null() {
            return None;
        }
        let mut buf = [0u16; 32768];
        let mut len = buf.len() as u32;
        // SAFETY: buf и len валидны; флаг 0 — Win32-формат пути.
        let ok = unsafe { QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) } != 0;
        let same = ok
            && normalize_path(&String::from_utf16_lossy(&buf[..len as usize]), id)
                .is_some_and(|p| p.to_lowercase() == want.to_lowercase());
        let mut out = None;
        if same {
            let mut info = PROCESS_PROTECTION_LEVEL_INFORMATION { ProtectionLevel: 0 };
            // SAFETY: info — буфер нужного размера, размер передан.
            let ok = unsafe {
                GetProcessInformation(
                    h,
                    ProcessProtectionLevelInfo,
                    (&mut info as *mut PROCESS_PROTECTION_LEVEL_INFORMATION).cast(),
                    size_of::<PROCESS_PROTECTION_LEVEL_INFORMATION>() as u32,
                )
            } != 0;
            if ok {
                out = Some(info.ProtectionLevel);
            }
        }
        // SAFETY: h получен от OpenProcess и не закрыт.
        unsafe { CloseHandle(h) };
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ON: u32 = 0x0006_1100; // включён, базы актуальны
    const OFF: u32 = 0x0006_0100;
    const STALE: u32 = 0x0006_1110; // включён, базы устарели
    const SNOOZED: u32 = 0x0006_2100;
    const EXE: &str = r"C:\Program Files\Acme AV\acme.exe";

    fn id() -> Identity {
        Identity {
            users: vec!["ivan".into()],
            ..Identity::default()
        }
    }

    /// Работающая служба с защищённым запуском antimalware.
    fn svc(path: &str) -> Service {
        Service {
            pid: 10,
            path: normalize_path(path, &id()).unwrap_or_else(|| path.into()),
            launch_protected: Some(ANTIMALWARE_LIGHT),
        }
    }

    fn av(name: &str, exe: &str, state: u32) -> (Kind, RawProduct) {
        (
            Kind::Antivirus,
            RawProduct {
                name: Some(name.into()),
                product_exe: Some(exe.into()),
                reporting_exe: None,
                state: Some(state),
            },
        )
    }

    /// Процесс прочитан и защищён уровнем antimalware.
    const PPL: Option<u32> = Some(ANTIMALWARE_LIGHT);
    const PROTECTION_NONE: u32 = 0xFFFF_FFFE;

    fn run(rows: &[(Kind, RawProduct)], svcs: &[&str]) -> SecurityCenter {
        run_probed(rows, svcs, PPL, Some(ANTIMALWARE_LIGHT))
    }

    /// `process` — что вернёт чтение уровня процесса, `launch` — защищённый запуск службы в SCM.
    fn run_probed(
        rows: &[(Kind, RawProduct)],
        svcs: &[&str],
        process: Option<u32>,
        launch: Option<u32>,
    ) -> SecurityCenter {
        let services: Vec<_> = svcs
            .iter()
            .map(|p| Service {
                launch_protected: launch,
                ..svc(p)
            })
            .collect();
        classify(rows, &services, &id(), &mut |_| None, &mut |_, _| process)
    }

    fn verdicts(s: &SecurityCenter) -> Vec<Verdict> {
        let SecurityCenter::Checked(v) = s else {
            panic!()
        };
        v.iter().map(|p| p.verdict).collect()
    }

    #[test]
    fn active_product_is_confirmed() {
        let s = run(&[av("Acme", EXE, ON)], &[EXE]);
        assert_eq!(verdicts(&s), [Verdict::Confirmed]);
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Confirmed);
        assert_eq!(s.third_party(Kind::Firewall), ThirdParty::None);
    }

    #[test]
    fn registered_without_process_is_unconfirmed() {
        let s = run(&[av("Acme", EXE, ON)], &[]);
        assert_eq!(verdicts(&s), [Verdict::NotRunning]);
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Unconfirmed);
    }

    #[test]
    fn contradicting_state_is_unconfirmed_even_with_process() {
        for st in [OFF, STALE, SNOOZED, 0, u32::MAX] {
            let s = run(&[av("Acme", EXE, st)], &[EXE]);
            assert_eq!(verdicts(&s), [Verdict::StateNotOk], "{st:#x}");
            assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Unconfirmed);
        }
        let mut r = av("Acme", EXE, ON);
        r.1.state = None;
        assert_eq!(verdicts(&run(&[r], &[EXE])), [Verdict::StateNotOk]);
    }

    #[test]
    fn firewall_ignores_signature_bits_antivirus_does_not() {
        let fw = (Kind::Firewall, av("Acme FW", EXE, STALE).1);
        let s = run(&[fw], &[EXE]);
        assert_eq!(s.third_party(Kind::Firewall), ThirdParty::Confirmed);
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::None);
    }

    #[test]
    fn known_name_with_foreign_path_is_not_trusted() {
        // Имя как у Defender, но путь — не его регистрация: это сторонний продукт, и путь вне Program Files.
        let fake = r"C:\Users\ivan\AppData\Local\Temp\MsMpEng.exe";
        let s = run(&[av("Windows Defender", fake, ON)], &[fake]);
        assert_eq!(verdicts(&s), [Verdict::UntrustedPath]);
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Unconfirmed);
        // Путь продукта правильный, но запущен одноимённый процесс из другого места — не подтверждение.
        let s = run(
            &[av("Acme", EXE, ON)],
            &[
                r"C:\ProgramData\acme.exe",
                r"D:\Program Files\Acme AV\acme.exe",
            ],
        );
        assert_eq!(verdicts(&s), [Verdict::NotRunning]);
        // Обход через `..`, ProgramData и другой диск не даёт «Program Files».
        for p in [
            r"C:\Program Files\..\Users\ivan\acme.exe",
            r"C:\ProgramData\Acme\acme.exe",
            r"D:\Program Files\Acme\acme.exe",
            r"C:\Program Files",
            r"\\server\share\Program Files\acme.exe",
        ] {
            assert_eq!(
                verdicts(&run(&[av("Acme", p, ON)], &[p])),
                [Verdict::UntrustedPath],
                "{p}"
            );
        }
    }

    #[test]
    fn env_vars_and_reporting_exe_are_accepted() {
        let mut r = av("Acme", r"%ProgramFiles%\Acme AV\ui.exe", ON);
        r.1.reporting_exe = Some(r#""%ProgramFiles(x86)%\Acme AV\svc.exe""#.into());
        let s = run(&[r], &[r"C:\Program Files (x86)\Acme AV\svc.exe"]);
        assert_eq!(verdicts(&s), [Verdict::Confirmed]);
        let SecurityCenter::Checked(v) = s else {
            panic!()
        };
        assert_eq!(
            v[0].path.as_deref(),
            Some(r"C:\Program Files (x86)\Acme AV\svc.exe")
        );
    }

    #[test]
    fn defender_registration_is_skipped_by_path_only() {
        let s = run(&[av("anything", "windowsdefender://", ON)], &[]);
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::None);
    }

    fn trust(signature: SignatureStatus, publisher: Option<&str>) -> FileTrust {
        FileTrust {
            sha256: None,
            hash: crate::signature::HashStatus::Ok,
            signature,
            publisher: publisher.map(Into::into),
            catalog_signed: false,
            revocation: crate::signature::Revocation::Checked,
        }
    }

    #[test]
    fn signature_is_an_extra_condition() {
        let rows = [av("Acme", EXE, ON)];
        let running = [svc(EXE)];
        for (st, publisher, want) in [
            (
                SignatureStatus::Signed,
                Some("Acme Ltd"),
                Verdict::Confirmed,
            ),
            (SignatureStatus::Unsigned, None, Verdict::BadSignature),
            (SignatureStatus::Invalid, None, Verdict::BadSignature),
            (SignatureStatus::Failed, None, Verdict::BadSignature),
            // Подпись есть, но издатель не определён или это Microsoft (сторонний продукт Microsoft не подписывает).
            (SignatureStatus::Signed, None, Verdict::BadSignature),
            (
                SignatureStatus::Signed,
                Some("Microsoft Corporation"),
                Verdict::BadSignature,
            ),
            (
                SignatureStatus::Signed,
                Some(" microsoft windows"),
                Verdict::BadSignature,
            ),
        ] {
            let mut seen = Vec::new();
            let s = classify(
                &rows,
                &running,
                &id(),
                &mut |p| {
                    seen.push(p.to_owned());
                    Some(trust(st, publisher))
                },
                &mut |_, _| PPL,
            );
            assert_eq!(verdicts(&s), [want], "{st:?} {publisher:?}");
            assert_eq!(seen, [EXE]);
        }
    }

    /// Правило DI-007: `Failed` (любая причина, в т. ч. ошибка чтения из-за содержимого файла) доверия не прибавляет —
    /// продукт подтверждается не легче, чем с неподписанным файлом.
    #[test]
    fn failed_signature_gives_no_more_trust_than_unsigned() {
        use crate::signature::HashStatus;
        let rows = [av("Acme", EXE, ON)];
        let running = [svc(EXE)];
        let verdict = |t: FileTrust| {
            verdicts(&classify(
                &rows,
                &running,
                &id(),
                &mut |_| Some(t.clone()),
                &mut |_, _| PPL,
            ))
        };
        let unsigned = verdict(trust(SignatureStatus::Unsigned, None));
        assert_eq!(unsigned, [Verdict::BadSignature]);
        for hash in [
            HashStatus::Ok,
            HashStatus::Failed,
            HashStatus::TooLarge,
            HashStatus::TimedOut,
            HashStatus::NotFixedDrive,
        ] {
            // Издатель у `Failed` не выставляется, но и подделанный не должен помочь.
            for publisher in [None, Some("Acme Ltd")] {
                let mut t = trust(SignatureStatus::Failed, publisher);
                t.hash = hash;
                assert_eq!(verdict(t), unsigned, "{hash:?} {publisher:?}");
            }
        }
    }

    #[test]
    fn forged_registration_cannot_borrow_defender_process() {
        // MsMpEng.exe работает и при пассивном Defender: подделка с этим путём не подтверждается.
        for p in [
            r"%ProgramFiles%\Windows Defender\MsMpEng.exe",
            r"C:\Program Files\Windows Defender Advanced Threat Protection\MsSense.exe",
            r"C:\Program Files (x86)\Windows Defender\MpCmdRun.exe",
        ] {
            let norm = normalize_path(p, &id()).unwrap();
            let s = run(&[av("Acme", p, ON)], &[&norm]);
            assert_eq!(verdicts(&s), [Verdict::UntrustedPath], "{p}");
        }
    }

    #[test]
    fn one_confirmed_product_is_enough_forged_extra_does_not_hide_it() {
        let s = run(
            &[av("Fake", r"C:\x\fake.exe", ON), av("Acme", EXE, ON)],
            &[EXE],
        );
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Confirmed);
    }

    #[test]
    fn unavailable_is_unknown_not_none() {
        assert_eq!(
            SecurityCenter::Unavailable.third_party(Kind::Antivirus),
            ThirdParty::Unknown
        );
        assert_eq!(
            SecurityCenter::Unavailable.third_party(Kind::Firewall),
            ThirdParty::Unknown
        );
    }

    #[test]
    fn untrusted_text_is_limited_and_sanitized() {
        let rows = [
            av("ivan's \u{202e}AV", EXE, ON),
            av(&"A".repeat(10_000), EXE, ON),
            av("Acme ivan", r"C:\Users\ivan\a.exe", ON),
        ];
        let SecurityCenter::Checked(v) = run(&rows, &[]) else {
            panic!()
        };
        assert_eq!(v[0].name, None); // невидимые символы — не SafeText
        assert_eq!(v[1].name.as_ref().unwrap().chars().count(), MAX_NAME_CHARS);
        assert_eq!(v[2].name.as_deref(), Some("Acme <USER>"));
        assert!(!v[2].path.as_ref().unwrap().to_lowercase().contains("ivan"));
        // Раздутая регистрация не разбирается целиком.
        let many: Vec<_> = (0..100).map(|_| av("x", EXE, ON)).collect();
        assert_eq!(verdicts(&run(&many, &[])).len(), MAX_PRODUCTS);
    }

    #[test]
    fn only_antimalware_ppl_counts_and_unknown_is_not_ppl() {
        let am = Some(ANTIMALWARE_LIGHT);
        assert!(is_antimalware_ppl(am, None));
        assert!(is_antimalware_ppl(None, am));
        // Уровень процесса, если прочитан, главнее записи SCM.
        assert!(is_antimalware_ppl(am, Some(0)));
        assert!(!is_antimalware_ppl(Some(PROTECTION_NONE), am));
        // 0 WinTcb-light, 1 Windows, 2 Windows-light, 4 Lsa-light, 5 WinTcb, 6 CodeGen-light, 7 Authenticode, 8 PPL app.
        for l in [0, 1, 2, 4, 5, 6, 7, 8, PROTECTION_NONE, u32::MAX] {
            assert!(!is_antimalware_ppl(Some(l), None), "{l}");
            assert!(!is_antimalware_ppl(None, Some(l)), "{l}");
        }
        // Неизвестно и то и другое — не PPL.
        assert!(!is_antimalware_ppl(None, None));
    }

    #[test]
    fn service_exe_from_command_line() {
        for (cmd, want) in [
            (
                r#""C:\Program Files\Acme AV\svc.exe" -k run"#,
                Some(r"C:\Program Files\Acme AV\svc.exe"),
            ),
            (
                r"C:\Program Files\Acme AV\svc.exe -k run",
                Some(r"C:\Program Files\Acme AV\svc.exe"),
            ),
            (
                r"C:\Program Files\Acme AV\SVC.EXE",
                Some(r"C:\Program Files\Acme AV\SVC.EXE"),
            ),
            (
                r"C:\Windows\system32\svchost.exe -k netsvcs -p",
                Some(r"C:\Windows\system32\svchost.exe"),
            ),
            (r"C:\x\driver.sys arg", Some(r"C:\x\driver.sys")),
            (
                r#"  "%ProgramFiles%\Acme\a.exe""#,
                Some(r"%ProgramFiles%\Acme\a.exe"),
            ),
            ("", None),
            ("\"\"", None),
        ] {
            assert_eq!(service_exe(cmd), want, "{cmd}");
        }
    }

    #[test]
    fn service_without_ppl_is_partial_not_confirmed() {
        for (process, launch) in [
            (Some(PROTECTION_NONE), None),
            (Some(PROTECTION_NONE), Some(ANTIMALWARE_LIGHT)),
            (Some(7), None),
            (None, Some(0)),
            (None, None),
        ] {
            let s = run_probed(&[av("Acme", EXE, ON)], &[EXE], process, launch);
            assert_eq!(verdicts(&s), [Verdict::Partial], "{process:?} {launch:?}");
            assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Partial);
        }
        // Процесс открыть нельзя (служба SYSTEM), но SCM запустил её защищённой — подтверждён.
        let s = run_probed(
            &[av("Acme", EXE, ON)],
            &[EXE],
            None,
            Some(ANTIMALWARE_LIGHT),
        );
        assert_eq!(verdicts(&s), [Verdict::Confirmed]);
        // Частичное не перебивает полное: один подтверждённый продукт из двух — `Confirmed`.
        let beta = r"C:\Program Files\Beta\b.exe";
        let rows = [av("Acme", EXE, ON), av("Beta", beta, ON)];
        let s = classify(
            &rows,
            &[svc(EXE), svc(beta)],
            &id(),
            &mut |_| None,
            &mut |_, p| {
                Some(if p.contains("Beta") {
                    ANTIMALWARE_LIGHT
                } else {
                    PROTECTION_NONE
                })
            },
        );
        assert_eq!(verdicts(&s), [Verdict::Partial, Verdict::Confirmed]);
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Confirmed);
    }

    #[test]
    fn forged_registration_to_ordinary_signed_program_is_not_confirmed() {
        // Подделка указывает на обычную подписанную программу из Program Files.
        let chrome = r"C:\Program Files\Google\Chrome\Application\chrome.exe";
        let mut r = av("Acme", chrome, ON);
        r.1.reporting_exe = Some(chrome.into());
        // Программа запущена, но не служба — не движок.
        assert_eq!(verdicts(&run(&[r.clone()], &[])), [Verdict::NotRunning]);
        // Обычная служба (у Chrome есть служба обновления) без PPL — только частично, не полное подтверждение.
        let s = run_probed(&[r], &[chrome], Some(PROTECTION_NONE), Some(0));
        assert_eq!(verdicts(&s), [Verdict::Partial]);
        assert_ne!(s.third_party(Kind::Antivirus), ThirdParty::Confirmed);
    }

    #[test]
    fn leftover_wsc_entry_with_user_started_ui_is_not_confirmed() {
        // Антивирус удалён, запись WSC «включён и актуален» осталась; пользователь запустил оставшийся интерфейс —
        // это процесс, а не служба, и в списке служб его нет. Посторонняя служба из того же каталога не в счёт.
        let ui = r"C:\Program Files\Acme AV\ui.exe";
        let mut r = av("Acme", ui, ON);
        r.1.reporting_exe = Some(r"C:\Program Files\Acme AV\engine.exe".into());
        let other = svc(r"C:\Program Files\Acme AV\updater.exe");
        let s = classify(&[r], &[other], &id(), &mut |_| None, &mut |_, _| {
            panic!("процесс постороннего не проверяется")
        });
        assert_eq!(verdicts(&s), [Verdict::NotRunning]);
        assert_eq!(s.third_party(Kind::Antivirus), ThirdParty::Unconfirmed);
    }

    /// Живой запрос: службы перечисляются; свой процесс не защищён; сверка пути — чужой путь для своего PID — пусто.
    /// Служба Defender (`MsMpEng.exe`), если её защищённый запуск прочитан, — antimalware-light.
    #[cfg(windows)]
    #[test]
    fn live_services_and_probe() {
        let id = Identity::default();
        let me = std::env::current_exe().unwrap();
        let me = normalize_path(&me.to_string_lossy(), &id).unwrap();
        assert_eq!(
            super::probe(std::process::id(), &me, &id),
            Some(PROTECTION_NONE)
        );
        assert_eq!(
            super::probe(std::process::id(), r"C:\Program Files\x.exe", &id),
            None
        );
        let all = super::services(&id).expect("перечисление служб");
        assert!(!all.is_empty());
        for s in all
            .iter()
            .filter(|s| s.path.to_lowercase().ends_with(r"\msmpeng.exe"))
        {
            if let Some(l) = s.launch_protected {
                assert_eq!(l, ANTIMALWARE_LIGHT, "{s:?}");
            }
        }
    }

    #[test]
    fn host_is_client_unless_kernel_says_server() {
        for (t, want) in [
            (None, Host::Client),
            (Some(0), Host::Client),
            (Some(1), Host::Client),
            (Some(2), Host::Server),
            (Some(3), Host::Server),
            (Some(4), Host::Client),
            (Some(255), Host::Client),
        ] {
            assert_eq!(host_from_product_type(t), want, "{t:?}");
        }
    }

    /// Тип Windows из ядра совпадает с `InstallationType` из реестра (только сверка в тесте).
    #[cfg(windows)]
    #[test]
    fn live_host_matches_installation_type() {
        let out = std::process::Command::new("reg.exe")
            .args([
                "query",
                r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion",
                "/v",
                "InstallationType",
            ])
            .output();
        let Some(out) = out.ok().filter(|o| o.status.success()) else {
            return; // эталон недоступен — сверку пропускаем
        };
        let text = String::from_utf8_lossy(&out.stdout).to_lowercase();
        let want = if text.contains("server") {
            Host::Server
        } else {
            Host::Client
        };
        assert_eq!(super::host(), want, "{text}");
    }

    /// Живой запрос только на чтение. Без WSC (сервер) или без прав — `Unavailable`, это допустимо.
    #[cfg(windows)]
    #[test]
    fn live_read_only_smoke() {
        let com = crate::com::init().expect("безопасность COM");
        let _ = super::collect(com, &Identity::default());
    }
}
