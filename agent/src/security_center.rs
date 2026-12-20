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
//! - процесс с **этим же путём** запущен (имя процесса без пути не доверие);
//! - если подпись проверялась (`signature::inspect`) — она действительна и подписант не Microsoft (сторонний продукт
//!   Microsoft не подписывает). Без проверки подписи классификация работает, подпись — дополнительное условие.
//!
//! ponytail: подделка, указывающая на любую другую запущенную подписанную программу из `Program Files`, пройдёт —
//! связь «файл ↔ продукт защиты» не проверяется. Усиление: процесс продукта — защищённый (PPL antimalware), как
//! требует регистрация в WSC через документированный API; нужен `GetProcessInformation(ProcessProtectionLevelInfo)`.
//!
//! Иначе — «не подтверждён», и Defender/брандмауэр оцениваются как при выключенной защите. Сбой чтения WSC — это
//! `Unavailable` («не удалось проверить»), а не «стороннего продукта нет».
//! `displayName` и пути — недоверенный текст: имя обрезается, обезличивается (`redact`) и проходит проверку схемы
//! (`SafeText`), пути — только через `anonymize::normalize_path`. В события и subject правил они не попадают.
// data-inventory: DI-019 (docs/DATA_INVENTORY.md)

use crate::anonymize::{normalize_path, redact, Identity};
use crate::process::ProcessInfo;
use crate::signature::{FileTrust, SignatureStatus};
use guardian_shared_types::Subject;
use std::collections::HashSet;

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
    /// Процесса с путём продукта нет (или путь процесса недоступен).
    NotRunning,
    /// Подпись проверялась и не действительна (или проверить не удалось), нет издателя или издатель — Microsoft.
    BadSignature,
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
        } else if of_kind.any(|p| p.verdict == Verdict::Confirmed) {
            ThirdParty::Confirmed
        } else {
            ThirdParty::Unconfirmed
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

/// Чистая классификация. `running` — процессы после `process::normalize` (те же `id`); `sig` — хеш и подпись файла по
/// обезличенному пути в `Program Files` (`None` — подпись не проверялась).
pub fn classify(
    rows: &[(Kind, RawProduct)],
    running: &[ProcessInfo],
    id: &Identity,
    sig: &mut dyn FnMut(&str) -> Option<FileTrust>,
) -> SecurityCenter {
    let running: HashSet<String> = running
        .iter()
        .filter(|p| !p.path_dropped)
        .filter_map(|p| p.subject.path().map(str::to_lowercase))
        .collect();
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
            let live = trusted.iter().find(|p| running.contains(&p.to_lowercase()));
            let verdict = if !r.state.is_some_and(|s| state_ok(kind, s)) {
                Verdict::StateNotOk
            } else if trusted.is_empty() {
                Verdict::UntrustedPath
            } else if let Some(p) = live {
                match sig(p) {
                    Some(t) if !signer_ok(&t) => Verdict::BadSignature,
                    _ => Verdict::Confirmed,
                }
            } else {
                Verdict::NotRunning
            };
            out.push(Product {
                kind,
                name: clean_name(r.name.as_deref(), id),
                path: live
                    .map(|p| (*p).clone())
                    .or_else(|| paths.first().cloned()),
                verdict,
            });
        }
    }
    SecurityCenter::Checked(out)
}

#[cfg(windows)]
pub use win::{collect, host};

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
        let (Ok(rows), Ok(running)) = (rows, crate::process::collect(id)) else {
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
        classify(&rows, &running, id, &mut |p| {
            Some(inspect(Path::new(p), &mut cache))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process::{normalize, RawProcess};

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

    fn proc(path: &str) -> ProcessInfo {
        let name = path.rsplit('\\').next().unwrap();
        normalize(
            RawProcess {
                pid: 10,
                parent_pid: 4,
                name: name.into(),
                image_path: Some(path.into()),
            },
            &id(),
        )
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

    fn run(rows: &[(Kind, RawProduct)], procs: &[&str]) -> SecurityCenter {
        let running: Vec<_> = procs.iter().map(|p| proc(p)).collect();
        classify(rows, &running, &id(), &mut |_| None)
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
        let running = [proc(EXE)];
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
            let s = classify(&rows, &running, &id(), &mut |p| {
                seen.push(p.to_owned());
                Some(trust(st, publisher))
            });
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
        let running = [proc(EXE)];
        let verdict =
            |t: FileTrust| verdicts(&classify(&rows, &running, &id(), &mut |_| Some(t.clone())));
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
