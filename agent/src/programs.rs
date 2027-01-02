//! Сборщик: установленные программы из реестра деинсталляции (имя, издатель, версия). Только чтение реестра
//! (`RegOpenKeyExW` с `KEY_READ`) без повышения прав и без запуска чужих программ. Источники: HKLM (64-битный и
//! WOW6432Node-вид). HKCU не читается: под службой это куст самой службы (см. `USER_SOURCE_COLLECTED`). `UninstallString`, `InstallLocation` и
//! прочие значения не читаются и не сохраняются; пути не собираются (до нормализатора T-0062, #78).
//! Всё прочитанное — недоверенный ввод установщика: ограничение длины и проверка `SafeText` схемы
//! (`InstalledProgram::new`). Имя программы никогда не используется как subject правил. Ничего не пишется в журналы.
//! В отчёт службы попадают только новые программы ([`changes`], T-0037) — событиями через `anonymize::event`.
// data-inventory: DI-006 (docs/DATA_INVENTORY.md)

use crate::anonymize::scoped;
use crate::anonymize::{self, Identity, RawSubject};
use crate::baseline::Baseline;
use crate::clock;
use crate::part::{self, ReportPart};
use guardian_shared_types::{
    Component, DataScope, Error, EventKind, HiddenReason, IncompleteReason, InstalledProgram,
    ProgramSource, SecurityEvent, Severity,
};

const MAX_NAME_CHARS: usize = 256;
const MAX_PUBLISHER_CHARS: usize = 256;
const MAX_VERSION_CHARS: usize = 64;

/// Раздел пользователя (HKCU / HKU\<SID>) сборщиком **не читается** (DI-005, DI-006): под `LocalService` HKCU — это
/// куст самой службы, а не пользователя, и он не засчитывается как прочитанный источник. Чтение HKU\<SID>
/// интерактивных пользователей из ProfileList требует прав, которых у службы нет, — решение за владельцем.
pub const USER_SOURCE_COLLECTED: bool = false;

/// Сырая запись раздела Uninstall (недоверенная).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawProgram {
    /// Имя подраздела (для отсева `KB…`).
    pub key_name: String,
    pub display_name: Option<String>,
    pub publisher: Option<String>,
    pub version: Option<String>,
    pub system_component: bool,
    pub has_parent: bool,
    pub release_type: Option<String>,
    pub source: Option<ProgramSource>,
}

/// Какой из обязательных источников не прочитан целиком.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MissingSource {
    /// HKLM, 64-битный вид.
    Hklm64,
    /// HKLM, WOW6432Node (32-битный вид).
    Hklm32,
}

/// Результат сборки: список и явный признак неполноты (неполный результат не выдаётся за «всё прочитано»).
#[derive(Debug, Clone, PartialEq)]
pub struct Inventory {
    pub programs: Vec<InstalledProgram>,
    /// Пусто — оба вида HKLM прочитаны. Раздел пользователя сюда не входит: см. [`USER_SOURCE_COLLECTED`].
    pub missing: Vec<MissingSource>,
}

/// Перечень для сопоставления с данными об уязвимостях: имена обезличены, как в отчёте. Запись, не прошедшая схему,
/// пропускается.
pub fn redacted(programs: &[InstalledProgram], id: &Identity) -> Vec<InstalledProgram> {
    let clean = |s| anonymize::redact(s, id);
    programs
        .iter()
        .filter_map(|p| {
            InstalledProgram::new(
                clean(p.name()),
                p.publisher().map(clean),
                p.source(),
                p.hidden(),
                p.version().map(clean),
            )
            .ok()
        })
        .collect()
}

impl Inventory {
    pub fn is_complete(&self) -> bool {
        self.missing.is_empty()
    }
}

/// «KB» + не менее 6 цифр без учёта регистра в любом месте строки.
fn has_kb(s: &str) -> bool {
    let b = s.as_bytes();
    (0..b.len().saturating_sub(7)).any(|i| {
        b[i..i + 2].eq_ignore_ascii_case(b"KB") && b[i + 2..i + 8].iter().all(u8::is_ascii_digit)
    })
}

/// Причина скрытия. KB определяется только по имени подраздела и `ReleaseType` (не по `DisplayName`).
fn hidden_reason(r: &RawProgram) -> Option<HiddenReason> {
    if r.system_component {
        Some(HiddenReason::SystemComponent)
    } else if r.has_parent {
        Some(HiddenReason::ChildEntry)
    } else if r
        .key_name
        .get(..2)
        .is_some_and(|p| p.eq_ignore_ascii_case("KB"))
        && has_kb(&r.key_name)
    {
        Some(HiddenReason::KbUpdate)
    } else if r.release_type.as_deref().is_some_and(|t| {
        ["Update", "Security Update", "Hotfix", "Update Rollup"]
            .iter()
            .any(|x| t.trim().eq_ignore_ascii_case(x))
    }) {
        Some(HiddenReason::ReleaseTypeUpdate)
    } else {
        None
    }
}

fn clip(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

/// Проверяет схему и сводит 32/64-битные виды одного корня. Служебные записи не отбрасываются, а помечаются
/// `hidden` с причиной. Ключ свёртки — источник, издатель, имя и версия (без учёта регистра); результат
/// отсортирован. Запись без имени или с недопустимым именем отбрасывается, недопустимые издатель/версия — `None`.
/// Запись без источника (`source: None`) отбрасывается.
pub fn normalize(raw: Vec<RawProgram>) -> Vec<InstalledProgram> {
    let mut out: Vec<InstalledProgram> = Vec::new();
    for r in &raw {
        let (Some(source), Some(name)) = (
            r.source,
            r.display_name.as_deref().map(|n| clip(n, MAX_NAME_CHARS)),
        ) else {
            continue;
        };
        if name.is_empty() {
            continue;
        }
        let opt =
            |v: &Option<String>, max| v.as_deref().map(|s| clip(s, max)).filter(|s| !s.is_empty());
        let (publisher, version) = (
            opt(&r.publisher, MAX_PUBLISHER_CHARS),
            opt(&r.version, MAX_VERSION_CHARS),
        );
        let hidden = hidden_reason(r);
        // Издатель или версия не прошли проверку — остаётся имя; не прошло имя — запись отброшена.
        let p = InstalledProgram::new(name.clone(), publisher, source, hidden, version)
            .or_else(|_| InstalledProgram::new(name, None, source, hidden, None));
        if let Ok(p) = p {
            push(&mut out, p);
        }
    }
    out.sort_by_cached_key(key);
    out
}

fn key(x: &InstalledProgram) -> (u8, String, String, String) {
    (
        x.source() as u8,
        x.publisher().unwrap_or("").to_lowercase(),
        x.name().to_lowercase(),
        x.version().unwrap_or("").to_lowercase(),
    )
}

fn push(out: &mut Vec<InstalledProgram>, p: InstalledProgram) {
    match out.iter_mut().find(|x| key(x) == key(&p)) {
        // Дубликат: видимая запись важнее скрытой (лучше показать лишнее, чем спрятать программу).
        Some(x) if x.hidden().is_some() && p.hidden().is_none() => *x = p,
        Some(_) => {}
        None => out.push(p),
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
/// Собирает итог: оба вида HKLM не открылись — ошибка; один не прочитан целиком — результат помечен неполным.
fn build(raw: Vec<RawProgram>, hklm64_ok: bool, hklm32_ok: bool) -> std::io::Result<Inventory> {
    if !hklm64_ok && !hklm32_ok {
        return Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied));
    }
    let missing = [
        (hklm64_ok, MissingSource::Hklm64),
        (hklm32_ok, MissingSource::Hklm32),
    ]
    .into_iter()
    .filter_map(|(ok, m)| (!ok).then_some(m))
    .collect();
    Ok(Inventory {
        programs: normalize(raw),
        missing,
    })
}

/// Новое ПО относительно базы (T-0037): события `program_installed` о программах, ещё новых по базе
/// ([`crate::baseline`]). Ключ — издатель и имя: обновление версии новой программой не считается.
/// Скрытые (служебные) записи и удаление событий не дают. Пути программ не собираются (DI-006).
/// Второе значение — новых больше [`crate::autostart::MAX_ADDED_EVENTS`] и лишние не выпущены: вклад «неполный».
pub fn changes(
    baseline: &Baseline,
    inv: &Inventory,
    now: u64,
    ident: &Identity,
    mut new_id: impl FnMut() -> String,
) -> Result<(Vec<SecurityEvent>, bool), Error> {
    let mut shown: Vec<(String, &InstalledProgram)> = inv
        .programs
        .iter()
        .filter(|p| p.hidden().is_none() && p.source() == ProgramSource::Machine)
        .map(|p| {
            let publisher = p.publisher().unwrap_or("").to_lowercase();
            (format!("{publisher}\0{}", p.name().to_lowercase()), p)
        })
        .collect();
    shown.sort_by(|a, b| a.0.cmp(&b.0));
    shown.dedup_by(|a, b| a.0 == b.0);
    let keys: Vec<String> = shown.iter().map(|(k, _)| k.clone()).collect();
    let added = baseline.observe(
        "programs:machine",
        &keys,
        inv.is_complete(),
        now,
        &mut new_id,
    );
    let over = added.iter().flatten().count() > crate::autostart::MAX_ADDED_EVENTS;
    let events = shown
        .iter()
        .zip(added)
        .filter_map(|((_, p), a)| a.map(|a| (p, a)))
        .take(crate::autostart::MAX_ADDED_EVENTS)
        .map(|(p, a)| {
            let event = |name: &str, publisher: Option<&str>| {
                anonymize::event(
                    a.event_id.clone(),
                    clock::utc(a.at),
                    EventKind::ProgramInstalled,
                    Component::Program,
                    Severity::Info,
                    Some(RawSubject {
                        name: name.to_owned(),
                        publisher: publisher.map(str::to_owned),
                        path: None,
                    }),
                    ident,
                )
            };
            // Метки вместо имён могут удлинить строку сверх схемы — программа не теряется и проверку не роняет.
            event(p.name(), p.publisher())
                .or_else(|_| event("<invalid>", None))
                // Только записи HKLM (фильтр выше) — программы для всех пользователей.
                .and_then(|e| scoped(&e, DataScope::Machine))
        })
        .collect::<Result<_, _>>()?;
    Ok((events, over))
}

/// Результат сбора → вклад в отчёт. `Err` — `check_failed`, компонент не «проверен»; неполный перечень
/// (`Inventory::missing`) — «проверен» не ставится (его снимает сборка отчёта), компонент помечен неполным.
/// Событий по самим программам сборка пока не строит.
pub fn report_part<E>(
    result: Result<Inventory, E>,
    now: &str,
    new_id: impl FnOnce() -> String,
) -> Result<ReportPart, guardian_shared_types::Error> {
    match result {
        Err(_) => part::failed(Component::Program, now, new_id()),
        Ok(inv) => Ok(ReportPart {
            checked: Some(Component::Program),
            // HKCU не читается (`USER_SOURCE_COLLECTED`): без него перечень неполон даже при прочитанном HKLM.
            // Две независимые причины: раздел HKLM не прочитан и профиль пользователя не читается — видны обе.
            incomplete: (!inv.is_complete())
                .then_some(IncompleteReason::SourceUnread)
                .into_iter()
                .chain((!USER_SOURCE_COLLECTED).then_some(IncompleteReason::UserProfileUnread))
                .map(|r| (Component::Program, r))
                .collect(),
            ..ReportPart::default()
        }),
    }
}

#[cfg(windows)]
pub use win::collect;

#[cfg(windows)]
mod win {
    use super::*;
    use std::io;
    use std::ptr::null_mut;
    use windows_sys::Win32::Foundation::{ERROR_NO_MORE_ITEMS, ERROR_SUCCESS};
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE,
        KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_SZ,
    };

    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    /// Размер значения (защита от мусора в реестре).
    const VALUE_U16: usize = 2048;

    /// Предел сбора. Упёрлись в `max_keys` без `ERROR_NO_MORE_ITEMS` — вид помечается неполным (иначе администратор
    /// мог бы спрятать запись, добавив пустых подразделов: перечисление идёт по алфавиту).
    #[derive(Debug, Clone, Copy)]
    pub struct Limits {
        /// Верхняя граница числа подразделов в одном источнике.
        pub max_keys: u32,
    }

    impl Default for Limits {
        fn default() -> Self {
            Self { max_keys: 20_000 }
        }
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn from_wide(w: &[u16]) -> String {
        let n = w.iter().position(|&c| c == 0).unwrap_or(w.len());
        String::from_utf16_lossy(&w[..n])
    }

    /// Значение REG_SZ/REG_EXPAND_SZ как есть (без раскрытия переменных); нет значения, другой тип или слишком
    /// длинное — `None`.
    fn string_value(key: HKEY, name: &str) -> Option<String> {
        let mut buf = [0u16; VALUE_U16];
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
        (rc == ERROR_SUCCESS && (ty == REG_SZ || ty == REG_EXPAND_SZ))
            .then(|| from_wide(&buf[..(size as usize / 2).min(buf.len())]))
    }

    fn exists(key: HKEY, name: &str) -> bool {
        let n = wide(name);
        // SAFETY: размер не запрашиваем (null) — только факт наличия значения.
        unsafe {
            RegQueryValueExW(
                key,
                n.as_ptr(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
            ) == ERROR_SUCCESS
        }
    }

    fn dword_is_one(key: HKEY, name: &str) -> bool {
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
        rc == ERROR_SUCCESS && ty == REG_DWORD && v == 1
    }

    fn read_entry(root: HKEY, view: u32, source: ProgramSource, sub: &str) -> Option<RawProgram> {
        let path = wide(&format!("{UNINSTALL}\\{sub}"));
        let mut k: HKEY = null_mut();
        // SAFETY: path заканчивается нулём, k — выходной параметр; ключ закрывается ниже.
        if unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, KEY_READ | view, &mut k) }
            != ERROR_SUCCESS
        {
            return None;
        }
        let r = RawProgram {
            key_name: sub.to_owned(),
            display_name: string_value(k, "DisplayName"),
            publisher: string_value(k, "Publisher"),
            version: string_value(k, "DisplayVersion"),
            system_component: dword_is_one(k, "SystemComponent"),
            has_parent: exists(k, "ParentKeyName"),
            release_type: string_value(k, "ReleaseType"),
            source: Some(source),
        };
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        Some(r)
    }

    /// Читает один источник; `false` — раздел не открылся, перечисление оборвалось или упёрлось в лимит
    /// (результат неполный). Подраздел, закрытый ACL, сейчас помечает весь вид как неполный — это правильно.
    /// Когда появится правило, «одна запись закрыта ACL» нужно будет отличать от «реестр не прочитан».
    pub(super) fn read_source(
        root: HKEY,
        view: u32,
        source: ProgramSource,
        limits: &Limits,
        out: &mut Vec<RawProgram>,
    ) -> bool {
        let path = wide(UNINSTALL);
        let mut k: HKEY = null_mut();
        // SAFETY: см. read_entry.
        if unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, KEY_READ | view, &mut k) }
            != ERROR_SUCCESS
        {
            return false;
        }
        let mut complete = true;
        let mut finished = false;
        for i in 0..limits.max_keys {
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
                finished = true;
                break;
            }
            if rc != ERROR_SUCCESS {
                complete = false;
                continue;
            }
            match read_entry(root, view, source, &from_wide(&name[..len as usize])) {
                Some(r) => out.push(r),
                None => complete = false,
            }
        }
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        complete && finished
    }

    /// Список программ из HKLM (оба вида). Ошибка — если не открылся ни один вид; если не прочитан целиком один из
    /// них — `Inventory::missing` непуст. HKCU не читается (`USER_SOURCE_COLLECTED`).
    pub fn collect() -> io::Result<Inventory> {
        let mut raw = Vec::new();
        let m = ProgramSource::Machine;
        let lim = Limits::default();
        let ok64 = read_source(HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY, m, &lim, &mut raw);
        let ok32 = read_source(HKEY_LOCAL_MACHINE, KEY_WOW64_32KEY, m, &lim, &mut raw);
        build(raw, ok64, ok32)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(name: &str) -> RawProgram {
        RawProgram {
            key_name: "{GUID}".into(),
            display_name: Some(name.into()),
            source: Some(ProgramSource::Machine),
            ..Default::default()
        }
    }

    #[test]
    fn keeps_name_publisher_version() {
        let mut r = raw("Example App");
        r.publisher = Some(" Example Corp ".into());
        r.version = Some("1.2.3".into());
        let p = normalize(vec![r]);
        assert_eq!(p.len(), 1);
        assert_eq!(
            (
                p[0].name(),
                p[0].publisher(),
                p[0].version(),
                p[0].source(),
                p[0].hidden()
            ),
            (
                "Example App",
                Some("Example Corp"),
                Some("1.2.3"),
                ProgramSource::Machine,
                None
            )
        );
    }

    #[test]
    fn service_entries_are_hidden_with_reason_not_dropped() {
        let mut sys = raw("A");
        sys.system_component = true;
        let mut child = raw("B");
        child.has_parent = true;
        let mut kb_key = raw("C");
        kb_key.key_name = "KB5001234".into();
        let mut upd = raw("D");
        upd.release_type = Some("Security Update".into());
        let p = normalize(vec![sys, child, kb_key, upd]);
        let r: Vec<_> = p.iter().map(|x| (x.name(), x.hidden())).collect();
        assert_eq!(
            r,
            [
                ("A", Some(HiddenReason::SystemComponent)),
                ("B", Some(HiddenReason::ChildEntry)),
                ("C", Some(HiddenReason::KbUpdate)),
                ("D", Some(HiddenReason::ReleaseTypeUpdate)),
            ]
        );
    }

    #[test]
    fn kb_is_judged_by_key_name_and_release_type_only() {
        // KB в DisplayName не делает запись служебной; KB не в начале имени подраздела — тоже.
        let by_name = raw("Update for Windows (KB5001234)");
        let mut mid = raw("Tool");
        mid.key_name = "Foo_KB5001234".into();
        let mut short = raw("Short");
        short.key_name = "KB12345".into();
        assert!(normalize(vec![by_name, mid, short])
            .iter()
            .all(|p| p.hidden().is_none()));
    }

    #[test]
    fn unnamed_and_sourceless_entries_are_dropped() {
        let mut nosrc = raw("X");
        nosrc.source = None;
        assert!(normalize(vec![raw("   "), RawProgram::default(), nosrc]).is_empty());
    }

    #[test]
    fn duplicates_merge_by_source_publisher_name_version() {
        // 32/64-битные виды одного корня сворачиваются; другой источник, издатель или версия — нет.
        let mut a = raw("Example App");
        a.publisher = Some("Corp".into());
        let mut b = raw("EXAMPLE app");
        b.publisher = Some("corp".into());
        let mut user = a.clone();
        user.source = Some(ProgramSource::User);
        let mut other_pub = a.clone();
        other_pub.publisher = Some("Other".into());
        let mut other_ver = a.clone();
        other_ver.version = Some("2".into());
        let no_pub = raw("Example App");
        let p = normalize(vec![a, b, user, other_pub, other_ver, no_pub]);
        assert_eq!(p.len(), 5);
    }

    #[test]
    fn merge_prefers_visible_over_hidden() {
        let mut h = raw("App");
        h.system_component = true;
        let v = raw("App");
        for pair in [vec![h.clone(), v.clone()], vec![v, h]] {
            let p = normalize(pair);
            assert_eq!(p.len(), 1);
            assert_eq!(p[0].hidden(), None);
        }
    }

    #[test]
    fn untrusted_text_is_checked_and_clipped() {
        // Недопустимое имя — запись отброшена; недопустимый издатель — только имя; длинное имя усечено.
        let bad_name = raw("Evil\u{202e}App");
        let mut bad_pub = raw("Fine");
        bad_pub.publisher = Some("A\nB".into());
        bad_pub.version = Some("1.0".into());
        let long = raw(&"я".repeat(1000));
        let p = normalize(vec![bad_name, bad_pub, long]);
        assert_eq!(p.len(), 2);
        let fine = p.iter().find(|x| x.name() == "Fine").unwrap();
        assert_eq!((fine.publisher(), fine.version()), (None, None));
        assert!(p.iter().any(|x| x.name().chars().count() == 256));
    }

    #[test]
    fn incomplete_hklm_is_not_ok_all_read() {
        let r = || vec![raw("App")];
        let full = build(r(), true, true).unwrap();
        assert!(full.is_complete());
        let no64 = build(r(), false, true).unwrap();
        assert!(!no64.is_complete());
        assert_eq!(no64.missing, [MissingSource::Hklm64]);
        let no32 = build(r(), true, false).unwrap();
        assert_eq!(no32.missing, [MissingSource::Hklm32]);
        assert!(build(r(), false, false).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn key_limit_makes_source_incomplete() {
        use super::win::{read_source, Limits};
        use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_WOW64_64KEY};
        let read = |max_keys| {
            let mut out = Vec::new();
            let ok = read_source(
                HKEY_LOCAL_MACHINE,
                KEY_WOW64_64KEY,
                ProgramSource::Machine,
                &Limits { max_keys },
                &mut out,
            );
            (ok, out.len())
        };
        let (_, total) = read(u32::MAX);
        assert!(total > 1, "на машине должно быть больше одной программы");
        assert_eq!(read(1), (false, 1));
    }

    #[cfg(windows)]
    #[test]
    fn live_smoke() {
        let inv = super::collect().expect("реестр деинсталляции читается без прав администратора");
        for p in &inv.programs {
            p.validate().unwrap();
            assert_eq!(p.source(), ProgramSource::Machine);
        }
    }
}
