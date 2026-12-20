//! Сборщик: установленные программы из реестра деинсталляции (имя, издатель, версия). Только чтение реестра
//! (`RegOpenKeyExW` с `KEY_READ`) без повышения прав и без запуска чужих программ. Источники: HKLM (64-битный и
//! WOW6432Node-вид) и HKCU того пользователя, под которым идёт чтение. `UninstallString`, `InstallLocation` и
//! прочие значения не читаются и не сохраняются; пути не собираются (до нормализатора T-0062, #78).
//! Всё прочитанное — недоверенный ввод установщика: ограничение длины и проверка `SafeText` схемы
//! (`InstalledProgram::new`). Имя программы никогда не используется как subject правил. Ничего не пишется в журналы.
//! Библиотека не подключена к хранилищу, IPC и модели (по условию ревью — только после T-0062).
// data-inventory: DI-006 (docs/DATA_INVENTORY.md)

use guardian_shared_types::InstalledProgram;

const MAX_NAME_CHARS: usize = 256;
const MAX_PUBLISHER_CHARS: usize = 256;
const MAX_VERSION_CHARS: usize = 64;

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
}

/// «KB» + не менее 6 цифр без учёта регистра в любом месте строки.
fn has_kb(s: &str) -> bool {
    let b = s.as_bytes();
    (0..b.len().saturating_sub(7)).any(|i| {
        b[i..i + 2].eq_ignore_ascii_case(b"KB") && b[i + 2..i + 8].iter().all(u8::is_ascii_digit)
    })
}

fn is_service_entry(r: &RawProgram, name: &str) -> bool {
    r.system_component
        || r.has_parent
        || r.key_name
            .get(..2)
            .is_some_and(|p| p.eq_ignore_ascii_case("KB"))
            && has_kb(&r.key_name)
        || has_kb(name)
        || r.release_type.as_deref().is_some_and(|t| {
            ["Update", "Security Update", "Hotfix", "Update Rollup"]
                .iter()
                .any(|x| t.trim().eq_ignore_ascii_case(x))
        })
}

fn clip(s: &str, max: usize) -> String {
    s.trim().chars().take(max).collect()
}

/// Фильтрует служебные записи, проверяет схему, сводит дубликаты (32/64, HKLM/HKCU) по имени и версии без учёта
/// регистра; результат отсортирован. Запись с недопустимым именем отбрасывается, недопустимые издатель/версия — `None`.
pub fn normalize(raw: Vec<RawProgram>) -> Vec<InstalledProgram> {
    let mut out: Vec<InstalledProgram> = Vec::new();
    for r in &raw {
        let Some(name) = r.display_name.as_deref().map(|n| clip(n, MAX_NAME_CHARS)) else {
            continue;
        };
        if name.is_empty() || is_service_entry(r, &name) {
            continue;
        }
        let opt =
            |v: &Option<String>, max| v.as_deref().map(|s| clip(s, max)).filter(|s| !s.is_empty());
        let (publisher, version) = (
            opt(&r.publisher, MAX_PUBLISHER_CHARS),
            opt(&r.version, MAX_VERSION_CHARS),
        );
        // Издатель или версия не прошли проверку — остаётся имя; не прошло имя — запись отброшена.
        let p = InstalledProgram::new(name.clone(), publisher, version)
            .or_else(|_| InstalledProgram::new(name, None, None));
        if let Ok(p) = p {
            push(&mut out, p);
        }
    }
    out.sort_by_cached_key(|p| {
        (
            p.name().to_lowercase(),
            p.version().unwrap_or("").to_lowercase(),
        )
    });
    out
}

fn push(out: &mut Vec<InstalledProgram>, p: InstalledProgram) {
    let key = |x: &InstalledProgram| {
        (
            x.name().to_lowercase(),
            x.version().unwrap_or("").to_lowercase(),
        )
    };
    match out.iter_mut().find(|x| key(x) == key(&p)) {
        // Дубликат: добавляем издателя, если у первой записи его не было.
        Some(x) if x.publisher().is_none() && p.publisher().is_some() => *x = p,
        Some(_) => {}
        None => out.push(p),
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
        RegCloseKey, RegEnumKeyExW, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_CURRENT_USER,
        HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ,
        REG_SZ,
    };

    const UNINSTALL: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    /// Верхняя граница числа подразделов в одном источнике и размера значения (защита от мусора в реестре).
    const MAX_KEYS: u32 = 20_000;
    const VALUE_U16: usize = 2048;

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

    fn read_entry(root: HKEY, view: u32, sub: &str) -> Option<RawProgram> {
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
        };
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        Some(r)
    }

    /// Читает один источник; `false` — раздел не открылся (для HKCU это штатно).
    fn read_source(root: HKEY, view: u32, out: &mut Vec<RawProgram>) -> bool {
        let path = wide(UNINSTALL);
        let mut k: HKEY = null_mut();
        // SAFETY: см. read_entry.
        if unsafe { RegOpenKeyExW(root, path.as_ptr(), 0, KEY_READ | view, &mut k) }
            != ERROR_SUCCESS
        {
            return false;
        }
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
            out.extend(read_entry(root, view, &from_wide(&name[..len as usize])));
        }
        // SAFETY: k открыт выше.
        unsafe { RegCloseKey(k) };
        true
    }

    /// Список программ. Ошибка — только если не открылся ни один источник.
    pub fn collect() -> io::Result<Vec<InstalledProgram>> {
        let mut raw = Vec::new();
        let mut opened = false;
        for root in [HKEY_LOCAL_MACHINE, HKEY_CURRENT_USER] {
            for view in [KEY_WOW64_64KEY, KEY_WOW64_32KEY] {
                opened |= read_source(root, view, &mut raw);
            }
        }
        if !opened {
            return Err(io::Error::from(io::ErrorKind::PermissionDenied));
        }
        Ok(normalize(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(name: &str) -> RawProgram {
        RawProgram {
            key_name: "{GUID}".into(),
            display_name: Some(name.into()),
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
            (p[0].name(), p[0].publisher(), p[0].version()),
            ("Example App", Some("Example Corp"), Some("1.2.3"))
        );
    }

    #[test]
    fn service_entries_are_dropped() {
        let mut sys = raw("Hidden");
        sys.system_component = true;
        let mut child = raw("Child");
        child.has_parent = true;
        let mut kb_key = raw("Security thing");
        kb_key.key_name = "KB5001234".into();
        let kb_name = raw("Update for Windows (KB5001234)");
        let mut upd = raw("Some patch");
        upd.release_type = Some("Security Update".into());
        let empty = raw("   ");
        let none = RawProgram::default();
        assert!(normalize(vec![sys, child, kb_key, kb_name, upd, empty, none]).is_empty());
    }

    #[test]
    fn duplicates_merge_and_fill_publisher() {
        let a = raw("Example App");
        let mut b = raw("EXAMPLE app");
        b.publisher = Some("Corp".into());
        let mut other = raw("Example App");
        other.version = Some("2".into());
        let p = normalize(vec![a, b, other]);
        assert_eq!(p.len(), 2);
        assert_eq!(p[0].publisher(), Some("Corp"));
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

    #[cfg(windows)]
    #[test]
    fn live_smoke() {
        let list = super::collect().expect("реестр деинсталляции читается без прав администратора");
        for p in &list {
            p.validate().unwrap();
        }
    }
}
