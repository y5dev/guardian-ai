//! Фактические значения для обезличивания ([`Identity`]) из системы: профили из реестра, учётные записи, имя
//! компьютера и домен. Только чтение; значения никуда не пишутся и не логируются.

// data-inventory: DI-017 (docs/DATA_INVENTORY.md)

use crate::anonymize::{redirect_target_ok, Identity};
use std::ptr::{null, null_mut};
use windows_sys::Win32::Foundation::{LocalFree, ERROR_SUCCESS};
use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, ConvertStringSidToSidW};
use windows_sys::Win32::Security::{LookupAccountNameW, LookupAccountSidW};
use windows_sys::Win32::System::Registry::{
    RegCloseKey, RegEnumKeyExW, RegGetValueW, RegOpenKeyExW, HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS,
    KEY_READ, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsDomain, ComputerNameDnsFullyQualified, ComputerNameDnsHostname,
    ComputerNameNetBIOS, GetComputerNameExW, COMPUTER_NAME_FORMAT,
};

const PROFILE_LIST: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";
const SHELL_FOLDERS: &str =
    r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders";

/// Известные папки (значение в `User Shell Folders` → метка под `%USERPROFILE%`).
const KNOWN_FOLDERS: [(&str, &str); 9] = [
    ("Personal", "Documents"),
    ("Desktop", "Desktop"),
    ("My Pictures", "Pictures"),
    ("My Music", "Music"),
    ("My Video", "Videos"),
    ("{374DE290-123F-4565-9164-39C4925E467B}", "Downloads"),
    ("Favorites", "Favorites"),
    ("AppData", r"AppData\Roaming"),
    ("Local AppData", r"AppData\Local"),
];

impl Identity {
    /// Профили — из `ProfileList` (`ProfileImagePath`), а не из шаблона `\Users\`: профиль может лежать где угодно
    /// (`D:\Profiles\ivan`). Перенаправленные папки читаются из загруженных кустов `HKU\<SID>`; куст чужого
    /// пользователя без входа в систему не загружен (или закрыт ACL) — тогда остаются корень профиля и `redact`.
    pub fn from_system() -> Identity {
        let mut id = Identity::default();
        if let Some(d) = crate::update::windows_dir()
            .and_then(|p| p.to_str()?.chars().next())
            .filter(char::is_ascii_alphabetic)
        {
            id.system_drive = d.to_ascii_uppercase();
        }
        for f in [
            ComputerNameNetBIOS,
            ComputerNameDnsHostname,
            ComputerNameDnsFullyQualified,
        ] {
            id.computers.extend(computer_name(f));
        }
        id.domains.extend(computer_name(ComputerNameDnsDomain));

        let Some(list) = Key::open(HKEY_LOCAL_MACHINE, PROFILE_LIST) else {
            return id;
        };
        for sid in list.subkeys() {
            // Только учётные записи людей: локальные и доменные (S-1-5-21-…), Entra ID (S-1-12-1-…). Профили
            // LocalSystem и служб (`…\system32\config\systemprofile`) — не пользовательские.
            if !(sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")) {
                continue;
            }
            let Some(profile) = Key::open(list.0, &sid).and_then(|k| k.string("ProfileImagePath"))
            else {
                continue;
            };
            let account = lookup_account(&sid);
            if let Some((user, domain)) = &account {
                id.users.push(user.clone());
                id.domains.push(domain.clone());
            }
            // Папка профиля может не совпадать с именем учётной записи (`ivan.CONTOSO`).
            if let Some(folder) = profile.rsplit(['\\', '/']).find(|s| !s.is_empty()) {
                id.users.push(folder.into());
            }
            if let Some(k) = Key::open(HKEY_USERS, &format!(r"{sid}\{SHELL_FOLDERS}")) {
                for (value, label) in KNOWN_FOLDERS {
                    let Some(mut path) = k.string(value) else {
                        continue;
                    };
                    if let Some((user, _)) = &account {
                        path = replace_ci(&path, "%USERNAME%", user);
                    }
                    // `%USERPROFILE%\…` уже покрыт корнем профиля; прочие переменные не раскрываем. Значение пишет
                    // сам пользователь: `Personal = C:\Windows\System32` выдал бы системные файлы за «Документы».
                    if !path.contains('%') && redirect_target_ok(&path, id.system_drive) {
                        id.folders.push((path, format!(r"%USERPROFILE%\{label}")));
                    }
                }
            }
            id.folders.push((profile, "%USERPROFILE%".into()));
        }
        id
    }
}

struct Key(HKEY);

impl Drop for Key {
    fn drop(&mut self) {
        unsafe { RegCloseKey(self.0) };
    }
}

impl Key {
    fn open(root: HKEY, path: &str) -> Option<Key> {
        let mut h = null_mut();
        let r = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, KEY_READ, &mut h) };
        (r == ERROR_SUCCESS).then_some(Key(h))
    }

    fn subkeys(&self) -> Vec<String> {
        let mut out = vec![];
        for i in 0.. {
            let mut buf = [0u16; 256];
            let mut len = buf.len() as u32;
            let r = unsafe {
                RegEnumKeyExW(
                    self.0,
                    i,
                    buf.as_mut_ptr(),
                    &mut len,
                    null(),
                    null_mut(),
                    null_mut(),
                    null_mut(),
                )
            };
            if r != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
        }
        out
    }

    /// REG_SZ / REG_EXPAND_SZ без раскрытия переменных: раскрывает нормализатор (контекст службы — не пользователя).
    fn string(&self, name: &str) -> Option<String> {
        let name = wide(name);
        let flags = RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND;
        let mut size = 0u32;
        let r = unsafe {
            RegGetValueW(
                self.0,
                null(),
                name.as_ptr(),
                flags,
                null_mut(),
                null_mut(),
                &mut size,
            )
        };
        if r != ERROR_SUCCESS {
            return None;
        }
        let mut buf = vec![0u16; size as usize / 2 + 1];
        let mut size = (buf.len() * 2) as u32;
        let r = unsafe {
            RegGetValueW(
                self.0,
                null(),
                name.as_ptr(),
                flags,
                null_mut(),
                buf.as_mut_ptr().cast(),
                &mut size,
            )
        };
        (r == ERROR_SUCCESS).then(|| {
            let s = String::from_utf16_lossy(&buf[..size as usize / 2]);
            s.trim_end_matches('\0').to_string()
        })
    }
}

fn computer_name(format: COMPUTER_NAME_FORMAT) -> Option<String> {
    let mut buf = [0u16; 256];
    let mut len = buf.len() as u32;
    let ok = unsafe { GetComputerNameExW(format, buf.as_mut_ptr(), &mut len) } != 0;
    (ok && len > 0).then(|| String::from_utf16_lossy(&buf[..len as usize]))
}

/// Имя учётной записи и домен (для локальной — имя компьютера) по строке SID.
fn lookup_account(sid: &str) -> Option<(String, String)> {
    let mut psid = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(sid).as_ptr(), &mut psid) } == 0 {
        return None;
    }
    let (mut name, mut domain) = ([0u16; 256], [0u16; 256]);
    let (mut nl, mut dl, mut kind) = (256u32, 256u32, 0);
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            psid,
            name.as_mut_ptr(),
            &mut nl,
            domain.as_mut_ptr(),
            &mut dl,
            &mut kind,
        )
    } != 0;
    unsafe { LocalFree(psid) };
    ok.then(|| {
        (
            String::from_utf16_lossy(&name[..nl as usize]),
            String::from_utf16_lossy(&domain[..dl as usize]),
        )
    })
}

/// SID и корень профиля учётных записей людей (`ProfileList`).
pub(crate) fn profiles() -> Vec<(String, String)> {
    let Some(list) = Key::open(HKEY_LOCAL_MACHINE, PROFILE_LIST) else {
        return vec![];
    };
    let sids = list.subkeys().into_iter();
    sids.filter(|s| crate::owner::is_user_sid(s))
        .filter_map(|sid| {
            let root = Key::open(list.0, &sid)?.string("ProfileImagePath")?;
            Some((sid, root))
        })
        .collect()
}

/// SID учётной записи по имени с доменом (`ПК\имя`). Имя без домена неоднозначно — `None`.
pub(crate) fn sid_of(account: &str) -> Option<String> {
    if !account.contains('\\') {
        return None;
    }
    // Буфер SID выровнен по 4 байтам; 68 — SECURITY_MAX_SID_SIZE.
    let (mut sid, mut domain) = ([0u32; 17], [0u16; 256]);
    let (mut sl, mut dl, mut kind) = (68u32, 256u32, 0);
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            wide(account).as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sl,
            domain.as_mut_ptr(),
            &mut dl,
            &mut kind,
        )
    } != 0;
    let mut text = null_mut();
    if !ok || unsafe { ConvertSidToStringSidW(sid.as_mut_ptr().cast(), &mut text) } == 0 {
        return None;
    }
    // SAFETY: строка с нулём в конце, выделена Windows; после копирования освобождается.
    unsafe {
        let len = (0..).take_while(|&i| *text.add(i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(text, len));
        LocalFree(text.cast());
        Some(s)
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn replace_ci(s: &str, from: &str, to: &str) -> String {
    match s.to_ascii_lowercase().find(&from.to_ascii_lowercase()) {
        Some(i) => format!("{}{to}{}", &s[..i], &s[i + from.len()..]),
        None => s.into(),
    }
}

#[cfg(test)]
mod tests {
    use crate::anonymize::{normalize_path, redact, redirect_target_ok, Identity};

    /// Свой SID: имя → SID → имя. Значений в выводе нет.
    #[test]
    fn account_name_resolves_to_its_sid() {
        let me = guardian_ipc::pipe::current_user().unwrap().user_sid;
        let (user, domain) = super::lookup_account(&me).unwrap();
        assert!(super::sid_of(&format!(r"{domain}\{user}")) == Some(me.clone()));
        assert!(super::sid_of(&user).is_none());
        assert!(super::sid_of(r"no-such-domain\no-such-user").is_none());
        assert!(super::profiles()
            .iter()
            .any(|(sid, root)| *sid == me && !root.is_empty()));
    }

    #[test]
    fn redirect_to_system_location_is_rejected() {
        for ok in [
            r"\\fs01\home$\ivan\Documents",
            r"E:\Docs",
            r"d:/Users/ivan/Docs",
        ] {
            assert!(redirect_target_ok(ok, 'C'), "{ok}");
        }
        for bad in [
            r"C:\Windows\System32",
            r"c:\Program Files",
            r"C:\ProgramData\x",
            r"D:\",
            r"D:\.\",
            r"\\?\C:\Windows",
            r"\\.\C:\Windows",
            r"\\\?\C:\Windows",
            r"\??\\C:\Windows",
            r"\\.\Device\HarddiskVolume1\x",
            r"\\host",
            r"D:Docs",
            r"Documents",
        ] {
            assert!(!redirect_target_ok(bad, 'C'), "{bad}");
        }
    }

    // Сообщения об ошибке без значений: журнал CI публичный.
    #[test]
    fn current_user_profile_and_computer_are_known() {
        let id = Identity::from_system();
        assert!(!id.computers.is_empty(), "нет имени компьютера");
        let profile = std::env::var("USERPROFILE").expect("USERPROFILE");
        assert_eq!(
            normalize_path(&format!(r"{profile}\AppData\x.exe"), &id).as_deref(),
            Some(r"%USERPROFILE%\AppData\x.exe"),
            "профиль текущего пользователя не распознан"
        );
        let computer = std::env::var("COMPUTERNAME").expect("COMPUTERNAME");
        assert_eq!(
            redact(&computer, &id),
            "<COMPUTER>",
            "имя компьютера не заменено"
        );
        let user = std::env::var("USERNAME").expect("USERNAME");
        assert_eq!(redact(&user, &id), "<USER>", "имя пользователя не заменено");
    }
}
