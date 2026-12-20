//! Нормализация и обезличивание путей перед записью в события и отправкой.
//!
//! Единственное место, которое выставляет `anonymized: true`: событие собирается только через [`event`] из сырого
//! пути, а чужой документ — через [`reanonymize`] (входящему флагу `anonymized` не доверяем). Схема shared-types
//! ловит лишь очевидно необезличенный путь; гарантия — здесь.

use guardian_shared_types::{
    Component, Error, EventKind, SchemaVersion, SecurityEvent, Severity, Subject,
};

/// Метка вместо пути, который не удалось разобрать или обезличить: сырой путь не уходит никогда.
pub const UNPARSED: &str = "<UNPARSED>";

/// Больше не бывает и у длинных путей Windows (32767 UTF-16); защита от раздувания до разбора.
const MAX_INPUT_BYTES: usize = 32 * 1024;

/// Каталоги профилей: следующий за ними сегмент — имя пользователя. `docume~1` — короткое имя 8.3.
const PROFILE_DIRS: [&str; 3] = ["users", "documents and settings", "docume~1"];

/// Имена, которые нельзя отправлять: учётные записи, имя компьютера (NetBIOS и DNS), домен.
pub struct Identity {
    pub system_drive: char,
    pub users: Vec<String>,
    pub computers: Vec<String>,
    pub domains: Vec<String>,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            system_drive: 'C',
            users: vec![],
            computers: vec![],
            domains: vec![],
        }
    }
}

/// Наблюдённый объект с сырым путём — вход для [`event`].
pub struct RawSubject {
    pub name: String,
    pub publisher: Option<String>,
    pub path: Option<String>,
}

enum Root {
    Drive(char),
    DriveRelative(char),
    Rooted,
    /// Локальный том в пространстве имён NT: `Device\HarddiskVolumeN`.
    Device(String),
    Unc,
    Relative,
}

/// Псевдонимы пространства имён Win32/NT (`\\?\`, `\??\`, `\GLOBAL??\`, `\DosDevices\`, `\\?\GLOBALROOT\`): смысла
/// пути не меняют. `\\.\` сюда не входит — сегмент «.» отбрасывается ещё при разбиении.
const NT_ALIASES: [&str; 5] = ["?", "??", "global??", "dosdevices", "globalroot"];

/// Канонический обезличенный путь или `None`, если путь не разобран (тогда он не отправляется).
/// Результат всегда проходит проверку `Subject.path` из shared-types.
pub fn normalize_path(raw: &str, id: &Identity) -> Option<String> {
    let out = normalize_once(raw, id)?;
    // Разбор должен быть устойчивым: если повторный разбор меняет результат, где-то расхождение — не отправляем.
    (normalize_once(&out, id).as_deref() == Some(out.as_str())).then_some(out)
}

fn normalize_once(raw: &str, id: &Identity) -> Option<String> {
    if raw.len() > MAX_INPUT_BYTES {
        return None;
    }
    let s = expand_vars(&raw.replace('/', "\\"), id.system_drive)?;
    let (mut root, rest) = if let Some(r) = s.strip_prefix(r"\\") {
        (Root::Unc, r)
    } else if let Some(r) = s.strip_prefix('\\') {
        (Root::Rooted, r)
    } else {
        drive(&s)
    };
    // Корень определяем по сегментам после сжатия разделителей, а не по сырой строке: `\??\\Device\Mup\…` и
    // `\GLOBAL??\\UNC\…` разбираются так же, как без лишнего `\`. Win32 отбрасывает точки и пробелы в конце
    // сегмента: «.», «...» и « » — пустые сегменты.
    let parts: Vec<&str> = rest
        .split('\\')
        .filter(|p| *p == ".." || !key(p).is_empty())
        .collect();
    let k = |j: usize| parts.get(j).map(|p| key(p)).unwrap_or_default();
    let mut i = 0;
    let mut nt = false;
    if matches!(root, Root::Unc | Root::Rooted) {
        while NT_ALIASES.contains(&k(i).as_str()) {
            i += 1;
            nt = true;
        }
        let rooted = nt || matches!(root, Root::Rooted);
        if let Some(d) = parts.get(i).and_then(|p| drive_letter(p)) {
            root = Root::Drive(d);
            i += 1;
        } else if nt && k(i) == "unc" {
            root = Root::Unc;
            i += 1;
        } else if rooted && k(i) == "device" {
            // Сетевые редиректоры — это UNC (дальше идёт хост), том — локальный путь, прочее не разбираем.
            nt = true;
            match k(i + 1).as_str() {
                "mup" | "lanmanredirector" => root = Root::Unc,
                v if v.starts_with("harddiskvolume") => {
                    root = Root::Device(format!(r"{}\{}", parts[i], parts[i + 1]))
                }
                _ => return None,
            }
            i += 2;
        } else if rooted {
            root = Root::Rooted;
        }
    }
    if let Root::Unc = root {
        // `\Device\Mup\;LanmanRedirector\;Z:0000…\host\share` — служебные сегменты редиректора перед хостом.
        while parts.get(i).is_some_and(|p| p.starts_with(';')) {
            i += 1;
        }
        // Имя хоста (NetBIOS, DNS или IP) не отправляем никогда: вместо него метка <COMPUTER>.
        parts.get(i)?;
        i += 1;
    }

    // `..` не выталкивает корень (у UNC — и общий ресурс); в путях NT `..` не разрешается вовсе — не разбираем.
    let floor = usize::from(matches!(root, Root::Unc));
    let mut segs: Vec<String> = vec![];
    for p in &parts[i..] {
        match *p {
            ".." if nt => return None,
            ".." if segs.len() > floor && segs.last().is_some_and(|l| l != "..") => {
                segs.pop();
            }
            ".." if matches!(root, Root::Relative) => segs.push("..".into()),
            ".." => {}
            p => segs.push(p.into()),
        }
    }

    let keys: Vec<String> = segs.iter().map(|s| key(s)).collect();
    for i in 0..segs.len() {
        let after_profile_dir = i > 0 && PROFILE_DIRS.contains(&keys[i - 1].as_str());
        // ponytail: сравнение по сегменту целиком; имя внутри сегмента («Ivan_backup») не ловится — подстроку
        // добавить, когда появятся реальные пути с такими именами.
        let label = if (after_profile_dir && keys[i] != "public") || known(&id.users, &keys[i]) {
            "<USER>"
        } else if known(&id.computers, &keys[i]) {
            "<COMPUTER>"
        } else if known(&id.domains, &keys[i]) {
            "<DOMAIN>"
        } else {
            continue;
        };
        segs[i] = label.into();
    }

    // Профиль в корне (`C:\Users\<имя>`, `\Users\…`, `C:Users\…`, `Users\…`) — схема требует метку.
    let profile = !matches!(root, Root::Unc | Root::Device(_))
        && segs.len() >= 2
        && PROFILE_DIRS.contains(&keys[0].as_str());
    let out = if profile {
        let label = if keys[1] == "public" {
            "%PUBLIC%"
        } else {
            "%USERPROFILE%"
        };
        std::iter::once(label)
            .chain(segs[2..].iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join("\\")
    } else {
        let body = segs.join("\\");
        match root {
            Root::Drive(d) => format!("{d}:\\{body}"),
            Root::DriveRelative(d) => format!("{d}:{body}"),
            Root::Rooted => format!("\\{body}"),
            Root::Device(v) if body.is_empty() => format!("\\{v}"),
            Root::Device(v) => format!("\\{v}\\{body}"),
            Root::Unc if body.is_empty() => "<COMPUTER>".into(),
            Root::Unc => format!("<COMPUTER>\\{body}"),
            Root::Relative => body,
        }
    };
    // Последний рубеж: то, что не проходит схему (управляющие символы, `file:`, длина), не отправляем.
    (!out.is_empty() && Subject::new("path".into(), None, Some(out.clone())).is_ok()).then_some(out)
}

/// Событие с обезличенным путём; `anonymized: true` выставляется только здесь.
pub fn event(
    event_id: String,
    occurred_at: String,
    kind: EventKind,
    component: Component,
    severity: Severity,
    subject: Option<RawSubject>,
    id: &Identity,
) -> Result<SecurityEvent, Error> {
    let subject = subject
        .map(|s| {
            let path = s
                .path
                .map(|p| normalize_path(&p, id).unwrap_or_else(|| UNPARSED.into()));
            Subject::new(s.name, s.publisher, path)
        })
        .transpose()?;
    SecurityEvent::new(
        SchemaVersion::V10,
        event_id,
        occurred_at,
        kind,
        component,
        severity,
        subject,
        true,
    )
}

/// Чужой документ: путь заново проходит нормализатор, входящий флаг `anonymized` игнорируется.
pub fn reanonymize(ev: &SecurityEvent, id: &Identity) -> Result<SecurityEvent, Error> {
    let subject = ev.subject().map(|s| RawSubject {
        name: s.name().into(),
        publisher: s.publisher().map(Into::into),
        path: s.path().map(Into::into),
    });
    event(
        ev.event_id().into(),
        ev.occurred_at().into(),
        ev.kind(),
        ev.component(),
        ev.severity(),
        subject,
        id,
    )
}

/// Ключ сравнения: без учёта регистра, без потока NTFS (`Users::$INDEX_ALLOCATION` — тот же каталог `Users`) и без
/// точек/пробелов в конце (как сравнивает Win32).
fn key(s: &str) -> String {
    let s = s.split(':').next().unwrap_or_default();
    s.trim_end_matches(['.', ' ']).to_lowercase()
}

fn known(names: &[String], k: &str) -> bool {
    names.iter().any(|n| !n.is_empty() && key(n) == k)
}

/// `C:` как отдельный сегмент (после `\\?\`, `\\.\`, `\??\`).
fn drive_letter(p: &str) -> Option<char> {
    let b = p.as_bytes();
    (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        .then(|| b[0].to_ascii_uppercase() as char)
}

fn drive(s: &str) -> (Root, &str) {
    let b = s.as_bytes();
    if b.len() >= 2 && b[0].is_ascii_alphabetic() && b[1] == b':' {
        let d = b[0].to_ascii_uppercase() as char;
        return match s[2..].strip_prefix('\\') {
            Some(r) => (Root::Drive(d), r),
            None => (Root::DriveRelative(d), &s[2..]),
        };
    }
    (Root::Relative, s)
}

/// Раскрывает `%VAR%` по стандартной раскладке Windows. Неизвестная переменная — путь не разобран: за ней может
/// стоять что угодно. `%` без пары или с недопустимым именем — обычный символ имени файла.
fn expand_vars(s: &str, sd: char) -> Option<String> {
    let mut out = String::new();
    let mut rest = s;
    while let Some(i) = rest.find('%') {
        out.push_str(&rest[..i]);
        let after = &rest[i + 1..];
        match after.find('%') {
            Some(j)
                if j > 0
                    && after[..j]
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || "_()".contains(c)) =>
            {
                out.push_str(&var(&after[..j], sd)?);
                rest = &after[j + 1..];
            }
            _ => {
                out.push('%');
                rest = after;
            }
        }
    }
    out.push_str(rest);
    Some(out)
}

fn var(name: &str, sd: char) -> Option<String> {
    // Имя в профиле не важно: дальше его всё равно заменит метка.
    let profile = format!(r"{sd}:\Users\user");
    Some(match name.to_ascii_lowercase().as_str() {
        "systemdrive" | "homedrive" => format!("{sd}:"),
        "systemroot" | "windir" => format!(r"{sd}:\Windows"),
        "programfiles" | "programw6432" => format!(r"{sd}:\Program Files"),
        "programfiles(x86)" => format!(r"{sd}:\Program Files (x86)"),
        "commonprogramfiles" | "commonprogramw6432" => {
            format!(r"{sd}:\Program Files\Common Files")
        }
        "commonprogramfiles(x86)" => format!(r"{sd}:\Program Files (x86)\Common Files"),
        "programdata" | "allusersprofile" => format!(r"{sd}:\ProgramData"),
        "public" => format!(r"{sd}:\Users\Public"),
        "userprofile" => profile,
        "homepath" => r"\Users\user".into(),
        "appdata" => profile + r"\AppData\Roaming",
        "localappdata" => profile + r"\AppData\Local",
        "temp" | "tmp" => profile + r"\AppData\Local\Temp",
        "username" => "<USER>".into(),
        "computername" => "<COMPUTER>".into(),
        "userdomain" | "userdnsdomain" => "<DOMAIN>".into(),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::parse_security_event;

    fn id() -> Identity {
        Identity {
            users: vec!["Ivan".into()],
            computers: vec!["IVAN-PC".into(), "ivan-pc.corp.example".into()],
            domains: vec!["CORP".into()],
            ..Identity::default()
        }
    }

    const CASES: &[(&str, &str)] = &[
        // Профиль при любом способе записи
        (
            r"C:\Users\Ivan\AppData\Local\x.exe",
            r"%USERPROFILE%\AppData\Local\x.exe",
        ),
        (
            "c:/users/IVAN/AppData/x.exe",
            r"%USERPROFILE%\AppData\x.exe",
        ),
        (r"C:\\Users\\\Ivan\\x.exe", r"%USERPROFILE%\x.exe"),
        (r"Users\Ivan\AppData\x.exe", r"%USERPROFILE%\AppData\x.exe"),
        (
            r"C:Users\Ivan\AppData\x.exe",
            r"%USERPROFILE%\AppData\x.exe",
        ),
        (r"\Users\Ivan\x.exe", r"%USERPROFILE%\x.exe"),
        (
            r"%SystemDrive%\Users\Ivan\AppData\x.exe",
            r"%USERPROFILE%\AppData\x.exe",
        ),
        (r"%systemdrive%Users\Ivan\x.exe", r"%USERPROFILE%\x.exe"),
        (
            r"%USERPROFILE%\AppData\x.exe",
            r"%USERPROFILE%\AppData\x.exe",
        ),
        (
            r"%HOMEDRIVE%%HOMEPATH%\Desktop\x.exe",
            r"%USERPROFILE%\Desktop\x.exe",
        ),
        (
            r"%LOCALAPPDATA%\Temp\x.exe",
            r"%USERPROFILE%\AppData\Local\Temp\x.exe",
        ),
        (r"%APPDATA%\..\..\x.exe", r"%USERPROFILE%\x.exe"),
        (
            r"\\?\C:\Users\Ivan\AppData\x.exe",
            r"%USERPROFILE%\AppData\x.exe",
        ),
        (r"\??\c:\users\ivan\x.exe", r"%USERPROFILE%\x.exe"),
        (r"C:\Windows\..\Users\Ivan\x.exe", r"%USERPROFILE%\x.exe"),
        (r"C:\Users.\Ivan \x.exe", r"%USERPROFILE%\x.exe"),
        (
            r"C:\Documents and Settings\Ivan\x.exe",
            r"%USERPROFILE%\x.exe",
        ),
        (r"C:\DOCUME~1\IVANPE~1\x.exe", r"%USERPROFILE%\x.exe"),
        (r"C:\Users\Public\Desktop\x.lnk", r"%PUBLIC%\Desktop\x.lnk"),
        (r"C:\Users\Someone\x.exe", r"%USERPROFILE%\x.exe"),
        // UNC и устройства: хост — всегда метка, имя после каталога профилей — метка
        (
            r"\\host\c$\Users\Ivan\AppData\x.exe",
            r"<COMPUTER>\c$\Users\<USER>\AppData\x.exe",
        ),
        (
            r"\\IVAN-PC\Users\Ivan\x.exe",
            r"<COMPUTER>\Users\<USER>\x.exe",
        ),
        // Имя не из Identity: ловится только по положению после каталога профилей
        (
            r"\\host\c$\Users\Petr\x.exe",
            r"<COMPUTER>\c$\Users\<USER>\x.exe",
        ),
        (
            r"\Device\HarddiskVolume3\Documents and Settings\Petr\x",
            r"\Device\HarddiskVolume3\Documents and Settings\<USER>\x",
        ),
        (
            r"\\?\UNC\ivan-pc.corp.example\share\x.exe",
            r"<COMPUTER>\share\x.exe",
        ),
        (
            r"//10.0.0.5/share/Users/Ivan/x.exe",
            r"<COMPUTER>\share\Users\<USER>\x.exe",
        ),
        (
            r"\Device\HarddiskVolume3\Users\Ivan\x.exe",
            r"\Device\HarddiskVolume3\Users\<USER>\x.exe",
        ),
        // Псевдонимы пространства имён NT и сетевые редиректоры
        (r"\GLOBAL??\C:\Users\Ivan\x.exe", r"%USERPROFILE%\x.exe"),
        (r"\DosDevices\UNC\host\share\x", r"<COMPUTER>\share\x"),
        (
            r"\\?\GLOBALROOT\Device\Mup\host\share\x",
            r"<COMPUTER>\share\x",
        ),
        (
            r"\Device\Mup\;LanmanRedirector\;Z:000\host\share\x",
            r"<COMPUTER>\share\x",
        ),
        (
            r"\device\lanmanredirector\;Z:000\host\share\x",
            r"<COMPUTER>\share\x",
        ),
        // Лишние разделители не меняют разбор корня
        (r"\??\\Device\Mup\host\share\x", r"<COMPUTER>\share\x"),
        (r"\GLOBAL??\\UNC\host\share\x", r"<COMPUTER>\share\x"),
        (r"\\?\\C:\Users\Ivan\x", r"%USERPROFILE%\x"),
        (
            r"\Device\\HarddiskVolume3\\Users\Petr\x",
            r"\Device\HarddiskVolume3\Users\<USER>\x",
        ),
        // `..` не выталкивает хост и общий ресурс UNC
        (
            r"\\host\share\..\..\Users\Petr\x",
            r"<COMPUTER>\share\Users\<USER>\x",
        ),
        (r"\\host\..\x", r"<COMPUTER>\x"),
        // Поток NTFS не прячет каталог профилей
        (
            r"C:\Users::$INDEX_ALLOCATION\Ivan\x.exe",
            r"%USERPROFILE%\x.exe",
        ),
        (
            r"\\host\c$\Users:x\Petr\x",
            r"<COMPUTER>\c$\Users:x\<USER>\x",
        ),
        // Известные имена вне профиля
        (r"D:\Backup\Ivan\x.exe", r"D:\Backup\<USER>\x.exe"),
        (r"D:\corp\ivan-pc\x", r"D:\<DOMAIN>\<COMPUTER>\x"),
        (
            r"C:\a\%USERNAME%\%COMPUTERNAME%\x",
            r"C:\a\<USER>\<COMPUTER>\x",
        ),
        // Вне профиля — только канонизация
        (
            r"C:\Windows\System32\drivers\etc\hosts",
            r"C:\Windows\System32\drivers\etc\hosts",
        ),
        (
            r"c:\Windows\.\system32\..\System32\x.exe",
            r"C:\Windows\System32\x.exe",
        ),
        (r"\\.\C:\Windows\x.exe", r"C:\Windows\x.exe"),
        (r"\??\C:\Windows\x.exe", r"C:\Windows\x.exe"),
        (r"%windir%\System32\x.exe", r"C:\Windows\System32\x.exe"),
        (
            r"%ProgramFiles(x86)%\App\x.exe",
            r"C:\Program Files (x86)\App\x.exe",
        ),
        (
            r"C:\Program Files\100%\x.exe",
            r"C:\Program Files\100%\x.exe",
        ),
        (r"C:\..\..\Windows", r"C:\Windows"),
        (r"C:\Users", r"C:\Users"),
        (r"C:\", r"C:\"),
        (r"app\x.exe", r"app\x.exe"),
    ];

    #[test]
    fn table() {
        for (raw, want) in CASES {
            let got = normalize_path(raw, &id());
            assert_eq!(got.as_deref(), Some(*want), "{raw}");
            let got = got.unwrap();
            let l = got.to_lowercase();
            assert!(!l.contains("ivan") && !l.contains("petr"), "{raw} → {got}");
            assert_eq!(
                normalize_path(&got, &id()),
                Some(got.clone()),
                "идемпотентность: {got}"
            );
        }
    }

    #[test]
    fn unparsed_is_dropped() {
        for raw in [
            r"%FOO%\Users\Ivan\x.exe",
            "file:///C:/Users/Ivan/x.exe",
            "C:\\x\u{0}.exe",
            "C:\\x\u{202E}exe.txt",
            r"\\",
            r"\Device\WebDavRedirector\host\Users\Ivan\x",
            r"\\?\GLOBALROOT\Device\Unknown\x",
            r"\Device\HarddiskVolume3\..\Mup\host\share\x",
            r"\Device\..\Mup\host\share\x",
            r"\\?\C:\Windows\..\..\Users\Petr\x",
            r"\??\UNC\host\share\..\..\x",
            "",
            ".",
            format!(r"C:\{}", "a".repeat(600)).as_str(),
            format!(r"C:\{}", "a".repeat(MAX_INPUT_BYTES)).as_str(),
        ] {
            assert_eq!(normalize_path(raw, &id()), None, "{raw}");
        }
    }

    #[test]
    fn system_drive_from_identity() {
        let id = Identity {
            system_drive: 'D',
            ..id()
        };
        assert_eq!(
            normalize_path(r"%SystemRoot%\x.exe", &id).as_deref(),
            Some(r"D:\Windows\x.exe")
        );
    }

    fn raw_event(path: &str) -> SecurityEvent {
        event(
            "11111111-1111-4111-8111-111111111111".into(),
            "2026-12-20T10:00:00Z".into(),
            EventKind::AutostartAdded,
            Component::Autostart,
            Severity::Medium,
            Some(RawSubject {
                name: "x.exe".into(),
                publisher: None,
                path: Some(path.into()),
            }),
            &id(),
        )
        .unwrap()
    }

    #[test]
    fn raw_path_never_reaches_event() {
        for (raw, _) in CASES {
            let json = serde_json::to_string(&raw_event(raw)).unwrap();
            let l = json.to_lowercase();
            assert!(!l.contains("ivan") && !l.contains("petr"), "{json}");
            let back = parse_security_event(&json).unwrap();
            assert!(back.anonymized());
        }
        let ev = raw_event(r"C:\Users\Ivan\AppData\x.exe");
        assert_eq!(
            ev.subject().unwrap().path(),
            Some(r"%USERPROFILE%\AppData\x.exe")
        );
        assert_eq!(
            raw_event(r"%FOO%\x").subject().unwrap().path(),
            Some(UNPARSED)
        );
    }

    #[test]
    fn incoming_anonymized_flag_is_not_trusted() {
        let j = r#"{"schema_version":"1.0","event_id":"11111111-1111-4111-8111-111111111111","occurred_at":"2026-12-20T10:00:00Z","kind":"autostart_added","component":"autostart","severity":"medium","subject":{"name":"x","path":"D:\\Ivan\\x.exe"},"anonymized":true}"#;
        let ev = reanonymize(&parse_security_event(j).unwrap(), &id()).unwrap();
        assert_eq!(ev.subject().unwrap().path(), Some(r"D:\<USER>\x.exe"));
        assert!(ev.anonymized());

        let j = j.replace(r#""anonymized":true"#, r#""anonymized":false"#);
        assert!(reanonymize(&parse_security_event(&j).unwrap(), &id())
            .unwrap()
            .anonymized());
    }
}
