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

/// Фактические значения из системы, которые нельзя отправлять (на Windows — `Identity::from_system`).
pub struct Identity {
    pub system_drive: char,
    /// Имена учётных записей и папок профилей.
    pub users: Vec<String>,
    /// Имя компьютера: NetBIOS, DNS, FQDN.
    pub computers: Vec<String>,
    pub domains: Vec<String>,
    /// Корни профилей (`ProfileImagePath`) и перенаправленные известные папки → метка (`%USERPROFILE%`,
    /// `%USERPROFILE%\Documents`). Точнее шаблона `\Users\<имя>`, который остаётся страховкой.
    pub folders: Vec<(String, String)>,
}

impl Default for Identity {
    fn default() -> Self {
        Self {
            system_drive: 'C',
            users: vec![],
            computers: vec![],
            domains: vec![],
            folders: vec![],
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
    let Parsed {
        root,
        host,
        mut segs,
    } = parse(raw, id.system_drive)?;
    let keys: Vec<String> = segs.iter().map(|s| key(s)).collect();

    // Корни профилей и перенаправленные папки из системы; при вложенности — самый длинный.
    let folder = id
        .folders
        .iter()
        .filter_map(|(path, label)| {
            let f = parse(path, id.system_drive)?;
            let n = f.segs.len();
            (n > 0
                && n <= keys.len()
                && root_eq(&f.root, &root)
                && f.host.as_deref().map(key) == host.as_deref().map(key)
                && f.segs.iter().zip(&keys).all(|(a, b)| key(a) == *b))
            .then_some((n, label))
        })
        .max_by_key(|(n, _)| *n);

    // Сегмент после каталога профилей — имя пользователя, даже если службе оно не известно.
    for i in 1..segs.len() {
        if PROFILE_DIRS.contains(&keys[i - 1].as_str()) && keys[i] != "public" {
            segs[i] = "<USER>".into();
        }
    }

    // Профиль в корне (`C:\Users\<имя>`, `\Users\…`, `C:Users\…`, `Users\…`) — схема требует метку.
    let profile = !matches!(root, Root::Unc | Root::Device(_))
        && segs.len() >= 2
        && PROFILE_DIRS.contains(&keys[0].as_str());
    let out = if let Some((n, label)) = folder {
        join(label, &segs[n..])
    } else if profile {
        let label = if keys[1] == "public" {
            "%PUBLIC%"
        } else {
            "%USERPROFILE%"
        };
        join(label, &segs[2..])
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
    let out = redact(&out, id);
    // Последний рубеж: то, что не проходит схему (управляющие символы, `file:`, длина), не отправляем.
    (!out.is_empty() && Subject::new("path".into(), None, Some(out.clone())).is_ok()).then_some(out)
}

/// Пригоден ли путь как цель перенаправленной известной папки (значение пишет сам пользователь): только UNC или
/// несистемный диск, не его корень. Проверяется разобранная форма — та же, по которой потом сравниваются пути.
#[cfg_attr(not(windows), allow(dead_code))] // используется только в `identity` (Windows)
pub(crate) fn redirect_target_ok(path: &str, system_drive: char) -> bool {
    parse(path, system_drive).is_some_and(|p| match p.root {
        Root::Unc => p.host.is_some() && !p.segs.is_empty(),
        Root::Drive(d) => d != system_drive.to_ascii_uppercase() && !p.segs.is_empty(),
        _ => false,
    })
}

fn join(label: &str, rest: &[String]) -> String {
    std::iter::once(label)
        .chain(rest.iter().map(String::as_str))
        .collect::<Vec<_>>()
        .join("\\")
}

fn root_eq(a: &Root, b: &Root) -> bool {
    match (a, b) {
        (Root::Device(x), Root::Device(y)) => x.eq_ignore_ascii_case(y),
        (Root::Drive(x), Root::Drive(y)) | (Root::DriveRelative(x), Root::DriveRelative(y)) => {
            x == y
        }
        _ => std::mem::discriminant(a) == std::mem::discriminant(b),
    }
}

/// Канонический разбор без обезличивания: корень, хост UNC (отдельно — он не уходит никогда), сегменты.
struct Parsed {
    root: Root,
    host: Option<String>,
    segs: Vec<String>,
}

fn parse(raw: &str, system_drive: char) -> Option<Parsed> {
    if raw.len() > MAX_INPUT_BYTES {
        return None;
    }
    let s = expand_vars(&raw.replace('/', "\\"), system_drive)?;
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
        // `UNC` и `Device` в начале — формы NT при любом префиксе, включая `\\.\` (его «.» отброшена фильтром).
        // Настоящий хост с таким именем тоже уйдёт в метку: лишняя метка безопаснее утечки хоста.
        if let Some(d) = parts.get(i).and_then(|p| drive_letter(p)) {
            root = Root::Drive(d);
            i += 1;
        } else if k(i) == "unc" {
            root = Root::Unc;
            i += 1;
        } else if k(i) == "device" {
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
        } else if nt {
            root = Root::Rooted;
        }
    }
    let mut host = None;
    if let Root::Unc = root {
        // `\Device\Mup\;LanmanRedirector\;Z:0000…\host\share` — служебные сегменты редиректора перед хостом.
        while parts.get(i).is_some_and(|p| p.starts_with(';')) {
            i += 1;
        }
        // Имя хоста (NetBIOS, DNS или IP) не отправляем никогда: вместо него метка <COMPUTER>.
        host = Some(parts.get(i)?.to_string());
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

    Some(Parsed { root, host, segs })
}

/// Событие с обезличенным путём, именем и издателем; `anonymized: true` выставляется только здесь.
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
            let publisher = s.publisher.map(|p| redact(&p, id));
            Subject::new(redact(&s.name, id), publisher, path)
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

/// Заменяет метками фактические значения из системы в любой строке (путь, имя, издатель): SID учётных записей
/// людей (`S-1-5-21-…`, Entra ID `S-1-12-1-…`) — по шаблону, имена пользователей, компьютера и домена — по `Identity`.
pub fn redact(text: &str, id: &Identity) -> String {
    let mut out = redact_sids(text);
    let mut names: Vec<(&str, &str)> = id
        .users
        .iter()
        .map(|n| (n.trim(), "<USER>"))
        .chain(id.computers.iter().map(|n| (n.trim(), "<COMPUTER>")))
        .chain(id.domains.iter().map(|n| (n.trim(), "<DOMAIN>")))
        .filter(|(n, _)| !n.is_empty())
        .collect();
    // Длинные первыми: `ivan-pc.corp.example` раньше `CORP`, `IVAN-PC` раньше `Ivan`.
    names.sort_by_key(|(n, _)| std::cmp::Reverse(n.chars().count()));
    for (n, label) in names {
        out = replace_word(&out, n, label);
    }
    out
}

/// SID пользователя — вместе со всеми цифрами и дефисами после префикса: `TaskUserS-1-5-21-…-1001Core` →
/// `TaskUser<SID>Core`. Служебные SID (`S-1-5-18` и т. п.) никого не выдают и не трогаются.
fn redact_sids(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    loop {
        let lower = rest.to_ascii_lowercase(); // ASCII-регистр не сдвигает байтовые смещения
        let Some(i) = ["s-1-5-21-", "s-1-12-1-"]
            .iter()
            .filter_map(|p| lower.find(p))
            .min()
        else {
            break;
        };
        out.push_str(&rest[..i]);
        out.push_str("<SID>");
        let tail = &rest[i + 9..]; // оба префикса — 9 байт
        rest = tail.trim_start_matches(|c: char| c.is_ascii_digit() || c == '-');
    }
    out.push_str(rest);
    out
}

/// Без учёта регистра и только целым словом: соседние символы — не буквы и не цифры, иначе домен `CORP` испортил
/// бы «Corporation». ponytail: имя, вплотную склеенное с буквами («TaskUserivan»), не ловится; ужесточить, если
/// такие строки встретятся (для SID это уже сделано в `redact_sids`).
fn replace_word(text: &str, needle: &str, label: &str) -> String {
    let t: Vec<char> = text.chars().collect();
    let n: Vec<char> = needle.chars().collect();
    let eq = |a: &char, b: &char| a == b || a.to_lowercase().eq(b.to_lowercase());
    let mut out = String::new();
    let mut i = 0;
    while i < t.len() {
        let hit = i + n.len() <= t.len()
            && t[i..i + n.len()].iter().zip(&n).all(|(a, b)| eq(a, b))
            && (i == 0 || !t[i - 1].is_alphanumeric())
            && t.get(i + n.len()).is_none_or(|c| !c.is_alphanumeric());
        if hit {
            out.push_str(label);
            i += n.len();
        } else {
            out.push(t[i]);
            i += 1;
        }
    }
    out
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
            domains: vec!["CORP".into(), "CONTOSO".into()],
            folders: vec![
                (r"D:\Profiles\ivan".into(), "%USERPROFILE%".into()),
                (r"%SystemDrive%\Users\Ivan".into(), "%USERPROFILE%".into()),
                (
                    r"\\fs01\home$\ivan\Documents".into(),
                    r"%USERPROFILE%\Documents".into(),
                ),
                (r"E:\Docs".into(), r"%USERPROFILE%\Documents".into()),
            ],
            ..Identity::default()
        }
    }

    const CASES: &[(&str, &str)] = &[
        // Корни профилей и перенаправленные папки из системы (ProfileList, User Shell Folders)
        (
            r"D:\Profiles\ivan\AppData\Roaming\x.exe",
            r"%USERPROFILE%\AppData\Roaming\x.exe",
        ),
        (
            r"d:\profiles\IVAN.\Desktop\x.lnk",
            r"%USERPROFILE%\Desktop\x.lnk",
        ),
        (
            r"C:\Users\ivan\OneDrive - Contoso\Docs\a.docx",
            r"%USERPROFILE%\OneDrive - <DOMAIN>\Docs\a.docx",
        ),
        (
            r"\\FS01\home$\ivan\Documents\report.docx",
            r"%USERPROFILE%\Documents\report.docx",
        ),
        (
            r"E:\Docs\report.docx",
            r"%USERPROFILE%\Documents\report.docx",
        ),
        // SID и имена внутри сегмента
        (
            r"C:\Windows\System32\Tasks\GoogleUpdateTaskUserS-1-5-21-1111111111-2222222222-3333333333-1001Core",
            r"C:\Windows\System32\Tasks\GoogleUpdateTaskUser<SID>Core",
        ),
        (
            r"C:\$Recycle.Bin\S-1-12-1-111-222-333-444\x",
            r"C:\$Recycle.Bin\<SID>\x",
        ),
        (r"D:\Ivan_backup\x", r"D:\<USER>_backup\x"),
        (
            r"C:\Program Files\Corporation\x",
            r"C:\Program Files\Corporation\x",
        ),
        // Префикс устройств `\\.\` — тоже NT
        (r"\\.\UNC\host\share\x", r"<COMPUTER>\share\x"),
        (r"\\.\Device\Mup\host\share\x", r"<COMPUTER>\share\x"),
        (r"\\\.\UNC\host\share\x", r"<COMPUTER>\share\x"),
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
            assert!(
                ["ivan", "petr", "contoso", "fs01"]
                    .iter()
                    .all(|n| !l.contains(n)),
                "{raw} → {got}"
            );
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
            assert!(
                ["ivan", "petr", "contoso", "fs01"]
                    .iter()
                    .all(|n| !l.contains(n)),
                "{json}"
            );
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
    fn name_and_publisher_are_redacted() {
        let ev = event(
            "11111111-1111-4111-8111-111111111111".into(),
            "2026-12-20T10:00:00Z".into(),
            EventKind::AutostartAdded,
            Component::Autostart,
            Severity::Medium,
            Some(RawSubject {
                name: "GoogleUpdateTaskUserS-1-5-21-1111111111-2222222222-3333333333-1001Core"
                    .into(),
                publisher: Some("ivan (IVAN-PC.corp.example), Contoso".into()),
                path: None,
            }),
            &id(),
        )
        .unwrap();
        let s = ev.subject().unwrap();
        assert_eq!(s.name(), "GoogleUpdateTaskUser<SID>Core");
        assert_eq!(s.publisher(), Some("<USER> (<COMPUTER>), <DOMAIN>"));
        assert_eq!(
            redact("Microsoft Corporation, Vivan, Ivanov, S-1-5-18", &id()),
            "Microsoft Corporation, Vivan, Ivanov, S-1-5-18"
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
