//! Разбор путей Windows — один на всех: обезличивание в агенте (`agent/src/anonymize.rs`) и ключ объекта в движке правил.
//! Только строка: к диску и системе не обращается.

/// Больше не бывает и у длинных путей Windows (32767 UTF-16); защита от раздувания до разбора.
const MAX_INPUT_BYTES: usize = 32 * 1024;

pub enum Root {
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

/// Канонический разбор без обезличивания: корень, хост UNC (отдельно — он не уходит никогда), сегменты.
pub struct Parsed {
    pub root: Root,
    pub host: Option<String>,
    pub segs: Vec<String>,
}

/// `None` — путь не разобран.
pub fn parse(raw: &str, system_drive: char) -> Option<Parsed> {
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

/// Ключ сравнения: без учёта регистра, без потока NTFS (`Users::$INDEX_ALLOCATION` — тот же каталог `Users`) и без
/// точек/пробелов в конце (как сравнивает Win32).
pub fn key(s: &str) -> String {
    let s = s.split(':').next().unwrap_or_default();
    s.trim_end_matches(['.', ' ']).to_lowercase()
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

/// Ключ равенства объектов: разные записи одного пути (`..`, регистр, `/`) дают одну строку. Вход — путь из события, уже
/// обезличенный. Путь, который не разбирается, остаётся сам себе ключом: находка не теряется и ни с чем не склеивается.
/// ponytail: системный диск здесь неизвестен, метки (`%USERPROFILE%`) раскрываются на `C:`. Склеить разные файлы это может
/// только при `..` выше метки, а такой путь служба не выдаёт; понадобится — передавать диск из отчёта.
pub fn object_key(path: &str) -> String {
    known_key(path).unwrap_or_else(|| path.replace('/', "\\").to_lowercase())
}

fn known_key(path: &str) -> Option<String> {
    let raw = path.replace('/', "\\");
    // Метка хоста UNC: `..` не должен выводить за общий ресурс.
    let unc = raw.to_lowercase().starts_with(r"<computer>\");
    let p = parse(&if unc { format!(r"\\{raw}") } else { raw }, 'C')?;
    let root = match p.root {
        Root::Drive(d) => format!("{d}:\\"),
        // Текущая папка диска неизвестна: куда ведёт `..`, не определить.
        Root::DriveRelative(_) if path.contains("..") => return None,
        Root::DriveRelative(d) => format!("{d}:"),
        Root::Rooted => "\\".into(),
        Root::Device(v) => format!("\\{v}\\"),
        Root::Unc => format!(r"\\{}\", p.host?),
        Root::Relative => String::new(),
    };
    // В отличие от [`key`], именованный поток остаётся: `a.exe:b` — другое содержимое, чем `a.exe`.
    let segs: Vec<&str> = p
        .segs
        .iter()
        .map(|s| match s.split("::").next().unwrap_or_default() {
            ".." => "..",
            s => s.trim_end_matches(['.', ' ']),
        })
        .collect();
    Some((root + &segs.join("\\")).to_lowercase())
}

#[cfg(test)]
mod tests {
    use super::object_key;

    #[test]
    fn object_key_is_canonical() {
        for (path, want) in [
            (r"C:\a\..\B.exe", r"c:\b.exe"),
            (r"C:/a/./b.exe", r"c:\a\b.exe"),
            (r"C:\..\..\b.exe", r"c:\b.exe"),
            (r"\\?\C:\b.exe", r"c:\b.exe"),
            (r"C:\b.exe. ", r"c:\b.exe"),
            (r"C:\b.exe::$DATA", r"c:\b.exe"),
            (r"C:\b.exe:Ads", r"c:\b.exe:ads"),
            (r"..\..\b.exe", r"..\..\b.exe"),
            (r"%SystemRoot%\b.exe", r"c:\windows\b.exe"),
            (r"%USERPROFILE%\..\Public\b.exe", r"c:\users\public\b.exe"),
            (r"%PUBLIC%\b.exe", r"c:\users\public\b.exe"),
            (r"<COMPUTER>\s\..\..\b.exe", r"\\<computer>\s\b.exe"),
            (
                r"\Device\HarddiskVolume3\B.exe",
                r"\device\harddiskvolume3\b.exe",
            ),
        ] {
            assert_eq!(object_key(path), want, "{path}");
        }
    }

    /// Неразобранный путь остаётся собой, без сбоя и без совпадения с разобранным.
    #[test]
    fn unparsed_path_is_its_own_key() {
        for (path, want) in [
            (r"%FOO%/B.exe", r"%foo%\b.exe"),
            (r"\\?\C:\a\..\b.exe", r"\\?\c:\a\..\b.exe"),
            (r"C:..\b.exe", r"c:..\b.exe"),
            (r"\Device\Other\b.exe", r"\device\other\b.exe"),
            ("<UNPARSED>", "<unparsed>"),
            (r"<COMPUTER>\", r"\\<computer>\"),
            ("", ""),
        ] {
            assert_eq!(object_key(path), want, "{path}");
        }
    }
}
