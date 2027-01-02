//! Ресурс `VERSIONINFO` в формате `.res` (T-0218): `build.rs` подключает файл через `#[path]` и отдаёт результат
//! компоновщику; в крейте модуль есть только ради тестов. Свой генератор вместо `rc.exe` и крейтов: без поиска SDK,
//! без новых зависимостей, в байтах только переданные строки (ни путей сборки, ни имён, ни времени).

fn utf16(s: &str) -> Vec<u8> {
    s.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

fn align(v: &mut Vec<u8>) {
    v.resize(v.len().next_multiple_of(4), 0);
}

/// Поля длин в VERSIONINFO — 16-битные; обрезанная длина дала бы испорченный ресурс, поэтому сборка падает.
fn word(len: usize) -> u16 {
    u16::try_from(len).expect("узел VERSIONINFO длиннее 65535")
}

/// Узел дерева VERSIONINFO: wLength, wValueLength, wType (1 — текст), ключ, значение, дочерние узлы.
fn node(key: &str, text: bool, value: &[u8], children: &[Vec<u8>]) -> Vec<u8> {
    // У текста длина значения — в символах, у двоичных данных — в байтах.
    let value_len = if text { value.len() / 2 } else { value.len() };
    let mut v = [0, word(value_len), u16::from(text)]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect::<Vec<u8>>();
    v.extend(utf16(key));
    align(&mut v);
    v.extend_from_slice(value);
    for child in children {
        align(&mut v);
        v.extend_from_slice(child);
    }
    let len = word(v.len());
    v[..2].copy_from_slice(&len.to_le_bytes());
    v
}

/// Запись `.res`: тип и имя — числовые идентификаторы.
fn record(kind: u16, name: u16, language: u16, data: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    v.extend((data.len() as u32).to_le_bytes());
    v.extend(32u32.to_le_bytes()); // размер заголовка
    for id in [kind, name] {
        v.extend(0xFFFFu16.to_le_bytes());
        v.extend(id.to_le_bytes());
    }
    v.extend(0u32.to_le_bytes()); // DataVersion
    let flags: u16 = if data.is_empty() { 0 } else { 0x30 };
    v.extend(flags.to_le_bytes());
    v.extend(language.to_le_bytes());
    v.extend([0; 8]); // Version, Characteristics
    v.extend_from_slice(data);
    align(&mut v);
    v
}

/// Файл `.res` с VERSIONINFO для exe `name` (без расширения).
pub fn res(version: [u16; 3], name: &str, description: &str) -> Vec<u8> {
    let [major, minor, patch] = version;
    let text = format!("{major}.{minor}.{patch}");
    let ms = (u32::from(major) << 16) | u32::from(minor);
    let ls = u32::from(patch) << 16;
    // VS_FIXEDFILEINFO: подпись, версия структуры, версии файла и продукта, маска флагов, флаги, VOS_NT_WINDOWS32,
    // VFT_APP, подтип и дата — нули.
    let fixed = [
        0xFEEF_04BD,
        0x0001_0000,
        ms,
        ls,
        ms,
        ls,
        0x3F,
        0,
        0x0004_0004,
        1,
        0,
        0,
        0,
    ]
    .iter()
    .flat_map(|d: &u32| d.to_le_bytes())
    .collect::<Vec<u8>>();
    let file_name = format!("{name}.exe");
    let strings = [
        ("FileDescription", description),
        ("FileVersion", &text),
        ("InternalName", name),
        ("OriginalFilename", &file_name),
        ("ProductName", "Guardian AI"),
        ("ProductVersion", &text),
    ]
    .map(|(key, value)| node(key, true, &utf16(value), &[]));
    // 0x0409 / 0x04B0 — английский (США), Юникод: обычный ключ, который читают «Свойства» и PowerShell.
    let info = node(
        "VS_VERSION_INFO",
        false,
        &fixed,
        &[
            node(
                "StringFileInfo",
                true,
                &[],
                &[node("040904B0", true, &[], &strings)],
            ),
            node(
                "VarFileInfo",
                true,
                &[],
                &[node("Translation", false, &[0x09, 0x04, 0xB0, 0x04], &[])],
            ),
        ],
    );
    // Первая пустая запись — признак 32-битного `.res`; 16 — RT_VERSION.
    [record(0, 0, 0, &[]), record(16, 1, 0x0409, &info)].concat()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn res_layout_is_consistent() {
        let r = res([1, 2, 3], "x", "y");
        let u32_at = |o: usize| u32::from_le_bytes(r[o..o + 4].try_into().unwrap());
        let data = u32_at(32) as usize;
        assert_eq!(r.len(), 64 + data.next_multiple_of(4));
        assert_eq!(usize::from(u16::from_le_bytes([r[64], r[65]])), data);
        assert_eq!(r, res([1, 2, 3], "x", "y"), "без времени и случайности");
    }

    #[test]
    #[should_panic(expected = "длиннее 65535")]
    fn res_rejects_length_over_u16() {
        res([1, 2, 3], "x", &"y".repeat(40_000));
    }
}
