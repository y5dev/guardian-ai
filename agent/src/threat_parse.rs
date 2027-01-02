//! Процесс разбора файлов CISA KEV и NVD (T-0155): `guardian-agent parse-threat-data kev|nvd`, файл — на stdin, набор
//! записей (`guardian_rules_engine::threat_set`) — на stdout. Распаковка gzip и разбор JSON чужого файла идут только
//! здесь; служба запускает этот процесс без прав, сети и доступа к файлам (`threat_sandbox`) и не верит его выводу.
//! Итог — код выхода: 0 — набор полный, 1 — файл не разобран, 2 — неверный аргумент. Текста ошибок нет.

use flate2::read::GzDecoder;
use guardian_rules_engine::threat_set::{finish, write, End, Kind};
use sha2::{Digest, Sha256};
use std::io::{self, BufReader, BufWriter, Read, Write};

pub const ARG: &str = "parse-threat-data";
/// Предел распакованного файла: защита от «бомбы». Самый большой фид на 2027-01-01 (2026 год) — 722 МБ.
pub const MAX_JSON: u64 = 4 * 1024 * 1024 * 1024;

pub fn kind_arg(k: Kind) -> &'static str {
    match k {
        Kind::Kev => "kev",
        Kind::Nvd => "nvd",
    }
}

/// Считает SHA-256 всего, что через него прочитано.
struct Hashing<R>(R, Sha256);

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = self.0.read(buf)?;
        self.1.update(&buf[..n]);
        Ok(n)
    }
}

/// Разбор одного файла: NVD — gzip, KEV — JSON как есть. SHA-256 — распакованного JSON (его и называет `.meta`).
pub fn parse(kind: Kind, input: impl Read, out: impl Write) -> Result<(), String> {
    fn go(kind: Kind, json: impl Read, out: impl Write) -> Result<(), String> {
        let mut out = BufWriter::new(out);
        let mut json =
            BufReader::with_capacity(1 << 16, Hashing(json.take(MAX_JSON), Sha256::new()));
        let (timestamp, records) = write(kind, &mut json, &mut out)?;
        let hash = std::mem::replace(&mut json.get_mut().1, Sha256::new());
        let sha256 = hash.finalize().iter().map(|b| format!("{b:02x}")).collect();
        finish(
            &mut out,
            End {
                timestamp,
                sha256,
                records,
            },
        )
    }
    match kind {
        Kind::Kev => go(kind, input, out),
        Kind::Nvd => go(kind, GzDecoder::new(input), out),
    }
}

/// Точка входа процесса; возвращает код выхода.
pub fn main() -> i32 {
    let args: Vec<_> = std::env::args().skip(2).collect();
    #[cfg(all(windows, debug_assertions))]
    if args == ["probe"] {
        for c in crate::threat_sandbox::probe() {
            println!("{c}");
        }
        return 0;
    }
    let Some(kind) = [Kind::Kev, Kind::Nvd]
        .into_iter()
        .find(|k| args == [kind_arg(*k)])
    else {
        return 2;
    };
    i32::from(parse(kind, io::stdin().lock(), io::stdout().lock()).is_err())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use guardian_rules_engine::threat_set::read;

    pub fn gz(json: &[u8]) -> Vec<u8> {
        let mut e = GzEncoder::new(Vec::new(), Compression::fast());
        e.write_all(json).unwrap();
        e.finish().unwrap()
    }

    pub fn hex(data: &[u8]) -> String {
        let h = Sha256::digest(data);
        h.iter().map(|b| format!("{b:02x}")).collect()
    }

    const NVD: &[u8] = br#"{"timestamp":"2027-01-01T03:00:00.1","vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}   "#;

    #[test]
    fn nvd_is_unpacked_and_hash_covers_the_whole_json() {
        let mut out = Vec::new();
        parse(Kind::Nvd, &gz(NVD)[..], &mut out).unwrap();
        let end = read(&out[..]).unwrap();
        assert_eq!((end.records, end.sha256), (1, hex(NVD)));
    }

    #[test]
    fn truncated_or_damaged_archive_is_an_error() {
        let good = gz(NVD);
        let mut flipped = good.clone();
        let crc = flipped.len() - 6;
        flipped[crc] ^= 1;
        for bad in [
            &good[..good.len() - 9],
            &good[..good.len() - 1],
            &flipped,
            NVD,
            b"",
        ] {
            assert!(parse(Kind::Nvd, bad, Vec::new()).is_err());
        }
    }
}
