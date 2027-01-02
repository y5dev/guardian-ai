//! Данные об уязвимостях (CISA KEV и NVD): загрузка службой по расписанию и хранение (T-0155, docs/THREAT_SOURCES.md).
// data-inventory: DI-026 (docs/DATA_INVENTORY.md)
//!
//! - **Согласие.** Пока в каталоге нет файла [`CONSENT`], нет ни одного запроса; он проверяется перед каждым запросом и
//!   на каждой части ответа. Файл создаёт и удаляет только помощник с правами администратора (`actions.rs`). Без
//!   согласия удаляются и загруженные данные.
//! - **Адреса** — только [`Source`], строки в коде. Запрос — `GET` без параметров и своих заголовков
//!   (`winhttp::WinHttp::get`): список программ с устройства не уходит, сравнение — здесь.
//! - **Разбор** — в отдельном процессе без прав и сети (`threat_sandbox`); его вывод проверяет `threat_set::read`.
//! - **Замена целиком.** Файл набора назван своим SHA-256 и появляется переименованием; действуют только файлы,
//!   названные в [`INDEX`], а он заменяется одной операцией. Любой сбой — действует прежний индекс. Уже скачанные до
//!   сбоя файлы при повторе заново не качаются.
//! - **NVD: основа и изменения.** Годовые файлы скачиваются один раз; дальше каждый `modified` (изменения за 8 дней)
//!   добавляется к накопленным (`threat_set::merge`) — так советует NVD. Годовые файлы проверяются заново, только если
//!   после последнего применённого `modified` прошло больше [`GAP`] или набор на диске повреждён; тогда накопленное
//!   начинается с нового `modified`.
//! - **Свежесть.** KEV и `modified` — по дате внутри файла; годовые файлы — по дате последнего применённого `modified`.
//! - **Лимитное подключение.** Годовые файлы не запрашиваются; KEV и `modified` — около 5 МБ в сутки — загружаются.

use crate::clock;
use crate::cloud_client::NetError;
use crate::log::{open_checked, open_shared, SHARE_ALL};
use guardian_rules_engine::threat_set::{self, is_sha256, Kind, Wanted};
use guardian_rules_engine::vulns::{Feed, FUTURE_SLACK_SECS};
use guardian_shared_types::InstalledProgram;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::Path;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

pub const CONSENT: &str = "consent";
/// Содержимое файла согласия: посторонний пустой файл согласием не считается.
pub const CONSENT_TEXT: &str = "guardian threat data consent 1\n";
const INDEX: &str = "index.json";
const DOWNLOAD_TMP: &str = "download.tmp";
const PARSED_TMP: &str = "parsed.tmp";
const INDEX_TMP: &str = "index.tmp";

const NVD_HOST: &str = "nvd.nist.gov";
const KEV_HOST: &str = "www.cisa.gov";
const KEV_PATH: &str = "/sites/default/files/feeds/known_exploited_vulnerabilities.json";
/// Первый годовой файл NVD (в нём же — CVE более ранних лет).
const FIRST_YEAR: u16 = 2002;

const DAY: u64 = 86_400;
/// Наибольший перерыв между применёнными `modified`. Файл охватывает 8 дней; сутки — запас.
const GAP: u64 = 7 * DAY;
const RETRY: Duration = Duration::from_secs(3600);
const TICK: Duration = Duration::from_secs(60);

const MAX_META: u64 = 4096;
const MAX_KEV: u64 = 32 * 1024 * 1024;
const MAX_GZ: u64 = 256 * 1024 * 1024;
const MAX_INDEX: u64 = 64 * 1024;
/// Предел загрузки одного файла (самый большой на 2027-01-01 — 60 МБ).
const FILE_TIME: Duration = Duration::from_secs(3600);

/// Что можно запросить. Других адресов у загрузки нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Source {
    Kev,
    Modified,
    Year(u16),
}

impl Source {
    fn name(self) -> String {
        match self {
            Self::Kev => "kev".into(),
            Self::Modified => "modified".into(),
            Self::Year(y) => y.to_string(),
        }
    }

    fn host(self) -> &'static str {
        match self {
            Self::Kev => KEV_HOST,
            _ => NVD_HOST,
        }
    }

    fn data_path(self) -> String {
        match self {
            Self::Kev => KEV_PATH.into(),
            _ => format!("/feeds/json/cve/2.0/nvdcve-2.0-{}.json.gz", self.name()),
        }
    }

    /// `.meta` есть только у NVD: у CISA контрольной суммы для файла нет.
    fn meta_path(self) -> Option<String> {
        (self != Self::Kev).then(|| format!("/feeds/json/cve/2.0/nvdcve-2.0-{}.meta", self.name()))
    }

    fn kind(self) -> Kind {
        match self {
            Self::Kev => Kind::Kev,
            _ => Kind::Nvd,
        }
    }

    fn limit(self) -> u64 {
        match self {
            Self::Kev => MAX_KEV,
            _ => MAX_GZ,
        }
    }
}

type Chunk<'a> = &'a mut dyn FnMut(&[u8]) -> Result<(), NetError>;

/// `GET https://host/path`; тело ответа 200 — частями в `sink`. В службе — [`web`], в тестах — подделка.
pub type Get<'a> = dyn Fn(&str, &str, u64, Chunk) -> Result<u16, NetError> + Sync + 'a;
/// Процесс разбора: вид, скачанный файл, «продолжать?», куда писать набор. В службе — `threat_sandbox::parse`.
pub type Parse<'a> = dyn Fn(
        Kind,
        &File,
        &(dyn Fn() -> bool + Sync),
        &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()>
    + Sync
    + 'a;

/// Рабочая загрузка: тот же клиент WinHTTP, что и для облака (T-0146).
#[cfg(windows)]
pub fn web(host: &str, path: &str, limit: u64, sink: Chunk) -> Result<u16, NetError> {
    let ep = crate::cloud_client::Endpoint::parse(&format!("https://{host}"));
    let client = ep.as_ref().and_then(crate::winhttp::WinHttp::new);
    client.ok_or(NetError::Network)?.get(path, limit, sink)
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
#[serde(deny_unknown_fields)]
struct Entry {
    /// Имя набора: SHA-256 исходного файла, а у накопленных изменений — [`chain`].
    sha256: String,
    /// Дата содержимого, секунды Unix: более старый файл на место нового не ставится.
    content: u64,
    /// Когда источник отдал или подтвердил этот файл, секунды Unix.
    confirmed: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
struct Index {
    files: BTreeMap<String, Entry>,
}

/// `%ProgramData%\GuardianAI\threats` по известной папке Windows, как у помощника и `cloud_auth`, а не по переменной
/// окружения. Создаёт установщик с тем же ACL, что у отчётов. `None` — папку узнать не удалось: согласия и загрузки нет.
#[cfg(windows)]
pub fn default_dir() -> Option<std::path::PathBuf> {
    Some(crate::cloud_auth::store::CredentialStore::default_dir()?.join("threats"))
}

fn is_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
}

/// Общий доступ — полный: чтение службы не мешает помощнику удалить согласие, а ей самой — убрать старые наборы.
pub(crate) fn open(path: &Path) -> Option<File> {
    open_shared(path, false, SHARE_ALL)
}

fn small(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let f = open(path)?;
    f.take(limit + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= limit).then_some(out)
}

/// Дано ли согласие: файл на месте, обычный и с ожидаемым содержимым. Любое сомнение — «нет».
pub fn consented(dir: &Path) -> bool {
    is_dir(dir) && small(&dir.join(CONSENT), 256).is_some_and(|t| t == CONSENT_TEXT.as_bytes())
}

fn set_name(name: &str, sha256: &str) -> String {
    format!("{name}-{sha256}.jsonl")
}

fn is_name(name: &str) -> bool {
    matches!(name, "kev" | "modified")
        || name.len() == 4 && name.bytes().all(|b| b.is_ascii_digit())
}

/// Файл данных загрузки: набор, индекс или временный (но не согласие). Чужие файлы не трогаем.
fn is_ours(file: &str) -> bool {
    let set = file
        .strip_suffix(".jsonl")
        .and_then(|n| n.split_once('-'))
        .is_some_and(|(n, sha)| is_name(n) && is_sha256(sha));
    set || [INDEX, DOWNLOAD_TMP, PARSED_TMP, INDEX_TMP].contains(&file)
}

fn index(dir: &Path) -> Index {
    let read = || {
        let i: Index = serde_json::from_slice(&small(&dir.join(INDEX), MAX_INDEX)?).ok()?;
        let ok = |(n, e): (&String, &Entry)| is_name(n) && is_sha256(&e.sha256);
        i.files.iter().all(ok).then_some(i)
    };
    read().unwrap_or_default()
}

/// Имя накопленных изменений: прежний набор + новый `modified`. Одно имя — всегда одно содержимое, поэтому набор,
/// оставшийся от прерванной попытки, нельзя принять за другой.
fn chain(old: &str, new: &str) -> String {
    let hash = Sha256::digest(format!("{old}+{new}"));
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

/// Чтение набора проверкой и его замена не пересекаются.
static SETS: Mutex<()> = Mutex::new(());

/// Удаляет файлы загрузки с именем на `prefix`, кроме названных в `keep`.
fn remove_except(dir: &Path, keep: &Index, prefix: &str) -> io::Result<()> {
    let keep: Vec<_> = keep
        .files
        .iter()
        .map(|(n, e)| set_name(n, &e.sha256))
        .collect();
    for e in fs::read_dir(dir)? {
        let e = e?;
        let name = e.file_name();
        let Some(name) = name
            .to_str()
            .filter(|n| is_ours(n) && n.starts_with(prefix))
        else {
            continue;
        };
        let current = name == INDEX && !keep.is_empty() || keep.iter().any(|k| k == name);
        if !current {
            fs::remove_file(e.path())?;
        }
    }
    Ok(())
}

/// Снимки для проверки: KEV и файлы NVD, отобранные по установленным программам. `None` — согласия нет. Файл не
/// читается или не прошёл проверку — источника нет целиком (в отчёте — «недоступен»), а не «уязвимостей нет».
pub fn load(dir: &Path, programs: &[InstalledProgram]) -> Option<(Option<Feed>, Vec<Feed>)> {
    let _sets = SETS.lock().unwrap_or_else(PoisonError::into_inner);
    if !consented(dir) {
        return None;
    }
    let index = index(dir);
    let wanted = Wanted::new(programs);
    let modified = index.files.get("modified").map_or(0, |e| e.content);
    let read = |(name, e): (&String, &Entry)| {
        let f = open(&dir.join(set_name(name, &e.sha256)))?;
        let confirmed = clock::utc(modified);
        let yearly = !matches!(name.as_str(), "kev" | "modified");
        // Запись, исправленная в годовом файле новее `modified`, отменяет его запись, даже если сама не подходит.
        let keep_ids = !yearly || e.content > modified;
        let confirmed = yearly.then_some(confirmed.as_str());
        threat_set::load(BufReader::new(f), &wanted, confirmed, keep_ids).ok()
    };
    let (kev, nvd): (Vec<_>, Vec<_>) = index.files.iter().partition(|(n, _)| *n == "kev");
    let nvd: Option<Vec<Feed>> = nvd.into_iter().map(read).collect();
    Some((kev.into_iter().find_map(read), nvd.unwrap_or_default()))
}

/// Почему загрузка не удалась; в журнал идёт только [`Fail::line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// Согласие отозвано или служба останавливается.
    Stopped,
    Network,
    /// Ответ не 200.
    Status,
    /// `.meta` без SHA-256 или размера, они не сошлись, файл не разобран или старше имеющегося.
    Data,
    Disk,
    /// Нужны годовые файлы, а подключение лимитное.
    Metered,
}

impl Fail {
    fn line(self) -> &'static str {
        match self {
            Self::Stopped => "threat data: update stopped",
            Self::Network => "threat data: update failed (network), previous data kept",
            Self::Status => "threat data: update failed (server response), previous data kept",
            Self::Data => "threat data: update failed (file rejected), previous data kept",
            Self::Disk => "threat data: update failed (disk), previous data kept",
            Self::Metered => "threat data: metered connection, NVD yearly files postponed",
        }
    }
}

fn disk(_: io::Error) -> Fail {
    Fail::Disk
}

/// Из `.meta`: SHA-256 распакованного файла (`sha256:<HEX>`) и размер `.json.gz` в байтах (`gzSize:<N>`).
struct Meta {
    sha256: String,
    gz_size: u64,
}

impl Meta {
    fn read(meta: &[u8]) -> Option<Self> {
        let text = std::str::from_utf8(meta).ok()?;
        let field = |k: &str| text.lines().find_map(|l| l.strip_prefix(k)).map(str::trim);
        Some(Self {
            sha256: Some(field("sha256:")?.to_ascii_lowercase()).filter(|s| is_sha256(s))?,
            gz_size: field("gzSize:")?.parse().ok()?,
        })
    }
}

fn year(now: u64) -> u16 {
    clock::utc(now)[..4].parse().unwrap_or(FIRST_YEAR)
}

pub struct Updater<'a> {
    pub dir: &'a Path,
    pub get: &'a Get<'a>,
    pub parse: &'a Parse<'a>,
    /// Служба работает (не останавливается).
    pub running: &'a (dyn Fn() -> bool + Sync),
    /// Подключение лимитное. Узнать не удалось — `false` (docs/THREAT_SOURCES.md).
    pub metered: &'a (dyn Fn() -> bool + Sync),
}

impl Updater<'_> {
    fn go(&self) -> bool {
        (self.running)() && consented(self.dir)
    }

    fn tmp(&self, name: &str) -> Result<File, Fail> {
        let p = self.dir.join(name);
        if fs::symlink_metadata(&p).is_ok() {
            fs::remove_file(&p).map_err(disk)?;
        }
        let new = OpenOptions::new().write(true).create_new(true).open(p);
        new.map_err(disk)
    }

    fn fetch(&self, s: Source, path: &str, limit: u64, out: &mut dyn Write) -> Result<u16, Fail> {
        if !self.go() {
            return Err(Fail::Stopped);
        }
        if matches!(s, Source::Year(_)) && (self.metered)() {
            return Err(Fail::Metered);
        }
        let (deadline, mut why) = (Instant::now() + FILE_TIME, Fail::Network);
        let got = (self.get)(s.host(), path, limit, &mut |b| {
            if !self.go() {
                why = Fail::Stopped;
            } else if Instant::now() > deadline {
                why = Fail::Network;
            } else if out.write_all(b).is_err() {
                why = Fail::Disk;
            } else {
                return Ok(());
            }
            Err(NetError::Network)
        });
        got.map_err(|_| why)
    }

    /// Скачивает, разбирает и проверяет один файл; в индекс вносит вызывающий. `expected` — `.meta`, `add_to` —
    /// накопленные изменения, к которым добавить этот `modified`. Временные файлы после отказа не остаются.
    fn download(
        &self,
        s: Source,
        expected: Option<&Meta>,
        add_to: Option<&Entry>,
        now: u64,
    ) -> Result<Entry, Fail> {
        let got = self.receive(s, expected, add_to, now);
        // Здесь все файлы уже закрыты. Не удалился — удалит следующая попытка (`tmp`).
        let _ = fs::remove_file(self.dir.join(DOWNLOAD_TMP));
        let _ = fs::remove_file(self.dir.join(PARSED_TMP));
        got
    }

    fn receive(
        &self,
        s: Source,
        expected: Option<&Meta>,
        add_to: Option<&Entry>,
        now: u64,
    ) -> Result<Entry, Fail> {
        // Версии этого файла от неудачных попыток не копятся: остаётся только действующая.
        remove_except(self.dir, &index(self.dir), &format!("{}-", s.name())).map_err(disk)?;
        let mut raw = BufWriter::new(self.tmp(DOWNLOAD_TMP)?);
        let status = self.fetch(s, &s.data_path(), s.limit(), &mut raw)?;
        raw.flush().map_err(disk)?;
        drop(raw);
        if status != 200 {
            return Err(Fail::Status);
        }
        let input = File::open(self.dir.join(DOWNLOAD_TMP)).map_err(disk)?;
        // SHA-256 считает процесс разбора, а размер служба проверяет сама — до его запуска.
        let size = input.metadata().map_err(disk)?.len();
        if expected.is_some_and(|m| m.gz_size != size) {
            return Err(Fail::Data);
        }
        let mut set = BufWriter::new(self.tmp(PARSED_TMP)?);
        (self.parse)(s.kind(), &input, &|| self.go(), &mut |b| set.write_all(b)).map_err(|_| {
            if self.go() {
                Fail::Data
            } else {
                Fail::Stopped
            }
        })?;
        let set = set.into_inner().map_err(|_| Fail::Disk)?;
        set.sync_all().map_err(disk)?;
        drop((set, input));
        let mut entry = self.entry(&self.dir.join(PARSED_TMP), now)?;
        if expected.is_some_and(|m| m.sha256 != entry.sha256) {
            return Err(Fail::Data);
        }
        let mut ready = PARSED_TMP;
        if let Some(old) = add_to {
            // Между файлами не должно быть дней, которых нет ни в одном (часы компьютера могут отставать).
            if entry.content > old.content + GAP {
                return Err(Fail::Data);
            }
            let open = |n: &str| open(&self.dir.join(n)).map(BufReader::new);
            let new = open(PARSED_TMP).ok_or(Fail::Disk)?;
            let was = open(&set_name(&s.name(), &old.sha256)).ok_or(Fail::Disk)?;
            // Скачанный файл уже разобран — его место занимает результат.
            ready = DOWNLOAD_TMP;
            let mut out = BufWriter::new(self.tmp(ready)?);
            threat_set::merge(new, was, &mut out).map_err(|_| Fail::Data)?;
            let out = out.into_inner().map_err(|_| Fail::Disk)?;
            out.sync_all().map_err(disk)?;
            drop(out);
            // Файл закрыт (иначе `entry` его не откроет) и проверяется, как файл источника: схема, число записей.
            let merged = self.entry(&self.dir.join(ready), now)?;
            entry.sha256 = chain(&old.sha256, &merged.sha256);
        }
        let to = self.dir.join(set_name(&s.name(), &entry.sha256));
        fs::rename(self.dir.join(ready), to).map_err(disk)?;
        Ok(entry)
    }

    /// Проверка набора целиком (схема `threat_set`).
    fn entry(&self, set: &Path, now: u64) -> Result<Entry, Fail> {
        let f = open_checked(set, false).ok_or(Fail::Disk)?;
        let end = threat_set::read(BufReader::new(f)).map_err(|_| Fail::Data)?;
        if end.records == 0 {
            return Err(Fail::Data);
        }
        // Такой набор проверка не использует (`vulns`), а как «новый» он вытеснил бы рабочий.
        let content = threat_set::content_secs(&end);
        if content > now + FUTURE_SLACK_SECS {
            return Err(Fail::Data);
        }
        Ok(Entry {
            content,
            sha256: end.sha256,
            confirmed: now,
        })
    }

    /// Текущая версия файла у источника: прежняя (SHA-256 из `.meta` не изменился) или скачанная. `None` — файла ещё
    /// нет (404 у года, который только начался). `add` — добавить `modified` к накопленным изменениям `old`.
    fn current(
        &self,
        s: Source,
        old: Option<&Entry>,
        add: bool,
        now: u64,
    ) -> Result<Option<Entry>, Fail> {
        let add_to = old.filter(|_| add && s == Source::Modified);
        let (mut expected, mut have) = (None, None);
        if let Some(path) = s.meta_path() {
            let mut meta = Vec::new();
            match self.fetch(s, &path, MAX_META, &mut meta)? {
                200 => {}
                404 if s == Source::Year(year(now)) => return Ok(None),
                _ => return Err(Fail::Status),
            }
            let meta = Meta::read(&meta).ok_or(Fail::Data)?;
            // Файл с этим SHA-256 уже есть: действующий или скачанный до сбоя прошлой попытки. В конце набора —
            // SHA-256 исходного файла, у накопленных изменений — последнего `modified`.
            let found = |name: String| {
                let e = self.entry(&self.dir.join(set_name(&s.name(), &name)), now);
                let e = e.ok().filter(|e| e.sha256 == meta.sha256)?;
                Some(Entry { sha256: name, ..e })
            };
            have = match add_to {
                Some(o) => {
                    found(o.sha256.clone()).or_else(|| found(chain(&o.sha256, &meta.sha256)))
                }
                None => found(meta.sha256.clone()),
            };
            expected = Some(meta);
        }
        let new = match have {
            Some(e) => e,
            None => self.download(s, expected.as_ref(), add_to, now)?,
        };
        // Дата «из будущего» в списке — не точка отсчёта: иначе настоящий файл не приняли бы до этой даты.
        if old.is_some_and(|o| new.content < o.content && o.content <= now + FUTURE_SLACK_SECS) {
            return Err(Fail::Data);
        }
        Ok(Some(new))
    }

    /// Заменяет действующий набор на `next` одной операцией и убирает ненужные файлы.
    fn commit(&self, next: &Index) -> Result<(), Fail> {
        let got = self.write_index(next);
        if got.is_err() {
            let _ = fs::remove_file(self.dir.join(INDEX_TMP));
        }
        got
    }

    fn write_index(&self, next: &Index) -> Result<(), Fail> {
        let mut f = self.tmp(INDEX_TMP)?;
        let json = serde_json::to_vec(next).map_err(|_| Fail::Disk)?;
        f.write_all(&json)
            .and_then(|()| f.sync_all())
            .map_err(disk)?;
        drop(f);
        let _sets = SETS.lock().unwrap_or_else(PoisonError::into_inner);
        fs::rename(self.dir.join(INDEX_TMP), self.dir.join(INDEX)).map_err(disk)
    }

    /// Можно ли продолжить накопление: основа и изменения есть, целы, и перерыв не больше [`GAP`]. Дата «из будущего» —
    /// не точка отсчёта.
    fn continues(&self, index: &Index, now: u64) -> bool {
        let Some(modified) = index.files.get("modified") else {
            return false;
        };
        let recent = modified.content <= now + FUTURE_SLACK_SECS
            && now.saturating_sub(modified.content) <= GAP;
        let mut nvd = index.files.iter().filter(|(n, _)| *n != "kev");
        recent
            && nvd.clone().any(|(n, _)| n != "modified")
            // Наборы читаются раз в сутки: повреждённый иначе остался бы на диске навсегда.
            && nvd.all(|(n, e)| {
                let set = self.entry(&self.dir.join(set_name(n, &e.sha256)), now);
                set.is_ok_and(|s| n == "modified" || s.sha256 == e.sha256)
            })
    }

    /// Один проход: что пора — проверить и заменить. KEV и NVD независимы: сбой одного не мешает другому. `Ok(false)` —
    /// обновлять рано.
    pub fn pass(&self, now: u64) -> Result<bool, Fail> {
        let mut index = index(self.dir);
        // KEV и `modified` — раз в сутки. Время ушло назад — тоже пора.
        let due = |n: &str| {
            let fresh = |e: &Entry| e.confirmed <= now && now - e.confirmed < DAY;
            !index.files.get(n).is_some_and(fresh)
        };
        let (kev, nvd) = (due("kev"), due("modified"));
        let kev_done = if kev {
            self.replace(&mut index, &[Source::Kev], false, now)
        } else {
            Ok(())
        };
        if kev_done == Err(Fail::Stopped) {
            return Err(Fail::Stopped);
        }
        if nvd {
            let add = self.continues(&index, now);
            let mut sources = vec![];
            if !add {
                sources.extend((FIRST_YEAR..=year(now)).map(Source::Year));
            }
            // Последним: записи, изменённые за время загрузки годовых файлов, уже в нём.
            sources.push(Source::Modified);
            match self.replace(&mut index, &sources, add, now) {
                // Это не сбой, и он не должен скрыть сбой KEV.
                Err(Fail::Metered) => return Err(kev_done.err().unwrap_or(Fail::Metered)),
                r => r?,
            }
        }
        if kev || nvd {
            let _sets = SETS.lock().unwrap_or_else(PoisonError::into_inner);
            remove_except(self.dir, &index, "").map_err(disk)?;
        }
        kev_done?;
        Ok(kev || nvd)
    }

    fn replace(
        &self,
        index: &mut Index,
        sources: &[Source],
        add: bool,
        now: u64,
    ) -> Result<(), Fail> {
        let mut next = index.clone();
        for &s in sources {
            let name = s.name();
            match self.current(s, index.files.get(&name), add, now)? {
                Some(e) => next.files.insert(name, e),
                None => next.files.remove(&name),
            };
        }
        self.commit(&next)?;
        *index = next;
        Ok(())
    }
}

/// `E_NOINTERFACE`: в серверных Windows `INetworkCostManager` нет (документация Microsoft: «None supported»).
#[cfg(windows)]
pub const NO_COST_MANAGER: i32 = 0x8000_4002_u32 as i32;

/// Сколько ждать ответа Windows о типе подключения.
#[cfg(windows)]
const COST_TIME: Duration = Duration::from_secs(10);

/// `HRESULT_FROM_WIN32(ERROR_TIMEOUT)`: Windows не ответила о типе подключения за отведённое время.
#[cfg(any(windows, test))]
const COST_TIMED_OUT: i32 = 0x8007_05B4_u32 as i32;

/// Лимитное ли подключение для загрузки: нет ответа вовремя — да, другая ошибка — нет. В журнал — по одной строке на
/// каждый вид отказа: спрашиваем перед каждым запросом годового файла.
#[cfg(any(windows, test))]
fn or_default(
    answer: Result<bool, i32>,
    told: &[std::sync::atomic::AtomicBool; 2],
    log: impl Fn(&'static str, Option<i32>),
) -> bool {
    answer.unwrap_or_else(|code| {
        let slow = code == COST_TIMED_OUT;
        if !told[usize::from(slow)].swap(true, std::sync::atomic::Ordering::SeqCst) {
            if slow {
                log(
                    "threat data: connection cost query timed out, treated as metered",
                    None,
                );
            } else {
                log(
                    "threat data: connection cost unknown, treated as unmetered",
                    Some(code),
                );
            }
        }
        slow
    })
}

/// Вопрос «лимитное ли подключение» в отдельном потоке: зависший вызов COM не держит загрузку. Ответа нет за `limit` —
/// [`COST_TIMED_OUT`]. Зависший поток не убить, поэтому, пока он жив (`busy`), новый не запускается и ответ тот же.
/// Паника в `f` освобождает `busy`, а ответ на этот раз — «лимитное».
#[cfg(any(windows, test))]
fn ask(
    busy: &'static std::sync::atomic::AtomicBool,
    limit: Duration,
    f: impl FnOnce() -> Result<bool, i32> + Send + 'static,
) -> Result<bool, i32> {
    use std::sync::{atomic::Ordering::SeqCst, mpsc};
    if busy.swap(true, SeqCst) {
        return Err(COST_TIMED_OUT);
    }
    // Освобождает и при панике, и если поток не запустился (замыкание уничтожается).
    struct Free(&'static std::sync::atomic::AtomicBool);
    impl Drop for Free {
        fn drop(&mut self) {
            self.0.store(false, SeqCst);
        }
    }
    let (free, (tx, rx)) = (Free(busy), mpsc::sync_channel(1));
    let _ = std::thread::Builder::new().spawn(move || {
        let free = free;
        let answer = f();
        // До ответа: следующий вопрос не должен застать этот поток «зависшим».
        drop(free);
        let _ = tx.send(answer);
    });
    match rx.recv_timeout(limit) {
        Ok(answer) => answer,
        Err(mpsc::RecvTimeoutError::Timeout) => Err(COST_TIMED_OUT),
        Err(mpsc::RecvTimeoutError::Disconnected) => Ok(true),
    }
}

#[cfg(windows)]
fn metered() -> Result<bool, i32> {
    static BUSY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    ask(&BUSY, COST_TIME, connection_cost)
}

/// Лимитное ли подключение к интернету сейчас (`INetworkCostManager`, только чтение). Windows ещё определяет это
/// (`E_PENDING`) — считаем лимитным: годовые файлы подождут следующей попытки. Другая ошибка — код HRESULT.
#[cfg(windows)]
fn connection_cost() -> Result<bool, i32> {
    use windows::Win32::Networking::NetworkListManager::{
        INetworkCostManager, NetworkListManager, NLM_CONNECTION_COST_FIXED,
        NLM_CONNECTION_COST_OVERDATALIMIT, NLM_CONNECTION_COST_ROAMING,
        NLM_CONNECTION_COST_VARIABLE,
    };
    use windows::Win32::System::Com::{
        CoCreateInstance, CLSCTX_INPROC_SERVER, CLSCTX_LOCAL_SERVER,
    };
    const PENDING: i32 = 0x8000_000A_u32 as i32;
    crate::com::init().map_err(|_| -1)?;
    let mut cost = 0u32;
    // SAFETY: COM уже инициализирован (MTA, `com::init`); `cost` живёт весь вызов, адрес назначения не задан.
    let got = unsafe {
        CoCreateInstance(
            &NetworkListManager,
            None,
            CLSCTX_INPROC_SERVER | CLSCTX_LOCAL_SERVER,
        )
        .and_then(|m: INetworkCostManager| m.GetCost(&mut cost, std::ptr::null()))
    };
    match got.map_err(|e| e.code().0) {
        Err(PENDING) => return Ok(true),
        r => r?,
    }
    let limited = [
        NLM_CONNECTION_COST_FIXED,
        NLM_CONNECTION_COST_VARIABLE,
        NLM_CONNECTION_COST_OVERDATALIMIT,
        NLM_CONNECTION_COST_ROAMING,
    ];
    Ok(limited.iter().any(|f| cost & f.0 as u32 != 0))
}

/// Без согласия данных нет: отозвали — удаляются.
pub fn purge(dir: &Path) -> io::Result<()> {
    if !is_dir(dir) || consented(dir) {
        return Ok(());
    }
    let _sets = SETS.lock().unwrap_or_else(PoisonError::into_inner);
    remove_except(dir, &Index::default(), "")
}

/// Работает ли процесс разбора под учётной записью этого процесса: встроенный образец, без сети и без файлов. Не
/// работает — загрузки нет.
#[cfg(windows)]
pub fn check_parser(exe: &Path) -> io::Result<()> {
    let (input, mut sample) = io::pipe()?;
    sample.write_all(SAMPLE)?; // меньше буфера канала
    drop(sample);
    let input = File::from(std::os::windows::io::OwnedHandle::from(input));
    let mut out = Vec::new();
    crate::threat_sandbox::parse(exe, Kind::Kev, &input, &|| true, &mut |b| {
        out.extend_from_slice(b);
        Ok(())
    })?;
    match threat_set::read(&out[..]) {
        Ok(e) if e.records == 1 => Ok(()),
        _ => Err(io::Error::other("образец разобран неверно")),
    }
}

/// Поток загрузки. `drop` — остановка: идущая загрузка обрывается на ближайшей части ответа, процесс разбора
/// завершается. Поток не ждём: запрос ограничен по времени, а с концом службы закрывается и задание разбора.
#[cfg(windows)]
pub struct Updates {
    stopped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _wake: std::sync::mpsc::Sender<()>,
}

#[cfg(windows)]
impl Drop for Updates {
    fn drop(&mut self) {
        let order = std::sync::atomic::Ordering::Relaxed;
        self.stopped.store(true, order);
    }
}

/// Запускает поток загрузки службы. Пока согласия нет, он только раз в минуту смотрит на файл согласия.
#[cfg(windows)]
pub fn start(log: crate::log::Log) -> Updates {
    use std::sync::{atomic::AtomicBool, atomic::Ordering, mpsc, Arc};
    let stopped = Arc::new(AtomicBool::new(false));
    let (wake, sleep) = mpsc::channel::<()>();
    let flag = stopped.clone();
    std::thread::spawn(move || {
        let (Ok(exe), Some(dir)) = (std::env::current_exe(), default_dir()) else {
            return log.line("threat data: no executable or data path, nothing is downloaded");
        };
        let ready = || match check_parser(&exe) {
            Ok(()) => {
                log.line("threat data: parser sandbox ok");
                true
            }
            Err(e) => {
                let code = e.raw_os_error().unwrap_or(-1);
                log.line_code(
                    "threat data: parser sandbox failed, nothing is downloaded",
                    code,
                );
                false
            }
        };
        // Флаг в ImagePath (его задаёт только администратор) и только в debug-сборке: проверка песочницы под учётной
        // записью службы без согласия и без сети (`tests/service_lifecycle.rs`).
        let told = <[AtomicBool; 2]>::default();
        let metered = || {
            or_default(metered(), &told, |m, code| match code {
                Some(code) => log.line_code(m, code),
                None => log.line(m),
            })
        };
        #[cfg(debug_assertions)]
        if std::env::args().any(|a| a == "--dev-check-threat-parser") {
            ready();
            metered();
            if !told.iter().any(|t| t.load(Ordering::SeqCst)) {
                log.line("threat data: connection cost readable");
            }
            use crate::threat_sandbox::{run_probe, PROBES};
            match run_probe(&exe) {
                Ok(codes) => PROBES
                    .iter()
                    .zip(codes)
                    .for_each(|(m, c)| log.line_code(m, c)),
                Err(e) => log.line_code(
                    "threat data: parser probe failed",
                    e.raw_os_error().unwrap_or(-1),
                ),
            }
        }
        let parse: &Parse =
            &|kind, input, go, sink| crate::threat_sandbox::parse(&exe, kind, input, go, sink);
        let updater = Updater {
            dir: &dir,
            get: &web,
            parse,
            running: &|| !flag.load(Ordering::Relaxed),
            metered: &metered,
        };
        let wait = |d| sleep.recv_timeout(d) == Err(mpsc::RecvTimeoutError::Timeout);
        run(&updater, ready, wait, |m| log.line(m));
    });
    Updates {
        stopped,
        _wake: wake,
    }
}

#[cfg(windows)]
const SAMPLE: &[u8] = br#"{"dateReleased":"2026-01-01T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2026-0001","vendorProject":"Example","product":"Sample"}]}"#;

/// Цикл службы: раз в минуту смотрит на согласие и расписание. `ready` — работает ли процесс разбора: спрашивается
/// один раз перед первой загрузкой, без него запросов нет. `wait` ждёт до следующего раза; `false` — остановка.
pub fn run(
    u: &Updater,
    ready: impl Fn() -> bool,
    mut wait: impl FnMut(Duration) -> bool,
    log: impl Fn(&'static str),
) {
    let (mut retry, mut fails, mut idle) = (None::<Instant>, 0u32, false);
    let mut checked = false;
    loop {
        if !consented(u.dir) {
            let gone = purge(u.dir).is_ok();
            if !idle {
                log(if gone {
                    "threat data: no consent, nothing is downloaded"
                } else {
                    "threat data: no consent, old data not removed"
                });
            }
            (retry, fails, idle) = (None, 0, true);
        } else if retry.is_none_or(|t| Instant::now() >= t) {
            (retry, idle) = (None, false);
            checked = checked || ready();
            if !checked {
                retry = Some(Instant::now() + pause(fails));
                fails += 1;
            } else {
                match u.pass(clock::now_secs()) {
                    Ok(updated) => {
                        fails = 0;
                        if updated {
                            log("threat data: updated");
                        }
                    }
                    Err(e) => {
                        log(e.line());
                        // Сеть может смениться в любой момент, а проверка почти ничего не стоит: раз в час.
                        fails = if e == Fail::Metered { 0 } else { fails };
                        retry = (e != Fail::Stopped).then(|| Instant::now() + pause(fails));
                        fails += 1;
                    }
                }
            }
        }
        if !wait(TICK) {
            return;
        }
    }
}

/// Пауза после сбоя: час, дальше вдвое дольше, но не больше суток — файл, который раз за разом отвергается, не
/// качается каждый час.
fn pause(fails: u32) -> Duration {
    (RETRY * 2u32.pow(fails.min(5))).min(Duration::from_secs(DAY))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::threat_parse::tests::{gz, hex};
    use guardian_rules_engine::vulns;
    use guardian_shared_types::{ProgramSource, ThreatSourceState};
    use std::cell::Cell;
    use std::collections::HashMap;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// 2003-06-10: годовых файлов два — 2002 и 2003.
    const NOW: u64 = 1_055_203_200;

    fn tmp(name: &str) -> PathBuf {
        let d =
            std::env::temp_dir().join(format!("guardian-threats-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn agree(dir: &Path) {
        fs::write(dir.join(CONSENT), CONSENT_TEXT).unwrap();
    }

    fn nvd(ts: u64, cve: &str, before: &str) -> Vec<u8> {
        nvd_list(ts, &[(cve, Some(before))])
    }

    /// Файл NVD: (CVE, «уязвимо до версии»); `None` — CVE отклонена.
    fn nvd_list(ts: u64, items: &[(&str, Option<&str>)]) -> Vec<u8> {
        let items: Vec<_> = items
            .iter()
            .map(|(cve, before)| match before {
                Some(before) => format!(
                    r#"{{"cve":{{"id":"{cve}","vulnStatus":"Analyzed","configurations":[{{"nodes":[{{"operator":"OR","cpeMatch":[{{"vulnerable":true,"criteria":"cpe:2.3:a:example:editor:*:*:*:*:*:*:*:*","versionEndExcluding":"{before}"}}]}}]}}]}}}}"#
                ),
                None => format!(r#"{{"cve":{{"id":"{cve}","vulnStatus":"Rejected"}}}}"#),
            })
            .collect();
        let ts = clock::utc(ts);
        let ts = ts.trim_end_matches('Z');
        format!(
            r#"{{"timestamp":"{ts}","vulnerabilities":[{}]}}"#,
            items.join(",")
        )
        .into_bytes()
    }

    /// Поддельный источник: путь → (код, тело). Журнал — все запросы.
    #[derive(Default)]
    struct Site {
        files: Mutex<HashMap<String, (u16, Vec<u8>)>>,
        asked: Mutex<Vec<String>>,
    }

    impl Site {
        fn put(&self, s: Source, json: &[u8]) {
            let mut f = self.files.lock().unwrap();
            if let Some(meta) = s.meta_path() {
                let text = format!(
                    "lastModifiedDate:x\r\nsize:{}\r\nzipSize:1\r\ngzSize:{}\r\nsha256:{}\r\n",
                    json.len(),
                    gz(json).len(),
                    hex(json).to_uppercase()
                );
                f.insert(meta, (200, text.into_bytes()));
                f.insert(s.data_path(), (200, gz(json)));
            } else {
                f.insert(s.data_path(), (200, json.to_vec()));
            }
        }

        fn full(now: u64) -> Self {
            let s = Self::default();
            let kev = format!(
                r#"{{"dateReleased":"{}","vulnerabilities":[{{"cveID":"CVE-2003-0009","vendorProject":"Example","product":"Editor"}}]}}"#,
                clock::utc(now - 3600)
            );
            s.put(Source::Kev, kev.as_bytes());
            // Годовые файлы собраны давно: срок считается от подтверждения.
            s.put(
                Source::Year(2002),
                &nvd(now - 100 * DAY, "CVE-2002-0001", "2.0"),
            );
            s.put(
                Source::Year(2003),
                &nvd(now - 30 * DAY, "CVE-2003-0001", "2.0"),
            );
            s.put(Source::Modified, &nvd(now - 3600, "CVE-2003-0002", "3.0"));
            s
        }

        fn get(&self, host: &str, path: &str, limit: u64, sink: Chunk) -> Result<u16, NetError> {
            self.asked
                .lock()
                .unwrap()
                .push(format!("https://{host}{path}"));
            let (code, body) = self
                .files
                .lock()
                .unwrap()
                .get(path)
                .cloned()
                .unwrap_or((404, vec![]));
            if code != 200 {
                return Ok(code);
            }
            if body.len() as u64 > limit {
                return Err(NetError::TooLarge);
            }
            body.chunks(64).try_for_each(sink)?;
            Ok(200)
        }

        fn take(&self) -> Vec<String> {
            std::mem::take(&mut self.asked.lock().unwrap())
        }
    }

    fn parse(
        kind: Kind,
        input: &File,
        _: &(dyn Fn() -> bool + Sync),
        sink: &mut dyn FnMut(&[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut out = Vec::new();
        crate::threat_parse::parse(kind, input, &mut out).map_err(io::Error::other)?;
        sink(&out)
    }

    fn pass(dir: &Path, site: &Site, now: u64) -> Result<bool, Fail> {
        pass_on(dir, site, now, &|| false)
    }

    fn pass_on(
        dir: &Path,
        site: &Site,
        now: u64,
        metered: &(dyn Fn() -> bool + Sync),
    ) -> Result<bool, Fail> {
        let get = |h: &str, p: &str, l: u64, s: Chunk| site.get(h, p, l, s);
        Updater {
            dir,
            get: &get,
            parse: &parse,
            running: &|| true,
            metered,
        }
        .pass(now)
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    fn no_tmp(dir: &Path) {
        let f = files(dir);
        assert!(!f.iter().any(|n| n.ends_with(".tmp")), "{f:?}");
    }

    fn editor(version: &str) -> Vec<InstalledProgram> {
        let p = InstalledProgram::new(
            "Editor".into(),
            Some("Example".into()),
            ProgramSource::Machine,
            None,
            Some(version.into()),
        );
        vec![p.unwrap()]
    }

    fn cves(dir: &Path, now: u64) -> Vec<String> {
        let programs = editor("1.0");
        let (kev, nvd) = load(dir, &programs).unwrap();
        let check = vulns::check(&programs, kev.as_ref(), &nvd, now).unwrap();
        let mut v: Vec<_> = check.items().iter().map(|i| i.cve().to_owned()).collect();
        v.sort();
        v
    }

    #[test]
    fn full_update_asks_only_fixed_addresses_and_gives_matches() {
        let (d, site) = (tmp("full"), Site::full(NOW));
        agree(&d);
        assert_eq!(pass(&d, &site, NOW), Ok(true));
        let nvd = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-";
        let mut expected = vec![
            "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
                .to_owned(),
        ];
        for n in ["2002", "2003", "modified"] {
            expected.extend([format!("{nvd}{n}.meta"), format!("{nvd}{n}.json.gz")]);
        }
        assert_eq!(site.take(), expected);
        assert_eq!(
            cves(&d, NOW),
            [
                "CVE-2002-0001",
                "CVE-2003-0001",
                "CVE-2003-0002",
                "CVE-2003-0009"
            ]
        );
        // Временных файлов не осталось: согласие, индекс и четыре набора.
        let f = files(&d);
        assert_eq!(f.len(), 6, "{f:?}");
        assert!(!f.iter().any(|n| n.ends_with(".tmp")));
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn ordinary_scan_stage_fills_report_from_loaded_data() {
        use crate::report_state::{LiveReport, Parts};
        use crate::scan;
        let (d, site) = (tmp("stage"), Site::full(NOW));
        agree(&d);
        assert_eq!(pass(&d, &site, NOW), Ok(true));
        let mut parts = Parts::default();
        let dir = d.clone();
        let outcome = scan::run_stages(&scan::Run::default(), 1, |st| {
            parts.vulnerabilities = scan::vulnerability_stage(st, &d, NOW, move || {
                scan::vulnerabilities(&dir, Some(&editor("1.0")), NOW)
            })?;
            Ok(parts)
        });
        let scan::Outcome::Done(parts) = outcome else {
            panic!("проверка не завершилась")
        };
        let report = LiveReport::new()
            .complete(parts, &clock::utc(NOW), scan::new_id)
            .unwrap();
        let found = report.whole().vulnerabilities().expect("поле заполнено");
        assert_eq!(found.items().len(), 4);
        assert!(found.items().iter().all(|i| i.program() == "Editor"));
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn no_consent_or_withdrawn_consent_means_no_requests_and_no_data() {
        let (d, site) = (tmp("consent"), Site::full(NOW));
        let asked = || site.asked.lock().unwrap().len();
        let log = Mutex::new(vec![]);
        let get = |h: &str, p: &str, l: u64, s: Chunk| site.get(h, p, l, s);
        let u = Updater {
            dir: &d,
            get: &get,
            parse: &parse,
            running: &|| true,
            metered: &|| false,
        };
        let cycle = |n: u32| {
            let left = Cell::new(n);
            let wait = |_| {
                left.set(left.get() - 1);
                left.get() > 0
            };
            run(&u, || true, wait, |m| log.lock().unwrap().push(m));
        };
        cycle(3);
        assert_eq!((pass(&d, &site, NOW), asked()), (Err(Fail::Stopped), 0));
        assert!(load(&d, &editor("1.0")).is_none());
        // Пустой файл, чужой текст — не согласие.
        for text in ["", "yes"] {
            fs::write(d.join(CONSENT), text).unwrap();
            cycle(1);
            assert_eq!(asked(), 0);
        }
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        assert!(asked() > 0);
        // Отозвано: ни одного запроса, данные удалены, снимков для проверки нет.
        site.take();
        fs::remove_file(d.join(CONSENT)).unwrap();
        assert!(load(&d, &editor("1.0")).is_none());
        cycle(2);
        assert_eq!((asked(), files(&d).len()), (0, 0));
        assert!(log
            .lock()
            .unwrap()
            .iter()
            .all(|m| *m == "threat data: no consent, nothing is downloaded"));
        let _ = fs::remove_dir_all(d);
    }

    /// Процесс разбора не запускается — ни одного запроса, даже с согласием.
    #[test]
    fn broken_parser_means_no_requests() {
        let (d, site) = (tmp("noparser"), Site::full(NOW));
        agree(&d);
        let get = |h: &str, p: &str, l: u64, s: Chunk| site.get(h, p, l, s);
        let u = Updater {
            dir: &d,
            get: &get,
            parse: &parse,
            running: &|| true,
            metered: &|| false,
        };
        run(&u, || false, |_| false, |_| ());
        assert!(site.take().is_empty());
        let _ = fs::remove_dir_all(d);
    }

    /// Отзыв посреди загрузки: ответ обрывается на ближайшей части, следующих запросов нет.
    #[test]
    fn consent_withdrawn_or_service_stopped_mid_download_stops_it() {
        let (d, site) = (tmp("mid"), Site::full(NOW));
        agree(&d);
        let get = |h: &str, p: &str, l: u64, s: Chunk| {
            let mut n = 0;
            site.get(h, p, l, &mut |b| {
                n += 1;
                if n == 2 {
                    fs::remove_file(d.join(CONSENT)).unwrap();
                }
                s(b)
            })
        };
        let u = Updater {
            dir: &d,
            get: &get,
            parse: &parse,
            running: &|| true,
            metered: &|| false,
        };
        assert_eq!((u.pass(NOW), site.take().len()), (Err(Fail::Stopped), 1));
        no_tmp(&d);

        agree(&d);
        let on = AtomicBool::new(true);
        let get = |h: &str, p: &str, l: u64, s: Chunk| {
            on.store(false, Ordering::Relaxed);
            site.get(h, p, l, s)
        };
        let u = Updater {
            dir: &d,
            get: &get,
            parse: &parse,
            running: &|| on.load(Ordering::Relaxed),
            metered: &|| false,
        };
        assert_eq!((u.pass(NOW), site.take().len()), (Err(Fail::Stopped), 1));
        no_tmp(&d);
        let _ = fs::remove_dir_all(d);
    }

    /// Неверный SHA-256, обрыв, превышение предела, ответ не 200, мусор, файл старее имеющегося: набор прежний.
    #[test]
    fn bad_file_is_dropped_and_previous_set_stays() {
        let (d, site) = (tmp("bad"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        let (before, later) = (files(&d), NOW + DAY);
        let accepted = index(&d).files["modified"].clone();
        let meta = Source::Modified.meta_path().unwrap();
        let data = Source::Modified.data_path();
        let fresh = nvd(later - 60, "CVE-2003-0003", "9.0");
        let set =
            |path: &str, v: (u16, Vec<u8>)| site.files.lock().unwrap().insert(path.to_owned(), v);
        let good_gz = gz(&fresh);
        let meta_of =
            |sha: &str, size: usize| format!("gzSize:{size}\nsha256:{sha}\n").into_bytes();
        let wrong_sha = meta_of(&"AB".repeat(32), good_gz.len());
        let good_sha = meta_of(&hex(&fresh), good_gz.len());
        let html_size = meta_of(&hex(&fresh), b"<html>".len());
        let big = vec![b'x'; MAX_META as usize + 1];
        let old = nvd(NOW - 9 * DAY, "CVE-2003-0003", "9.0");
        let old_sha = meta_of(&hex(&old), gz(&old).len());
        let ahead = nvd(later + 2 * DAY, "CVE-2003-0003", "9.0");
        let ahead_sha = meta_of(&hex(&ahead), gz(&ahead).len());
        for (what, m, f, why) in [
            (
                "sha256",
                (200, wrong_sha),
                (200, good_gz.clone()),
                Fail::Data,
            ),
            (
                "обрыв",
                (200, good_sha.clone()),
                (200, good_gz[..good_gz.len() / 2].to_vec()),
                Fail::Data,
            ),
            (
                "не gzip",
                (200, html_size),
                (200, b"<html>".to_vec()),
                Fail::Data,
            ),
            (
                "нет sha в meta",
                (200, format!("gzSize:{}\n", good_gz.len()).into_bytes()),
                (200, good_gz.clone()),
                Fail::Data,
            ),
            (
                "нет размера в meta",
                (200, format!("sha256:{}\n", hex(&fresh)).into_bytes()),
                (200, good_gz.clone()),
                Fail::Data,
            ),
            (
                "meta велик",
                (200, big),
                (200, good_gz.clone()),
                Fail::Network,
            ),
            (
                "нет файла",
                (404, vec![]),
                (200, good_gz.clone()),
                Fail::Status,
            ),
            (
                "сбой сервера",
                (200, good_sha.clone()),
                (503, vec![]),
                Fail::Status,
            ),
            ("старее", (200, old_sha), (200, gz(&old)), Fail::Data),
            // Набор «из будущего» проверка не использует, а настоящие файлы после него казались бы старыми.
            (
                "из будущего",
                (200, ahead_sha),
                (200, gz(&ahead)),
                Fail::Data,
            ),
        ] {
            set(&meta, m);
            set(&data, f);
            // Второй раз — файл прошлой попытки уже на диске: правила те же.
            assert_eq!(pass(&d, &site, later), Err(why), "{what}");
            no_tmp(&d);
            assert_eq!(index(&d).files["modified"], accepted, "{what}");
            assert_eq!(pass(&d, &site, later), Err(why), "{what}, повтор");
            assert_eq!(
                cves(&d, later),
                [
                    "CVE-2002-0001",
                    "CVE-2003-0001",
                    "CVE-2003-0002",
                    "CVE-2003-0009"
                ],
                "{what}"
            );
        }
        // Источник исправился — новый файл добавлен к прежним изменениям, старый набор удалён.
        site.put(Source::Modified, &fresh);
        assert_eq!(pass(&d, &site, later), Ok(true));
        assert!(cves(&d, later).contains(&"CVE-2003-0003".to_owned()));
        assert!(cves(&d, later).contains(&"CVE-2003-0002".to_owned()));
        let after = files(&d);
        assert_eq!(after.len(), before.len(), "{after:?}");
        let _ = fs::remove_dir_all(d);
    }

    /// Размер скачанного файла сверяет сама служба (`gzSize` из `.meta`) — до запуска процесса разбора.
    #[test]
    fn wrong_gz_size_is_rejected_before_parsing() {
        let (d, site) = (tmp("gzsize"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        let fresh = nvd(NOW + DAY - 60, "CVE-2003-0003", "9.0");
        let get = |h: &str, p: &str, l: u64, s: Chunk| site.get(h, p, l, s);
        let parsed = Cell::new(0);
        let parsed = Mutex::new(parsed);
        let count: &Parse = &|kind, input, go, sink| {
            if kind == Kind::Nvd {
                let n = parsed.lock().unwrap();
                n.set(n.get() + 1);
            }
            parse(kind, input, go, sink)
        };
        let run = |off: isize| {
            site.put(Source::Modified, &fresh);
            let size = gz(&fresh).len().checked_add_signed(off).unwrap();
            let meta = format!("gzSize:{size}\nsha256:{}\n", hex(&fresh)).into_bytes();
            let path = Source::Modified.meta_path().unwrap();
            site.files.lock().unwrap().insert(path, (200, meta));
            Updater {
                dir: &d,
                get: &get,
                parse: count,
                running: &|| true,
                metered: &|| false,
            }
            .pass(NOW + DAY)
        };
        for off in [-1, 1] {
            assert_eq!(run(off), Err(Fail::Data), "{off}");
        }
        assert_eq!(parsed.lock().unwrap().get(), 0, "до разбора не дошло");
        assert_eq!(run(0), Ok(true));
        assert_eq!(parsed.lock().unwrap().get(), 1);
        let _ = fs::remove_dir_all(d);
    }

    /// Индекс не заменяется (на его месте каталог) — временный файл индекса не остаётся.
    #[test]
    fn failed_index_replace_leaves_no_temporary_file() {
        let (d, site) = (tmp("indexdir"), Site::full(NOW));
        agree(&d);
        fs::create_dir(d.join(INDEX)).unwrap();
        assert_eq!(pass(&d, &site, NOW), Err(Fail::Disk));
        no_tmp(&d);
        let _ = fs::remove_dir_all(d);
    }

    /// Каждый файл в пределе `MAX_RECORDS`, а вместе — нет: слияние отвергается, прежний набор действует.
    #[test]
    fn too_many_records_after_merge_keeps_previous_set() {
        use std::fmt::Write as _;
        use threat_set::MAX_RECORDS;
        let (d, site) = (tmp("toomany"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        // Накопленное — ровно предел.
        let old = index(&d).files["modified"].clone();
        let mut set = String::new();
        for n in 0..MAX_RECORDS {
            writeln!(
                set,
                r#"{{"record":{{"cve":"CVE-2001-{:07}","cpes":[]}}}}"#,
                n
            )
            .unwrap();
        }
        let ts = clock::utc(old.content);
        writeln!(
            set,
            r#"{{"end":{{"timestamp":"{ts}","sha256":"{}","records":{MAX_RECORDS}}}}}"#,
            old.sha256
        )
        .unwrap();
        let path = d.join(set_name("modified", &old.sha256));
        fs::write(&path, &set).unwrap();
        let later = NOW + DAY;
        site.put(Source::Modified, &nvd(later - 60, "CVE-2003-0003", "9.0"));
        let before = files(&d);
        assert_eq!(pass(&d, &site, later), Err(Fail::Data));
        assert_eq!(files(&d), before);
        assert_eq!(index(&d).files["modified"], old);
        assert!(fs::read(&path).unwrap() == set.as_bytes());
        let _ = fs::remove_dir_all(d);
    }

    /// Запросы годовых файлов и их `.meta`.
    fn yearly(asked: &[String]) -> Vec<&String> {
        asked.iter().filter(|a| a.contains("2.0-2")).collect()
    }

    /// Изменённая и отклонённая CVE из `modified` заменяют запись годового файла и остаются заменёнными, когда из
    /// следующих `modified` они вышли. Годовые файлы при ежедневной работе не запрашиваются ни разу.
    #[test]
    fn modified_changes_accumulate_without_yearly_files() {
        let (d, site) = (tmp("delta"), Site::full(NOW));
        agree(&d);
        let year = nvd_list(
            NOW - 30 * DAY,
            &[
                ("CVE-2003-0001", Some("2.0")),
                ("CVE-2003-0004", Some("2.0")),
                ("CVE-2003-0005", Some("0.5")),
                ("CVE-2003-0006", Some("2.0")),
            ],
        );
        site.put(Source::Year(2003), &year);
        pass(&d, &site, NOW).unwrap();
        let has = |cve: &str, now| cves(&d, now).contains(&cve.to_owned());
        assert!(has("CVE-2003-0001", NOW) && has("CVE-2003-0004", NOW));
        assert!(!has("CVE-2003-0005", NOW));
        site.take();
        for day in 1..=40 {
            let now = NOW + day * DAY;
            // День 1: одна исправлена, одна отклонена, одна стала касаться программы. День 20: первая снова уязвима.
            let items: &[_] = match day {
                1 => &[
                    ("CVE-2003-0001", Some("0.9")),
                    ("CVE-2003-0004", None),
                    ("CVE-2003-0005", Some("3.0")),
                ],
                20 => &[("CVE-2003-0001", Some("4.0"))],
                _ => &[("CVE-2003-0100", Some("0.1"))],
            };
            site.put(Source::Modified, &nvd_list(now - 3600, items));
            assert_eq!(pass(&d, &site, now), Ok(true), "день {day}");
            assert_eq!(has("CVE-2003-0001", now), day >= 20, "день {day}");
            assert!(!has("CVE-2003-0004", now), "день {day}");
            for cve in [
                "CVE-2002-0001",
                "CVE-2003-0002",
                "CVE-2003-0005",
                "CVE-2003-0006",
            ] {
                assert!(has(cve, now), "{cve}, день {day}");
            }
            assert_eq!(files(&d).len(), 6, "старые наборы удалены");
        }
        let asked = site.take();
        assert!(yearly(&asked).is_empty(), "{asked:?}");
        // KEV, `.meta` и сам `modified` — по разу в день.
        assert_eq!(asked.len(), 3 * 40);
        // Срок всего набора — 7 дней от последнего `modified` (он собран за час до загрузки).
        let end = NOW + 47 * DAY - 3600;
        assert!(has("CVE-2003-0006", end) && !has("CVE-2003-0006", end + 1));
        let _ = fs::remove_dir_all(d);
    }

    /// Перерыв больше 7 дней: набор не свежий, пока все годовые файлы не проверены заново; сбой одного из них оставляет
    /// прежний набор целиком. После проверки накопленные изменения начинаются заново.
    #[test]
    fn long_gap_needs_all_yearly_files_again() {
        let (d, site) = (tmp("gap"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        let day1 = NOW + DAY;
        let fixed = nvd(day1 - 3600, "CVE-2002-0001", "0.9");
        site.put(Source::Modified, &fixed);
        pass(&d, &site, day1).unwrap();
        let (kept, before) = (index(&d), files(&d));
        let now = day1 + 9 * DAY;
        // За перерыв CVE-2002-0001 снова стала опасной, а из `modified` уже вышла.
        let year = nvd(now - 3 * DAY, "CVE-2002-0001", "5.0");
        site.put(Source::Year(2002), &year);
        site.put(Source::Modified, &nvd(now - 3600, "CVE-2003-0100", "0.1"));
        let state = |now| {
            let programs = editor("1.0");
            let (kev, nvd) = load(&d, &programs).unwrap();
            let c = vulns::check(&programs, kev.as_ref(), &nvd, now).unwrap();
            c.sources()[1].state()
        };
        site.take();
        let data = Source::Year(2003).meta_path().unwrap();
        let ok = site.files.lock().unwrap().insert(data, (503, vec![]));
        assert_eq!(pass(&d, &site, now), Err(Fail::Status));
        assert_eq!(state(now), ThreatSourceState::Expired);
        let after = index(&d);
        for n in ["2002", "2003", "modified"] {
            assert_eq!(after.files[n], kept.files[n], "{n}");
        }
        let left = files(&d);
        let nvd_sets = before.iter().filter(|n| !n.starts_with("kev-"));
        assert!(nvd_sets.clone().all(|n| left.contains(n)), "{left:?}");
        assert!(!site.take().iter().any(|a| a.contains("modified")));

        let meta = Source::Year(2003).meta_path().unwrap();
        site.files.lock().unwrap().insert(meta, ok.unwrap());
        assert_eq!(pass(&d, &site, now), Ok(true));
        assert_eq!(state(now), ThreatSourceState::Fresh);
        assert!(cves(&d, now).contains(&"CVE-2002-0001".to_owned()));
        // Скачан только изменившийся год, и он уже был на диске после сбоя.
        let asked = site.take();
        assert!(!yearly(&asked).iter().any(|a| a.ends_with(".gz")));
        assert_eq!(yearly(&asked).len(), 2, "{asked:?}");
        let _ = fs::remove_dir_all(d);
    }

    /// Повреждённый на диске набор замечает ближайшее суточное обновление: годовые файлы сверяются заново, скачивается
    /// только повреждённый. Повреждены накопленные изменения — основа тоже проверяется заново.
    #[test]
    fn damaged_set_is_replaced_on_the_next_update() {
        for (bad, gz) in [("2002-", 1), ("modified-", 0)] {
            let (d, site) = (tmp(&format!("heal-{bad}")), Site::full(NOW));
            agree(&d);
            pass(&d, &site, NOW).unwrap();
            let all = cves(&d, NOW);
            let name = files(&d).into_iter().find(|n| n.starts_with(bad));
            fs::write(d.join(name.unwrap()), "{}").unwrap();
            site.take();
            assert_eq!(pass(&d, &site, NOW + DAY), Ok(true), "{bad}");
            assert_eq!(cves(&d, NOW + DAY), all, "{bad}");
            let asked = site.take();
            let asked = yearly(&asked);
            assert_eq!(asked.len(), 2 + gz, "{asked:?}");
            assert_eq!(asked.iter().filter(|a| a.ends_with(".gz")).count(), gz);
            let _ = fs::remove_dir_all(d);
        }
    }

    /// Лимитное подключение: годовые файлы и их `.meta` не запрашиваются, KEV и `modified` — обновляются.
    #[test]
    fn metered_connection_never_asks_for_yearly_files() {
        let (d, site) = (tmp("metered"), Site::full(NOW));
        agree(&d);
        let on = &|| true;
        for _ in 0..2 {
            assert_eq!(pass_on(&d, &site, NOW, on), Err(Fail::Metered));
        }
        let asked = site.take();
        assert_eq!(asked.len(), 1, "только KEV: {asked:?}");
        assert_eq!(cves(&d, NOW), ["CVE-2003-0009"]);
        // Подключение стало лимитным посреди загрузки: следующий годовой файл не запрашивается.
        let left = std::sync::atomic::AtomicU32::new(2);
        let later = &|| left.fetch_sub(1, Ordering::Relaxed) == 0;
        assert_eq!(pass_on(&d, &site, NOW, later), Err(Fail::Metered));
        let asked = site.take();
        assert_eq!(asked.len(), 2, "{asked:?}");
        assert!(asked.iter().all(|a| a.contains("2002")));
        // Безлимитное — набор догружен; дальше суточные обновления идут и на лимитном.
        pass(&d, &site, NOW).unwrap();
        site.take();
        let now = NOW + DAY;
        site.put(Source::Modified, &nvd(now - 60, "CVE-2003-0003", "9.0"));
        assert_eq!(pass_on(&d, &site, now, on), Ok(true));
        assert_eq!(cves(&d, now).len(), 5);
        assert!(yearly(&site.take()).is_empty());
        // Нужна новая основа — снова ждём.
        let gap = now + 8 * DAY;
        assert_eq!(pass_on(&d, &site, gap, on), Err(Fail::Metered));
        assert!(yearly(&site.take()).is_empty());
        let _ = fs::remove_dir_all(d);
    }

    /// Windows не отвечает: ждём не дольше предела и считаем подключение лимитным, второй поток не запускаем. Зависший
    /// вызов закончился — ответы снова настоящие.
    #[test]
    fn hung_cost_query_is_bounded_and_means_metered() {
        static BUSY: AtomicBool = AtomicBool::new(false);
        let (release, hang) = std::sync::mpsc::channel::<()>();
        let short = Duration::from_millis(50);
        let hung = ask(&BUSY, short, move || {
            let _ = hang.recv();
            Ok(false)
        });
        assert_eq!(hung, Err(COST_TIMED_OUT));
        let second = ask(&BUSY, short, || panic!("второй поток не нужен"));
        assert_eq!(second, Err(COST_TIMED_OUT));
        drop(release);
        let end = Instant::now() + Duration::from_secs(30);
        while BUSY.load(Ordering::SeqCst) {
            assert!(Instant::now() < end);
            std::thread::sleep(Duration::from_millis(5));
        }
        let long = Duration::from_secs(30);
        assert_eq!(ask(&BUSY, long, || Ok(false)), Ok(false));
        assert_eq!(ask(&BUSY, long, || Err(-5)), Err(-5));
    }

    /// Паника в запросе не оставляет его занятым: следующий вопрос снова идёт в Windows.
    #[test]
    fn panic_in_cost_query_does_not_stay_busy() {
        static BUSY: AtomicBool = AtomicBool::new(false);
        let long = Duration::from_secs(30);
        assert_eq!(ask(&BUSY, long, || panic!("имитация сбоя")), Ok(true));
        assert_eq!(ask(&BUSY, long, || Ok(false)), Ok(false));
    }

    #[test]
    fn cost_failure_is_logged_once_per_kind() {
        let (told, lines) = (<[AtomicBool; 2]>::default(), Mutex::new(vec![]));
        let on = |answer| or_default(answer, &told, |m, c| lines.lock().unwrap().push((m, c)));
        for _ in 0..3 {
            assert!(on(Err(COST_TIMED_OUT)));
        }
        assert!(!on(Ok(false)) && on(Ok(true)));
        assert!(!on(Err(-5)) && !on(Err(-5)));
        assert_eq!(
            *lines.lock().unwrap(),
            [
                (
                    "threat data: connection cost query timed out, treated as metered",
                    None
                ),
                (
                    "threat data: connection cost unknown, treated as unmetered",
                    Some(-5)
                ),
            ]
        );
    }

    /// Настоящий запрос к Windows: ответ есть, какой — зависит от сети. В серверной Windows (раннер CI) интерфейса нет,
    /// без сети ответа тоже нет; любая другая ошибка — сбой.
    #[cfg(windows)]
    #[test]
    fn connection_cost_is_readable() {
        const NO_NETWORK: i32 = 0x8007_04C6_u32 as i32;
        let err = metered().err();
        assert!(
            matches!(err, None | Some(NO_COST_MANAGER | NO_NETWORK)),
            "{err:?}"
        );
    }

    /// Часы отстают: новый `modified` не начинается там, где кончился прежний, — к накопленным он не добавляется.
    #[test]
    fn modified_with_uncovered_days_is_not_added() {
        let (d, site) = (tmp("uncovered"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        let kept = index(&d).files["modified"].clone();
        let (now, real) = (NOW + 6 * DAY + DAY / 2, NOW + 7 * DAY + DAY / 4);
        site.put(Source::Modified, &nvd(real, "CVE-2003-0003", "9.0"));
        assert_eq!(pass(&d, &site, now), Err(Fail::Data));
        assert_eq!(index(&d).files["modified"], kept);
        let _ = fs::remove_dir_all(d);
    }

    /// Дата «из будущего» в действующем списке (испорчен или записан при неверных часах) не мешает настоящему файлу.
    #[test]
    fn future_date_in_index_does_not_block_updates() {
        let (d, site) = (tmp("future"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        let mut i = index(&d);
        i.files.get_mut("kev").unwrap().content = NOW + 400 * DAY;
        fs::write(d.join(INDEX), serde_json::to_vec(&i).unwrap()).unwrap();
        assert_eq!(pass(&d, &site, NOW + DAY), Ok(true));
        assert!(index(&d).files["kev"].content <= NOW + DAY);
        let _ = fs::remove_dir_all(d);
    }

    /// Сбой на одном файле NVD не меняет ни одного; повтор не качает заново уже скачанное.
    #[test]
    fn nvd_set_is_replaced_as_a_whole_and_retry_resumes() {
        let (d, site) = (tmp("whole"), Site::full(NOW));
        agree(&d);
        let data = Source::Year(2003).data_path();
        let good = site
            .files
            .lock()
            .unwrap()
            .insert(data.clone(), (503, vec![]))
            .unwrap();
        assert_eq!(pass(&d, &site, NOW), Err(Fail::Status));
        assert_eq!(cves(&d, NOW), ["CVE-2003-0009"], "только KEV");
        site.take();
        site.files.lock().unwrap().insert(data, good);
        assert_eq!(pass(&d, &site, NOW), Ok(true));
        let asked = site.take();
        assert!(
            !asked
                .iter()
                .any(|a| a.contains("2002.json") || a.contains("cisa")),
            "{asked:?}"
        );
        assert_eq!(cves(&d, NOW).len(), 4);
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn schedule_daily_and_yearly_and_new_year() {
        let (d, site) = (tmp("due"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        site.take();
        assert_eq!(
            (pass(&d, &site, NOW + DAY - 1), site.take().len()),
            (Ok(false), 0)
        );
        // Сутки: KEV целиком и `.meta` файла modified (он не изменился).
        assert_eq!(
            (pass(&d, &site, NOW + DAY), site.take().len()),
            (Ok(true), 2)
        );
        // `modified` не менялся больше недели: `.meta` всех файлов; ни один годовой заново не качается.
        pass(&d, &site, NOW + 8 * DAY).unwrap();
        let asked = site.take();
        assert_eq!(
            asked.iter().filter(|a| a.ends_with(".meta")).count(),
            3,
            "{asked:?}"
        );
        assert!(!asked.iter().any(|a| a.ends_with(".gz")), "{asked:?}");
        // Часы ушли назад — проверяется всё заново.
        assert!(pass(&d, &site, NOW).unwrap());
        // Файла начавшегося года ещё нет — не сбой; нет файла прошлого года — сбой.
        let next_year = NOW + 300 * DAY;
        assert_eq!(pass(&d, &site, next_year), Ok(true));
        site.files
            .lock()
            .unwrap()
            .remove(&Source::Year(2003).meta_path().unwrap());
        assert_eq!(pass(&d, &site, next_year + 5 * DAY), Err(Fail::Status));
        let _ = fs::remove_dir_all(d);
    }

    /// Данные старше 7 дней не используются: KEV и `modified` — по своей дате, годовые файлы — по дате `modified`.
    #[test]
    fn data_older_than_seven_days_is_not_used() {
        let (d, site) = (tmp("ttl"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        assert_eq!(cves(&d, NOW + 7 * DAY - 3600).len(), 4);
        let late = NOW + 7 * DAY - 3600 + 1;
        assert!(cves(&d, late).is_empty());
        let programs = editor("1.0");
        let (kev, nvd) = load(&d, &programs).unwrap();
        let c = vulns::check(&programs, kev.as_ref(), &nvd, late).unwrap();
        assert!(c
            .sources()
            .iter()
            .all(|s| s.state() == ThreatSourceState::Expired));
        let _ = fs::remove_dir_all(d);
    }

    /// Испорченный или подменённый на диске набор — источника нет, а не «уязвимостей нет».
    #[test]
    fn damaged_store_gives_no_source() {
        let (d, site) = (tmp("damaged"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        let name = files(&d)
            .into_iter()
            .find(|n| n.starts_with("2002-"))
            .unwrap();
        fs::write(d.join(name), "{}").unwrap();
        let (kev, nvd) = load(&d, &editor("1.0")).unwrap();
        assert!(kev.is_some() && nvd.is_empty());
        fs::write(
            d.join(INDEX),
            r#"{"files":{"..\\x":{"sha256":"","content":0,"confirmed":0}}}"#,
        )
        .unwrap();
        let (kev, nvd) = load(&d, &editor("1.0")).unwrap();
        assert!(kev.is_none() && nvd.is_empty());
        let _ = fs::remove_dir_all(d);
    }

    #[test]
    fn only_own_files_are_removed_and_pause_grows_to_a_day() {
        let d = tmp("own");
        for n in ["notes.txt", "kev-short.jsonl", INDEX, PARSED_TMP] {
            fs::write(d.join(n), "x").unwrap();
        }
        purge(&d).unwrap();
        assert_eq!(files(&d), ["kev-short.jsonl", "notes.txt"]);
        assert_eq!(pause(0), RETRY);
        assert_eq!(pause(1), RETRY * 2);
        assert_eq!(pause(99), Duration::from_secs(DAY));
        let _ = fs::remove_dir_all(d);
    }
}
