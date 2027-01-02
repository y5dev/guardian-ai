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
//!   названные в [`INDEX`], а он заменяется одной операцией. Любой сбой — действует прежний индекс. Все файлы NVD
//!   меняются вместе; уже скачанные до сбоя файлы при повторе заново не качаются.
//! - **Свежесть.** KEV и `modified` — по дате внутри файла. Годовой файл NVD пересобирается, только когда в нём что-то
//!   изменилось (у старых лет — раз в месяцы), поэтому его срок считается от момента, когда `.meta` подтвердил, что
//!   SHA-256 прежний. Изменения после этого момента приносит `modified` (последние 8 дней — больше срока в 7).

use crate::clock;
use crate::cloud_client::NetError;
use crate::log::{open_checked, open_shared, SHARE_ALL};
use guardian_rules_engine::threat_set::{self, is_sha256, Kind, Wanted};
use guardian_rules_engine::vulns::{Feed, FUTURE_SLACK_SECS};
use guardian_shared_types::InstalledProgram;
use serde::{Deserialize, Serialize};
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
/// KEV и `modified` — раз в сутки; годовые файлы подтверждаются раз в 5 дней: до конца срока в 7 дней остаётся запас.
const DAILY: u64 = DAY;
const YEARLY: u64 = 5 * DAY;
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
        let confirmed = clock::utc(e.confirmed);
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
}

impl Fail {
    fn line(self) -> &'static str {
        match self {
            Self::Stopped => "threat data: update stopped",
            Self::Network => "threat data: update failed (network), previous data kept",
            Self::Status => "threat data: update failed (server response), previous data kept",
            Self::Data => "threat data: update failed (file rejected), previous data kept",
            Self::Disk => "threat data: update failed (disk), previous data kept",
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

    /// Скачивает, разбирает и проверяет один файл; в индекс вносит вызывающий. `expected` — `.meta`.
    fn download(&self, s: Source, expected: Option<&Meta>, now: u64) -> Result<Entry, Fail> {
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
        let entry = self.entry(&self.dir.join(PARSED_TMP), now)?;
        if expected.is_some_and(|m| m.sha256 != entry.sha256) {
            return Err(Fail::Data);
        }
        let to = self.dir.join(set_name(&s.name(), &entry.sha256));
        fs::rename(self.dir.join(PARSED_TMP), to).map_err(disk)?;
        let _ = fs::remove_file(self.dir.join(DOWNLOAD_TMP));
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
    /// нет (404 у года, который только начался).
    fn current(&self, s: Source, old: Option<&Entry>, now: u64) -> Result<Option<Entry>, Fail> {
        let (mut expected, mut have) = (None, None);
        if let Some(path) = s.meta_path() {
            let mut meta = Vec::new();
            match self.fetch(s, &path, MAX_META, &mut meta)? {
                200 => {}
                404 if s == Source::Year(year(now)) => return Ok(None),
                _ => return Err(Fail::Status),
            }
            let meta = Meta::read(&meta).ok_or(Fail::Data)?;
            // Файл с этим SHA-256 уже есть: действующий или скачанный до сбоя прошлой попытки.
            let set = self.dir.join(set_name(&s.name(), &meta.sha256));
            have = self.entry(&set, now).ok();
            have = have.filter(|e| e.sha256 == meta.sha256);
            expected = Some(meta);
        }
        let new = match have {
            Some(e) => e,
            None => self.download(s, expected.as_ref(), now)?,
        };
        // Дата «из будущего» в списке — не точка отсчёта: иначе настоящий файл не приняли бы до этой даты.
        if old.is_some_and(|o| new.content < o.content && o.content <= now + FUTURE_SLACK_SECS) {
            return Err(Fail::Data);
        }
        Ok(Some(new))
    }

    /// Заменяет действующий набор на `next` одной операцией и убирает ненужные файлы.
    fn commit(&self, next: &Index) -> Result<(), Fail> {
        let mut f = self.tmp(INDEX_TMP)?;
        let json = serde_json::to_vec(next).map_err(|_| Fail::Disk)?;
        f.write_all(&json)
            .and_then(|()| f.sync_all())
            .map_err(disk)?;
        drop(f);
        let _sets = SETS.lock().unwrap_or_else(PoisonError::into_inner);
        fs::rename(self.dir.join(INDEX_TMP), self.dir.join(INDEX)).map_err(disk)
    }

    /// Источники, которые пора проверить. Время ушло назад — тоже пора.
    fn due(&self, index: &Index, now: u64) -> (bool, bool, bool) {
        let old = |e: &Entry, age| e.confirmed > now || now - e.confirmed >= age;
        let missing = |n: &str| index.files.get(n).is_none_or(|e| old(e, DAILY));
        let mut years = index.files.iter().filter(|(n, _)| n.len() == 4).peekable();
        let yearly = years.peek().is_none() || years.any(|(_, e)| old(e, YEARLY));
        (missing("kev"), yearly || missing("modified"), yearly)
    }

    /// Один проход: что пора — проверить и заменить. KEV и NVD независимы: сбой одного не мешает другому. `Ok(false)` —
    /// обновлять рано.
    pub fn pass(&self, now: u64) -> Result<bool, Fail> {
        let mut index = index(self.dir);
        let (kev, nvd, yearly) = self.due(&index, now);
        let kev_done = if kev {
            self.replace(&mut index, &[Source::Kev], now)
        } else {
            Ok(())
        };
        if kev_done == Err(Fail::Stopped) {
            return Err(Fail::Stopped);
        }
        if nvd {
            let mut sources = vec![];
            if yearly {
                sources.extend((FIRST_YEAR..=year(now)).map(Source::Year));
            }
            // Последним: записи, изменённые за время загрузки годовых файлов, уже в нём.
            sources.push(Source::Modified);
            self.replace(&mut index, &sources, now)?;
        }
        if kev || nvd {
            let _sets = SETS.lock().unwrap_or_else(PoisonError::into_inner);
            remove_except(self.dir, &index, "").map_err(disk)?;
        }
        kev_done?;
        Ok(kev || nvd)
    }

    fn replace(&self, index: &mut Index, sources: &[Source], now: u64) -> Result<(), Fail> {
        let mut next = index.clone();
        for &s in sources {
            let name = s.name();
            match self.current(s, index.files.get(&name), now)? {
                Some(e) => next.files.insert(name, e),
                None => next.files.remove(&name),
            };
        }
        self.commit(&next)?;
        *index = next;
        Ok(())
    }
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
        #[cfg(debug_assertions)]
        if std::env::args().any(|a| a == "--dev-check-threat-parser") {
            ready();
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
        format!(
            r#"{{"timestamp":"{}","vulnerabilities":[{{"cve":{{"id":"{cve}","configurations":[{{"nodes":[{{"operator":"OR","cpeMatch":[{{"vulnerable":true,"criteria":"cpe:2.3:a:example:editor:*:*:*:*:*:*:*:*","versionEndExcluding":"{before}"}}]}}]}}]}}}}]}}"#,
            clock::utc(ts).trim_end_matches('Z')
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
        let get = |h: &str, p: &str, l: u64, s: Chunk| site.get(h, p, l, s);
        Updater {
            dir,
            get: &get,
            parse: &parse,
            running: &|| true,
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
        };
        assert_eq!((u.pass(NOW), site.take().len()), (Err(Fail::Stopped), 1));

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
        };
        assert_eq!((u.pass(NOW), site.take().len()), (Err(Fail::Stopped), 1));
        let _ = fs::remove_dir_all(d);
    }

    /// Неверный SHA-256, обрыв, превышение предела, ответ не 200, мусор, файл старее имеющегося: набор прежний.
    #[test]
    fn bad_file_is_dropped_and_previous_set_stays() {
        let (d, site) = (tmp("bad"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        let (before, later) = (files(&d), NOW + DAY);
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
        // Источник исправился — новый набор заменяет прежний, старый файл удалён.
        site.put(Source::Modified, &fresh);
        assert_eq!(pass(&d, &site, later), Ok(true));
        assert!(cves(&d, later).contains(&"CVE-2003-0003".to_owned()));
        assert!(!cves(&d, later).contains(&"CVE-2003-0002".to_owned()));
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

    /// 7 дней годового файла идут от последнего ответа `.meta` с прежним SHA-256. Сбой `.meta` и новый SHA-256 с
    /// неудачной загрузкой срок не продлевают; следующий успешный ответ — продлевает.
    #[test]
    fn failed_meta_does_not_extend_yearly_files() {
        let has = |d: &Path, now| cves(d, now).contains(&"CVE-2002-0001".to_owned());
        let meta = Source::Year(2002).meta_path().unwrap();
        let other = format!("gzSize:9\nsha256:{}\n", "ab".repeat(32)).into_bytes();
        for (n, bad) in [(503, vec![]), (200, b"<html>".to_vec()), (200, other)]
            .into_iter()
            .enumerate()
        {
            let (d, site) = (tmp(&format!("meta{n}")), Site::full(NOW));
            agree(&d);
            pass(&d, &site, NOW).unwrap();
            let good = site.files.lock().unwrap().insert(meta.clone(), bad);
            for day in 5..=7 {
                assert!(pass(&d, &site, NOW + day * DAY).is_err(), "{n}: день {day}");
                assert_eq!(index(&d).files["2002"].confirmed, NOW, "{n}");
            }
            assert!(has(&d, NOW + 7 * DAY), "{n}: срок ещё идёт");
            assert!(!has(&d, NOW + 7 * DAY + 1), "{n}: срок вышел");
            site.files
                .lock()
                .unwrap()
                .insert(meta.clone(), good.unwrap());
            let day8 = NOW + 8 * DAY;
            assert_eq!(pass(&d, &site, day8), Ok(true));
            assert!(has(&d, day8 + 7 * DAY) && !has(&d, day8 + 7 * DAY + 1));
            let _ = fs::remove_dir_all(d);
        }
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
        // Пять суток: `.meta` всех файлов; ни один годовой заново не качается.
        pass(&d, &site, NOW + 5 * DAY).unwrap();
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

    /// Данные старше 7 дней не используются: KEV и `modified` — по своей дате, годовой файл — от подтверждения.
    #[test]
    fn data_older_than_seven_days_is_not_used() {
        let (d, site) = (tmp("ttl"), Site::full(NOW));
        agree(&d);
        pass(&d, &site, NOW).unwrap();
        assert_eq!(cves(&d, NOW + 7 * DAY - 3600).len(), 4);
        // KEV и modified отдали час назад — их срок вышел раньше, чем у подтверждённых годовых.
        assert_eq!(cves(&d, NOW + 7 * DAY), ["CVE-2002-0001", "CVE-2003-0001"]);
        let late = NOW + 7 * DAY + 1;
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
