//! Локальное хранение отчётов (`ScanReport`): `report-<report_id>.json` в каталоге данных службы.
// data-inventory: DI-011 (docs/DATA_INVENTORY.md)
//!
//! Каталог (`%ProgramData%\GuardianAI\reports`) создаёт установщик сразу с защищённым ACL: SYSTEM и администраторы —
//! полный доступ, служба (её service SID, нужен write-restricted токену) — изменение; остальным, включая обычных
//! пользователей, доступа нет. Служба каталог не создаёт и не меняет его ACL: нет каталога или это ссылка — отказ.
//! Запись атомарна: данные пишутся во временный файл рядом (`create_new`, не следует ссылкам), сбрасываются на диск
//! и переименовываются поверх; читатель видит либо старый файл, либо новый целиком. Сеть не используется:
//! отчёт с устройства не уходит (отправка — отдельное решение владельца).
//! Владелец данных пользователя (УГ-13) хранится в том же файле рядом с отчётом: `{"owner_sid", "foreign_events",
//! "report"}`. Владелец неизвестен — файл содержит один отчёт, как в прежнем формате: из него выдаются только данные
//! компьютера.
//! `save` и `prune` содержимое файлов не разбирают: отчёт старой версии схемы (1.0) им не мешает — он не
//! читается (отклоняется `parse_scan_report`) и удаляется по сроку как обычный. Миграции нет: релиза не было.
//! История: файлы старше [`RETENTION_DAYS`] удаляет [`ReportStore::prune`] (срок — решение владельца, DI-011).

use guardian_ipc::HistoryPage;
use guardian_shared_types::{parse_scan_report, ScanReport, MAX_DOCUMENT_BYTES};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use crate::journal::pin;
use crate::owner::{OwnedReport, Owner};
use serde::{Deserialize, Serialize};

/// Срок хранения истории снимков (решение владельца).
pub const RETENTION_DAYS: u64 = 90;

/// Страховочный потолок числа файлов. Служба пишет не чаще раза в [`MIN_SAVE_GAP`] (проверку по запросу может
/// запускать любой локальный пользователь), то есть не более 24·90 = 2160 файлов за срок хранения: потолок выше этого,
/// и частые запросы не вытесняют историю (T-0022).
pub const MAX_REPORTS: usize = 5000;

/// Предел суммарного размера файлов каталога (байты): сверх него удаляются самые старые отчёты, даже не достигшие
/// срока хранения (T-0092). Срок хранения [`RETENTION_DAYS`] этим не меняется.
pub const MAX_DIR_BYTES: u64 = 256 * 1024 * 1024;

/// Не чаще одного сохранения за этот промежуток; остальные отчёты живут только в памяти службы.
pub const MIN_SAVE_GAP: Duration = Duration::from_secs(3600);

pub struct ReportStore {
    dir: PathBuf,
}

/// Есть ли в каталоге отчёты службы. Каталог есть, но не читается, — считается, что есть (fail closed).
pub(crate) fn has_reports(dir: &Path) -> bool {
    match fs::read_dir(dir) {
        Ok(entries) => entries
            .flatten()
            .any(|e| e.file_name().to_str().is_some_and(is_ours)),
        Err(e) => e.kind() != io::ErrorKind::NotFound,
    }
}

/// Файл отчёта с известным владельцем.
#[derive(Serialize)]
struct StoredRef<'a> {
    owner_sid: &'a str,
    #[serde(skip_serializing_if = "<[String]>::is_empty")]
    foreign_events: &'a [String],
    report: &'a ScanReport,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    owner_sid: String,
    #[serde(default)]
    foreign_events: Vec<String>,
    report: ScanReport,
}

/// Запас к пределу документа на поля [`Stored`] рядом с отчётом: SID и id событий (не больше 1000 по 36 символов).
const OWNER_BYTES: usize = 64 * 1024;

fn bad(msg: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg)
}

/// `report-<uuid>.json` или остаточный `report-<uuid>.json.tmp`: только наши файлы; чужие не трогаем.
fn is_ours(name: &str) -> bool {
    name.strip_prefix("report-")
        .and_then(|n| n.strip_suffix(".tmp").or(Some(n)))
        .and_then(|n| n.strip_suffix(".json"))
        .is_some_and(|id| {
            id.len() == 36
                && id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase() || b == b'-')
        })
}

impl ReportStore {
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    /// Стандартный каталог данных службы: `%ProgramData%\GuardianAI\reports` по известной папке Windows, а не по
    /// переменной окружения. `None` — папку узнать не удалось (запасного пути нет) или это не Windows.
    pub fn default_dir() -> Option<PathBuf> {
        #[cfg(windows)]
        return Some(crate::cloud_auth::store::CredentialStore::default_dir()?.join("reports"));
        #[cfg(not(windows))]
        None
    }

    /// Каталог должен существовать и не быть ссылкой (symlink/junction): иначе запись ушла бы не туда.
    fn check_dir(&self) -> io::Result<()> {
        let m = fs::symlink_metadata(&self.dir)?;
        if m.file_type().is_symlink() || !m.is_dir() {
            return Err(bad("каталог отчётов — не обычный каталог"));
        }
        Ok(())
    }

    /// Атомарно сохраняет отчёт; возвращает путь файла. Отчёт уже проверен схемой (`ScanReport` собрать
    /// непроверенным нельзя). Владелец данных пользователя в файле не указан (CLI).
    pub fn save(&self, report: &ScanReport) -> io::Result<PathBuf> {
        self.write(report, &Owner::default())
    }

    /// То же с владельцем данных пользователя (служба).
    pub fn save_owned(&self, report: &OwnedReport) -> io::Result<PathBuf> {
        self.write(report.whole(), report.owner())
    }

    fn write(&self, report: &ScanReport, owner: &Owner) -> io::Result<PathBuf> {
        self.check_dir()?;
        let name = format!("report-{}.json", report.report_id());
        if !is_ours(&name) {
            return Err(bad("неверный report_id"));
        }
        let (tmp, dest) = (self.dir.join(format!("{name}.tmp")), self.dir.join(&name));
        let json = match owner.sid() {
            Some(owner_sid) => serde_json::to_vec_pretty(&StoredRef {
                owner_sid,
                foreign_events: owner.foreign(),
                report,
            }),
            None => serde_json::to_vec_pretty(report),
        }
        .map_err(|_| bad("сериализация"))?;
        // create_new: чужой или остаточный временный файл не перезаписывается, ссылка не открывается.
        let mut f = OpenOptions::new().write(true).create_new(true).open(&tmp)?;
        let done = f
            .write_all(&json)
            .and_then(|()| f.sync_all())
            .and_then(|()| {
                drop(f);
                fs::rename(&tmp, &dest)
            });
        match done {
            Ok(()) => Ok(dest),
            Err(e) => {
                // Удаляем только свой временный файл (он создан выше).
                let _ = fs::remove_file(&tmp);
                Err(e)
            }
        }
    }

    /// Удаляет отчёты старше [`RETENTION_DAYS`] (по времени изменения), затем самые старые сверх [`MAX_REPORTS`] файлов и [`MAX_DIR_BYTES`] байт.
    /// Возвращает число удалённых.
    pub fn prune(&self, now: SystemTime) -> io::Result<usize> {
        self.prune_to(now, MAX_REPORTS, MAX_DIR_BYTES)
    }

    fn prune_to(&self, now: SystemTime, max: usize, max_bytes: u64) -> io::Result<usize> {
        self.check_dir()?;
        let limit = Duration::from_secs(RETENTION_DAYS * 86_400);
        let mut n = 0;
        let mut kept = Vec::new();
        for (at, len, path) in self.files()? {
            if at.checked_add(limit).is_some_and(|t| t < now) {
                n += usize::from(fs::remove_file(path).is_ok());
            } else {
                kept.push((at, len, path));
            }
        }
        let extra = kept.len().saturating_sub(max);
        let mut total: u64 = kept.iter().skip(extra).map(|k| k.1).sum();
        for (i, (_, len, path)) in kept.into_iter().enumerate() {
            // Самые старые — пока не уложимся и в число файлов, и в объём.
            if i < extra || total > max_bytes {
                if fs::remove_file(path).is_ok() {
                    n += 1;
                    if i >= extra {
                        total = total.saturating_sub(len);
                    }
                }
            } else {
                break;
            }
        }
        Ok(n)
    }

    /// Страница истории для экспорта (T-0044): отчёты от старых к новым (по времени изменения, как в [`Self::prune`]),
    /// начиная с файла номер `offset`, пока сумма размеров прочитанных файлов не больше `budget` (хотя бы один файл).
    /// Файл читает [`read_report`] (не ссылка, предел документа, `parse_scan_report`); файл, который не разобрался
    /// (старая схема, порча, больше предела документа), пропускается — номер страницы идёт по файлам.
    /// Отчёты — такие, какими их видит учётная запись `viewer` (SID клиента, [`OwnedReport::for_viewer`]).
    /// ponytail: файлы перечисляются заново на каждой странице; появился или удалён файл между страницами — отчёт
    /// может повториться или выпасть (клиент убирает повторы по `report_id`). Снимок списка — если это станет заметно.
    pub fn page(&self, viewer: &str, offset: usize, budget: usize) -> io::Result<HistoryPage> {
        self.check_dir()?;
        let files: Vec<_> = self
            .files()?
            .into_iter()
            .filter(|f| !f.2.extension().is_some_and(|x| x == "tmp"))
            .collect();
        let (mut reports, mut used, mut i) = (Vec::new(), 0u64, offset);
        while let Some((_, len, path)) = files.get(i) {
            if i > offset && used + len > budget as u64 {
                break;
            }
            used += len;
            if let Some(r) = read_report(path) {
                reports.push((i, r.for_viewer(viewer)));
            }
            i += 1;
        }
        Ok(HistoryPage {
            reports,
            total: files.len(),
            next: (i < files.len()).then_some(i),
        })
    }

    /// Наши файлы (без ссылок и чужих имён): время изменения, размер, путь — от старых к новым.
    fn files(&self) -> io::Result<Vec<(SystemTime, u64, PathBuf)>> {
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            let e = e?;
            if !e.file_name().to_str().is_some_and(is_ours) || !e.file_type()?.is_file() {
                continue; // чужое и ссылки (symlink/junction) не следуем и не трогаем
            }
            let m = e.metadata()?;
            out.push((m.modified()?, m.len(), e.path()));
        }
        out.sort();
        Ok(out)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    /// Сохранённые отчёты (`report-<uuid>.json`, только обычные файлы): путь, время изменения, размер.
    pub fn reports(&self) -> io::Result<Vec<(PathBuf, SystemTime, u64)>> {
        self.check_dir()?;
        let mut out = Vec::new();
        for e in fs::read_dir(&self.dir)? {
            let e = e?;
            let name = e.file_name();
            let ours = name
                .to_str()
                .is_some_and(|n| is_ours(n) && n.ends_with(".json"));
            if ours && e.file_type()?.is_file() {
                let m = e.metadata()?;
                out.push((e.path(), m.modified()?, m.len()));
            }
        }
        Ok(out)
    }

    /// Удаляет все отчёты (история по запросу пользователя; `baseline.json` и чужие файлы не трогаются).
    /// Возвращает `(удалено, не удалось)`. Удаляет только внутри каталога данных: `GuardianAI` и `reports`
    /// удерживаются по дескриптору (как `logs` журналом), а каждый файл проверяется и удаляется по своему дескриптору.
    /// Каталог не прошёл проверку — ничего не удалено. `save`, `prune` и `reports` выполняются с правами службы и
    /// каталог не удерживают; `has_reports` только читает имена.
    pub fn clear(&self) -> io::Result<(usize, usize)> {
        self.clear_then(|| ())
    }

    fn clear_then(&self, before_delete: impl FnOnce()) -> io::Result<(usize, usize)> {
        let (_data, reports) = hold(&self.dir)?;
        before_delete();
        let (mut removed, mut failed) = (0, 0);
        for e in fs::read_dir(&self.dir)? {
            let e = e?;
            if e.file_name().to_str().is_some_and(is_ours) {
                if remove_in(&reports, &e.path()) {
                    removed += 1;
                } else {
                    failed += 1;
                }
            }
        }
        Ok((removed, failed))
    }
}

/// Удерживает `GuardianAI` и каталог данных `dir` прямо в нём: оба — обычные каталоги, не ссылки; пока дескрипторы
/// открыты, подменить их нельзя.
pub(crate) fn hold(dir: &Path) -> io::Result<(fs::File, fs::File)> {
    let refused = || bad("каталог данных — не обычный каталог");
    let parent = dir.parent().ok_or_else(refused)?;
    let data = pin(parent).ok_or_else(refused)?;
    let held = pin(dir).ok_or_else(refused)?;
    // Конечный путь `GuardianAI` — ровно ожидаемый (как `open_exact` в update.rs): выше тоже нет ссылок.
    if !is_at(&data, parent) || !child_of(&held, &data) {
        return Err(refused());
    }
    Ok((data, held))
}

/// Удаляет файл по дескриптору, если это обычный файл с одной жёсткой ссылкой прямо в удерживаемом `dir`
/// (открыт без перехода по ссылке).
#[cfg(windows)]
pub(crate) fn remove_in(dir: &fs::File, path: &Path) -> bool {
    use std::os::windows::fs::OpenOptionsExt;
    let Ok(f) = OpenOptions::new()
        .access_mode(0x0001_0000 | 0x80) // DELETE | FILE_READ_ATTRIBUTES
        .share_mode(0x1 | 0x2 | 0x4) // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        .custom_flags(0x0020_0000) // OPEN_REPARSE_POINT
        .open(path)
    else {
        return false;
    };
    crate::log::is_plain_file(&f) && child_of(&f, dir) && crate::journal::delete_on_close(&f)
}

// ponytail: на Unix (только тесты, продукт — Windows) проверка и удаление по пути не атомарны.
#[cfg(unix)]
pub(crate) fn remove_in(_dir: &fs::File, path: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    fs::symlink_metadata(path).is_ok_and(|m| m.is_file() && m.nlink() == 1)
        && fs::remove_file(path).is_ok()
}

/// Делает файл пустым, если его нельзя удалить (кто-то держит его открытым без права удаления). Проверки — как у
/// [`remove_in`].
pub(crate) fn blank_in(dir: &fs::File, path: &Path) -> bool {
    let mut o = OpenOptions::new();
    o.write(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        o.custom_flags(0x0020_0000); // OPEN_REPARSE_POINT
    }
    // ponytail: на Unix (только тесты) проверка ссылки не атомарна с открытием.
    #[cfg(unix)]
    if fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
        return false;
    }
    o.open(path).is_ok_and(|f| {
        crate::log::is_plain_file(&f)
            && child_of(&f, dir)
            && f.set_len(0).and_then(|()| f.sync_all()).is_ok()
    })
}

#[cfg(windows)]
use crate::journal::child_of;

/// Конечный путь открытого каталога совпадает с `path`.
#[cfg(windows)]
fn is_at(f: &fs::File, path: &Path) -> bool {
    crate::update::final_path(f).is_some_and(|p| crate::update::same_path(&p, path))
}

// ponytail: на Unix (только тесты) сверка по пути, не по дескриптору.
#[cfg(unix)]
fn is_at(_: &fs::File, path: &Path) -> bool {
    fs::canonicalize(path).is_ok_and(|p| p == path)
}

// ponytail: на Unix (только тесты) вложенность по дескрипторам не проверяется; ссылки отсекает `pin`.
#[cfg(unix)]
fn child_of(_: &fs::File, _: &fs::File) -> bool {
    true
}

/// Читает отчёт с диска. Содержимое — недоверенный вход, несмотря на ACL каталога: только обычный файл (не ссылка),
/// не больше предела документа, разбор и проверка те же, что у IPC (`parse_scan_report`, в нём `validate()`).
/// Это единственное место службы, где отчёт (и события в нём) разбирается из строки. `None` — не прочитан.
/// Файл прежнего формата (без владельца) читается с неизвестным владельцем.
pub fn read_report(path: &Path) -> Option<OwnedReport> {
    let f = crate::log::open_checked(path, false)?;
    let mut text = String::new();
    let limit = (MAX_DOCUMENT_BYTES + OWNER_BYTES) as u64;
    f.take(limit + 1).read_to_string(&mut text).ok()?;
    if text.len() as u64 > limit {
        return None;
    }
    if let Ok(s) = serde_json::from_str::<Stored>(&text) {
        let owner = Owner::new(Some(s.owner_sid), s.foreign_events);
        return Some(OwnedReport::new(s.report, owner));
    }
    parse_scan_report(&text)
        .ok()
        .or_else(|| parse_scan_report(&with_reasons(&text)?).ok())
        .map(OwnedReport::from)
}

/// Отчёт 2.0, записанный до появления `incomplete_reasons`: каждому неполному компоненту — `source_unread`
/// (не `user_profile_unread`: что именно не прочиталось, неизвестно). Прочее — `None`.
fn with_reasons(text: &str) -> Option<String> {
    let mut v: serde_json::Value = serde_json::from_str(text).ok()?;
    let o = v.as_object_mut()?;
    if o.get("schema_version")? != "2.0" || o.contains_key("incomplete_reasons") {
        return None;
    }
    let reasons: Vec<_> = o
        .get("incomplete_components")?
        .as_array()?
        .iter()
        .map(|c| serde_json::json!({ "component": c, "reason": "source_unread" }))
        .collect();
    o.insert("incomplete_reasons".into(), reasons.into());
    serde_json::to_string(&v).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::{
        parse_scan_report, InfectionAssessment, ReportStatus, SchemaVersion,
    };

    fn report(id: &str) -> ScanReport {
        ScanReport::new(
            SchemaVersion::V20,
            id.into(),
            "2026-12-20T10:05:00Z".into(),
            100,
            ReportStatus::Ok,
            vec![],
            vec![],
            vec![],
            vec![],
            vec![],
            InfectionAssessment::NotAssessed,
            None,
            None,
            None,
            None,
        )
        .unwrap()
    }

    fn tmp(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guardian-store-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        crate::journal::tests::exact(d)
    }

    const ID: &str = "22222222-2222-4222-8222-222222222222";

    #[test]
    fn save_is_atomic_and_valid() {
        let d = tmp("save");
        let s = ReportStore::new(&d);
        let p = s.save(&report(ID)).unwrap();
        assert_eq!(p.file_name().unwrap(), format!("report-{ID}.json").as_str());
        assert_eq!(
            parse_scan_report(&fs::read_to_string(&p).unwrap()).unwrap(),
            report(ID)
        );
        // Повторная запись заменяет файл; временных файлов не остаётся.
        s.save(&report(ID)).unwrap();
        let names: Vec<_> = fs::read_dir(&d)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names.len(), 1);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn missing_dir_is_not_created() {
        let d = tmp("missing").join("nope");
        assert!(ReportStore::new(&d).save(&report(ID)).is_err());
        assert!(!d.exists());
    }

    #[test]
    fn leftover_tmp_is_not_overwritten() {
        let d = tmp("tmpfile");
        let t = d.join(format!("report-{ID}.json.tmp"));
        fs::write(&t, "чужое").unwrap();
        assert!(ReportStore::new(&d).save(&report(ID)).is_err());
        assert_eq!(fs::read_to_string(&t).unwrap(), "чужое");
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn old_schema_report_is_skipped_and_pruned_not_fatal() {
        let d = tmp("old-schema");
        let s = ReportStore::new(&d);
        let old_json =
            r#"{"schema_version":"1.0","report_id":"44444444-4444-4444-8444-444444444444"}"#;
        assert!(parse_scan_report(old_json).is_err());
        let old = d.join("report-44444444-4444-4444-8444-444444444444.json");
        let fresh = d.join("report-55555555-5555-4555-8555-555555555555.json");
        fs::write(&old, old_json).unwrap();
        fs::write(&fresh, old_json).unwrap();
        let now = SystemTime::now();
        fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(now - Duration::from_secs((RETENTION_DAYS + 1) * 86_400))
            .unwrap();
        // Сохранение нового отчёта и prune не падают из-за файлов версии 1.0.
        s.save(&report(ID)).unwrap();
        assert_eq!(s.prune(now).unwrap(), 1);
        assert!(!old.exists() && fresh.exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn prune_removes_only_old_own_reports() {
        let d = tmp("prune");
        let s = ReportStore::new(&d);
        let old = s.save(&report(ID)).unwrap();
        let new = s
            .save(&report("33333333-3333-4333-8333-333333333333"))
            .unwrap();
        let other = d.join("notes.json");
        fs::write(&other, "x").unwrap();
        let now = SystemTime::now();
        fs::File::options()
            .write(true)
            .open(&old)
            .unwrap()
            .set_modified(now - Duration::from_secs((RETENTION_DAYS + 1) * 86_400))
            .unwrap();
        fs::File::options()
            .write(true)
            .open(&other)
            .unwrap()
            .set_modified(now - Duration::from_secs((RETENTION_DAYS + 1) * 86_400))
            .unwrap();
        assert_eq!(s.prune(now).unwrap(), 1);
        assert!(!old.exists() && new.exists() && other.exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn page_reads_history_oldest_first_within_budget_and_skips_unreadable() {
        let d = tmp("page");
        let s = ReportStore::new(&d);
        let now = SystemTime::now();
        let ids = [
            "44444444-4444-4444-8444-444444444444",
            "33333333-3333-4333-8333-333333333333",
            "55555555-5555-4555-8555-555555555555",
        ];
        let age = |p: &Path, hours: u64| {
            fs::File::options()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(now - Duration::from_secs(hours * 3600))
                .unwrap()
        };
        for (i, id) in ids.iter().enumerate() {
            age(&s.save(&report(id)).unwrap(), 10 - i as u64);
        }
        // Испорченный отчёт (второй по времени), остаток записи и чужой файл.
        let broken = d.join("report-66666666-6666-4666-8666-666666666666.json");
        fs::write(&broken, r#"{"schema_version":"2.0","anonymized":true}"#).unwrap();
        age(&broken, 9);
        fs::write(d.join(format!("report-{ID}.json.tmp")), "x").unwrap();
        fs::write(d.join("notes.json"), "x").unwrap();

        let all = s.page("", 0, usize::MAX).unwrap();
        let got: Vec<_> = all
            .reports
            .iter()
            .map(|(i, r)| (*i, r.report_id().to_owned()))
            .collect();
        assert_eq!(
            got,
            vec![
                (0, ids[0].to_owned()),
                (2, ids[1].to_owned()),
                (3, ids[2].to_owned())
            ]
        );
        assert_eq!((all.total, all.next), (4, None));
        // Бюджет меньше одного файла — по файлу на страницу; испорченный файл даёт пустую страницу, а не конец.
        let (mut offset, mut pages) = (Some(0), vec![]);
        while let Some(o) = offset {
            let p = s.page("", o, 1).unwrap();
            pages.push(p.reports.len());
            offset = p.next;
        }
        assert_eq!(pages, vec![1, 0, 1, 1]);
        assert_eq!(s.page("", 9, usize::MAX).unwrap().reports.len(), 0);
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn prune_keeps_at_most_max_reports_dropping_the_oldest() {
        let d = tmp("prune-cap");
        let s = ReportStore::new(&d);
        let now = SystemTime::now();
        let name = |i: u64| d.join(format!("report-{i:08x}-1111-4111-8111-111111111111.json"));
        for i in 0..8 {
            fs::write(name(i), "x").unwrap();
            fs::File::options()
                .write(true)
                .open(name(i))
                .unwrap()
                .set_modified(now - Duration::from_secs((8 - i) * 60))
                .unwrap();
        }
        assert_eq!(s.prune_to(now, 5, u64::MAX).unwrap(), 3);
        assert!(!name(0).exists() && !name(2).exists() && name(3).exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn prune_keeps_dir_under_byte_cap_dropping_the_oldest() {
        let d = tmp("prune-bytes");
        let s = ReportStore::new(&d);
        let now = SystemTime::now();
        let name = |i: u64| d.join(format!("report-{i:08x}-1111-4111-8111-111111111111.json"));
        for i in 0..6 {
            fs::write(name(i), [b'x'; 10]).unwrap();
            fs::File::options()
                .write(true)
                .open(name(i))
                .unwrap()
                .set_modified(now - Duration::from_secs((6 - i) * 60))
                .unwrap();
        }
        // 60 байт при пределе 35: остаются три самых новых (30 байт).
        assert_eq!(s.prune_to(now, 100, 35).unwrap(), 3);
        assert!(!name(2).exists() && name(3).exists() && name(5).exists());
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn prune_removes_old_leftover_tmp_only_by_strict_name() {
        let d = tmp("prune-tmp");
        let s = ReportStore::new(&d);
        let old_tmp = d.join(format!("report-{ID}.json.tmp"));
        let fresh_tmp = d.join("report-33333333-3333-4333-8333-333333333333.json.tmp");
        let foreign = [
            d.join("report-x.json.tmp"),
            d.join("other.tmp"),
            d.join(format!("report-{ID}.tmp")),
        ];
        for f in [&old_tmp, &fresh_tmp].into_iter().chain(foreign.iter()) {
            fs::write(f, "x").unwrap();
        }
        let now = SystemTime::now();
        let old = now - Duration::from_secs((RETENTION_DAYS + 1) * 86_400);
        for f in [&old_tmp].into_iter().chain(foreign.iter()) {
            fs::File::options()
                .write(true)
                .open(f)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        assert_eq!(s.prune(now).unwrap(), 1);
        assert!(!old_tmp.exists() && fresh_tmp.exists() && foreign.iter().all(|f| f.exists()));
        fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn prune_does_not_follow_links() {
        let d = tmp("prune-link");
        let target = tmp("prune-link-target").join("secret");
        fs::write(&target, "x").unwrap();
        let link = d.join(format!("report-{ID}.json.tmp"));
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let far = SystemTime::now() + Duration::from_secs((RETENTION_DAYS + 1) * 86_400);
        assert_eq!(ReportStore::new(&d).prune(far).unwrap(), 0);
        assert!(target.exists() && link.symlink_metadata().is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_dir_is_refused() {
        let real = tmp("real");
        let link = tmp("link").join("l");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert!(ReportStore::new(&link).save(&report(ID)).is_err());
        assert_eq!(fs::read_dir(&real).unwrap().count(), 0);
    }

    /// Отчёт 2.0 без `incomplete_reasons` читается с `source_unread`; прочий мусор и чужая версия — нет.
    #[test]
    fn legacy_report_without_reasons_reads_as_source_unread() {
        let d = tmp("legacy");
        let s = ReportStore::new(&d);
        let p = s.save(&report(ID)).unwrap();
        let mut v: serde_json::Value = serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        let o = v.as_object_mut().unwrap();
        o.remove("incomplete_reasons");
        o.insert(
            "incomplete_components".into(),
            serde_json::json!(["autostart", "program"]),
        );
        fs::write(&p, v.to_string()).unwrap();
        let r = read_report(&p).expect("старый отчёт читается");
        let got: Vec<_> = r
            .whole()
            .incomplete_reasons()
            .iter()
            .map(|g| (g.component(), g.reason()))
            .collect();
        use guardian_shared_types::{Component, IncompleteReason::SourceUnread};
        assert_eq!(
            got,
            [
                (Component::Autostart, SourceUnread),
                (Component::Program, SourceUnread)
            ]
        );
        for bad in [
            "",
            "{",
            "[]",
            r#"{"schema_version":"1.0","incomplete_components":[]}"#,
        ] {
            fs::write(&p, bad).unwrap();
            assert!(read_report(&p).is_none(), "{bad}");
        }
        fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn clear_removes_only_own_reports() {
        let d = tmp("clear");
        let s = ReportStore::new(&d);
        s.save(&report(ID)).unwrap();
        fs::write(d.join(format!("report-{ID}.json.tmp")), "x").unwrap();
        fs::write(d.join("baseline.json"), "x").unwrap();
        fs::write(d.join("notes.txt"), "x").unwrap();
        let names = || -> Vec<_> {
            let list = fs::read_dir(&d).unwrap();
            list.map(|e| e.unwrap().file_name()).collect()
        };
        let first = s.clear().unwrap();
        assert_eq!(first, (2, 0), "в каталоге: {:?}", names());
        let second = s.clear().unwrap();
        assert_eq!(second, (0, 0), "в каталоге: {:?}", names());
        assert!(d.join("baseline.json").exists() && d.join("notes.txt").exists());
        fs::remove_dir_all(d).unwrap();
    }

    /// Отчёт открыт другим процессом (антивирус, индексатор) с разрешённым удалением: повторная очистка его уже не
    /// видит и не считает сбоем.
    #[cfg(windows)]
    #[test]
    fn clear_removes_report_opened_by_another_process() {
        let d = tmp("clear-open");
        let s = ReportStore::new(&d);
        s.save(&report(ID)).unwrap();
        // File::open по умолчанию разрешает и удаление (FILE_SHARE_DELETE).
        let other = fs::File::open(d.join(format!("report-{ID}.json"))).unwrap();
        assert_eq!(s.clear().unwrap(), (1, 0));
        assert_eq!(s.clear().unwrap(), (0, 0));
        drop(other);
        fs::remove_dir_all(d).unwrap();
    }

    /// Ссылка на месте `GuardianAI` или `reports`: удаление отказывает, файлы за ссылкой целы.
    #[test]
    fn clear_refuses_linked_data_or_reports_dir() {
        for linked in ["GuardianAI", "reports"] {
            let base = tmp(&format!("clear-link-{linked}"));
            let (data, other) = (base.join("GuardianAI"), base.join("other"));
            let reports = data.join("reports");
            let kept = if linked == "reports" {
                fs::create_dir_all(&data).unwrap();
                fs::create_dir_all(&other).unwrap();
                crate::journal::tests::link_dir(&other, &reports);
                other.join(format!("report-{ID}.json"))
            } else {
                fs::create_dir_all(other.join("reports")).unwrap();
                crate::journal::tests::link_dir(&other, &data);
                other.join("reports").join(format!("report-{ID}.json"))
            };
            fs::write(&kept, "x").unwrap();
            assert!(ReportStore::new(&reports).clear().is_err(), "{linked}");
            assert!(kept.exists(), "{linked}: за ссылкой ничего не удалено");
            let link = if linked == "reports" { &reports } else { &data };
            let _ = fs::remove_dir(link).or_else(|_| fs::remove_file(link));
            let _ = fs::remove_dir_all(&base);
        }
    }

    /// Ссылка выше `GuardianAI` (на месте `%ProgramData%`): конечный путь `GuardianAI` не совпал с ожидаемым — отказ.
    #[test]
    fn clear_refuses_link_above_data_dir() {
        let base = tmp("clear-above");
        let (real, link) = (base.join("real"), base.join("link"));
        let reports = real.join("GuardianAI").join("reports");
        fs::create_dir_all(&reports).unwrap();
        crate::journal::tests::link_dir(&real, &link);
        let kept = reports.join(format!("report-{ID}.json"));
        fs::write(&kept, "x").unwrap();
        let via_link = ReportStore::new(link.join("GuardianAI").join("reports"));
        assert!(via_link.clear().is_err());
        assert!(kept.exists(), "за ссылкой ничего не удалено");
        assert_eq!(ReportStore::new(&reports).clear().unwrap(), (1, 0));
        let _ = fs::remove_dir(&link).or_else(|_| fs::remove_file(&link));
        let _ = fs::remove_dir_all(&base);
    }

    /// Файл с двумя жёсткими ссылками (и файл-ссылка на Unix) не удаляется и считается сбоем.
    #[test]
    fn clear_counts_linked_files_as_failures_and_keeps_them() {
        let base = tmp("clear-hl");
        let d = base.join("reports");
        fs::create_dir_all(&d).unwrap();
        let other = base.join("other.txt");
        fs::write(&other, "x").unwrap();
        let hl = d.join(format!("report-{ID}.json"));
        fs::hard_link(&other, &hl).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&other, d.join(format!("report-{ID}.json.tmp"))).unwrap();
        let expect = (0, if cfg!(unix) { 2 } else { 1 });
        assert_eq!(ReportStore::new(&d).clear().unwrap(), expect);
        assert!(hl.exists() && other.exists());
        fs::remove_dir_all(base).unwrap();
    }

    /// Во время удаления `reports` удерживается: переименовать его нельзя, удаляются только файлы самого каталога.
    #[cfg(windows)]
    #[test]
    fn reports_dir_stays_in_place_during_clear() {
        let base = tmp("clear-pinned");
        let (reports, other) = (base.join("GuardianAI").join("reports"), base.join("other"));
        fs::create_dir_all(&reports).unwrap();
        fs::create_dir_all(&other).unwrap();
        let (ours, theirs) = (
            reports.join(format!("report-{ID}.json")),
            other.join(format!("report-{ID}.json")),
        );
        fs::write(&ours, "x").unwrap();
        fs::write(&theirs, "x").unwrap();
        let moved = base.join("GuardianAI").join("reports.old");
        let got = ReportStore::new(&reports).clear_then(|| {
            if fs::rename(&reports, &moved).is_ok() {
                crate::journal::tests::link_dir(&other, &reports);
            }
        });
        let renamed = moved.exists();
        if renamed {
            let _ = fs::remove_dir(&reports);
        }
        assert!(theirs.exists(), "за ссылкой ничего не удалено");
        assert!(!renamed, "каталог удержан");
        assert_eq!(got.unwrap(), (1, 0));
        assert!(!ours.exists());
        fs::remove_dir_all(base).unwrap();
    }
}
