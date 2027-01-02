//! Обновления программы в службе (T-0116, ADR 0003): согласие на проверку, скачивание по расписанию, состояние для
//! десктопа. **Служба ничего не ставит**: проверяет и запускает установку только `guardian-agent.exe update` (`update.rs`)
//! после согласия человека в окне UAC — на каждое обновление отдельно, и этой проверке служба не нужна и не верится.
// data-inventory: DI-027 (docs/DATA_INVENTORY.md)
//!
//! - **Согласие.** Пока в каталоге нет файла [`CONSENT`], нет ни одного запроса; он проверяется перед каждым запросом, на
//!   каждой части ответа и перед каждой заменой файла. Создаёт и удаляет его только `guardian-fix.exe` после окна UAC
//!   (`actions::run_consent`), служба только читает. Отозвал — скачанное удаляется в течение минуты.
//! - **Запросы** — `GET` постоянных имён с вшитого адреса ([`HOST`] и [`PATH`], выпуск на GitHub) общим клиентом: без
//!   версии, идентификатора устройства и параметров. GitHub отвечает одним перенаправлением на узел файлов; оно
//!   принимается только по правилу [`redirect_target`] (T-0210). Вшитых ключей нет (как сейчас) — запросов тоже нет.
//! - **Порядок.** Манифест проверен (`update_manifest::accept`) → его номер запомнен → манифест и подписи на диске → пакеты
//!   других версий удалены → пакет скачан во временный файл, размер и SHA-256 сошлись → переименован. Не сошлись — удалён.
//!   Отозванный выпуск так перестаёт предлагаться, даже если новый пакет не скачался.
//! - **Сорванная установка** состояние службы не меняет: прежнюю версию возвращает Windows Installer
//!   (`installer/README.md`), она снова видит тот же проверенный пакет, и пользователь может повторить.

use crate::clock;
use crate::cloud_client::{Endpoint, NetError};
use crate::threat_data::open;
use crate::update_manifest::{self as manifest, Record, Release, ReleaseKey, Version};
use guardian_shared_types::{UpdateChecks, UpdateResult, UpdateStatus};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// Адрес файлов обновлений (ADR 0003, вопросы 6 и 7). Вшит в сборку: ни настройки, ни переменной среды для него нет.
pub const HOST: &str = "https://github.com";
/// Выпуск с постоянным тегом, отдельный от выпусков с установщиком для людей: счётчики скачиваний не смешиваются.
/// Не `releases/latest/download/`: там два перенаправления. Имя файла только дописывается.
pub const PATH: &str = "/y5dev/guardian-ai/releases/download/app-updates/";
/// Узлы, с которых GitHub отдаёт файлы выпусков: нынешний и запасной (прежний). Имя сверяется целиком: на других узлах
/// `githubusercontent.com` лежит то, что публикуют сами пользователи GitHub.
const FILE_HOSTS: [&str; 2] = [
    "release-assets.githubusercontent.com",
    "objects.githubusercontent.com",
];

/// Согласие на проверку обновлений. Имена [`CONSENT`] и [`STATE`] есть в шаблоне файлов `updates` у install-service.ps1 и uninstall-service.ps1.
pub use crate::threat_data::CONSENT;
/// Единственное содержимое, которое считается согласием: обрыв записи согласием не станет.
pub const CONSENT_TEXT: &str = "guardian update checks consent 1\n";
/// Память службы.
const STATE: &str = "state.json";
const MAX_STATE: u64 = 4096;
const DAY: u64 = 86_400;
/// Дальше время не записать в формате схемы (год из четырёх цифр).
const YEAR_10000: u64 = 253_402_300_800;
const TICK: Duration = Duration::from_secs(60);
const RETRY: Duration = Duration::from_secs(3600);
/// Предел загрузки одного файла.
const FILE_TIME: Duration = Duration::from_secs(3600);
/// Сколько места на диске оставить сверх пакета.
const DISK_RESERVE: u64 = 1 << 30;

pub type Chunk<'a> = &'a mut dyn FnMut(&[u8]) -> Result<(), NetError>;
/// `GET` файла с этим именем: тело ответа 200 — частями в `sink`, не больше предела. В службе — [`web`], в тестах — подделка.
pub type Get<'a> = dyn Fn(&str, u64, Chunk) -> Result<u16, NetError> + 'a;

/// Рабочая загрузка: тот же клиент WinHTTP, что и у облака (T-0146), но с одним перенаправлением.
#[cfg(windows)]
pub fn web(name: &str, limit: u64, sink: Chunk) -> Result<u16, NetError> {
    let ep = Endpoint::parse(HOST);
    let client = ep.as_ref().and_then(crate::winhttp::WinHttp::new);
    client.ok_or(NetError::Network)?.get_via_redirect(
        &format!("{PATH}{name}"),
        limit,
        sink,
        &redirect_target,
    )
}

/// Куда можно перейти по `Location`: `https://`, узел из [`FILE_HOSTS`], без порта и данных входа, с путём.
/// Остальное — отказ. В пути бывает подпись GitHub, поэтому адрес не пишется ни в журнал, ни в ошибку.
pub fn redirect_target(location: &str) -> Option<(Endpoint, String)> {
    let rest = location.strip_prefix("https://")?;
    let (host, path) = rest.split_at(rest.find('/')?);
    let path_ok = path
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'#' | b'\\'));
    let ep = Endpoint {
        host: host.to_owned(),
        port: 443,
    };
    (path_ok && FILE_HOSTS.contains(&host)).then(|| (ep, path.to_owned()))
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(deny_unknown_fields)]
struct State {
    /// Последний принятый манифест (своя память, отдельно от `update`).
    record: Option<Record>,
    /// Последняя удачная проверка, секунды Unix.
    confirmed: Option<u64>,
}

/// Почему проверка не удалась; в журнал идёт только [`Fail::line`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fail {
    /// Согласие отозвано или служба останавливается.
    Stopped,
    /// В сборке нет ключей выпуска: принять нечего, запроса не было.
    NoKeys,
    Network,
    /// Перенаправление не по правилу [`redirect_target`] или второе подряд: возможно, GitHub сменил узел файлов.
    Redirect,
    /// Ответ не 200.
    Status,
    Manifest(manifest::Reject),
    /// Размер или SHA-256 пакета не сошлись с манифестом; пакет удалён.
    Package,
    Disk,
}

impl Fail {
    fn line(self) -> &'static str {
        match self {
            Self::Stopped => "update: check stopped",
            Self::NoKeys => "update: no release keys in this build, nothing is requested",
            Self::Network => "update: check failed (network)",
            Self::Redirect => "update: check failed (redirect refused)",
            Self::Status => "update: check failed (server response)",
            Self::Manifest(_) => "update: check failed (manifest rejected)",
            Self::Package => "update: package rejected and removed",
            Self::Disk => "update: check failed (disk)",
        }
    }
}

fn disk(_: io::Error) -> Fail {
    Fail::Disk
}

/// Память и файлы службы в каталоге `updates`.
pub struct Updates {
    dir: PathBuf,
    keys: Vec<ReleaseKey>,
    current: Version,
    memory: Mutex<State>,
}

/// `%ProgramData%\GuardianAI\updates` по известной папке Windows (`update::known_folder`), как у помощника и `cloud_auth`, а
/// не по переменной окружения. Создаёт установщик с тем же ACL, что у отчётов. `None` — папку узнать не удалось:
/// согласия и загрузки нет.
#[cfg(windows)]
pub fn default_dir() -> Option<PathBuf> {
    Some(crate::cloud_auth::store::CredentialStore::default_dir()?.join("updates"))
}

/// Дано ли согласие: файл на месте, обычный и с ожидаемым содержимым. Любое сомнение — «нет».
pub fn consented(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir() && !m.file_type().is_symlink())
        && small(&dir.join(CONSENT), 256).is_some_and(|t| t == CONSENT_TEXT.as_bytes())
}

fn small(path: &Path, limit: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let f = open(path)?;
    f.take(limit + 1).read_to_end(&mut out).ok()?;
    (out.len() as u64 <= limit).then_some(out)
}

fn is_signature(name: &str) -> bool {
    name.strip_prefix(manifest::MANIFEST_NAME)
        .and_then(|n| n.strip_prefix('.')?.strip_suffix(".minisig"))
        .is_some_and(manifest::valid_key_name)
}

fn is_package(name: &str) -> bool {
    name.strip_prefix("GuardianAI-")
        .and_then(|n| n.strip_suffix(".msi"))
        .is_some_and(|v| Version::parse(v).is_some())
}

/// Свободное место для службы в каталоге; не узнать — ноль.
#[cfg(windows)]
fn free_space(dir: &Path) -> u64 {
    use std::os::windows::ffi::OsStrExt;
    let path: Vec<u16> = dir.as_os_str().encode_wide().chain([0]).collect();
    let mut free = 0u64;
    // SAFETY: строка с нулём и число на стеке живут до конца вызова; остальные выходы не нужны (null).
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            path.as_ptr(),
            &mut free,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    if ok == 0 {
        0
    } else {
        free
    }
}

#[cfg(not(windows))]
fn free_space(_: &Path) -> u64 {
    u64::MAX
}

/// Размер и SHA-256 файла — ровно из манифеста.
fn matches(path: &Path, release: &Release) -> bool {
    let Some(f) = open(path) else {
        return false;
    };
    let (mut f, mut hash) = (f.take(release.size + 1), Sha256::new());
    let (mut buf, mut total) = (vec![0u8; 1 << 16], 0u64);
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total += n as u64;
                hash.update(&buf[..n]);
            }
            Err(_) => return false,
        }
    }
    total == release.size && hash.finalize()[..] == release.sha256
}

impl Updates {
    pub fn new(dir: PathBuf, keys: &[ReleaseKey], current: Version) -> Self {
        let state = small(&dir.join(STATE), MAX_STATE)
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        Self {
            dir,
            keys: keys.to_vec(),
            current,
            memory: Mutex::new(state),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.memory.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Дано ли согласие на проверку обновлений.
    pub fn allowed(&self) -> bool {
        consented(&self.dir)
    }

    fn tmp(&self, name: &str) -> io::Result<(File, PathBuf)> {
        let p = self.dir.join(format!("{name}.tmp"));
        if fs::symlink_metadata(&p).is_ok() {
            fs::remove_file(&p)?;
        }
        let f = OpenOptions::new().write(true).create_new(true).open(&p)?;
        Ok((f, p))
    }

    /// Запись через временный файл: прежний заменяется целиком или остаётся.
    fn write(&self, name: &str, data: &[u8]) -> io::Result<()> {
        let (mut f, tmp) = self.tmp(name)?;
        f.write_all(data).and_then(|()| f.sync_all())?;
        drop(f);
        fs::rename(tmp, self.dir.join(name))
    }

    fn save(&self, state: &State) -> io::Result<()> {
        self.write(STATE, &serde_json::to_vec(state)?)
    }

    /// Удаляет наши файлы обновлений (не [`STATE`], не [`CONSENT`] и не чужие), кроме тех, что оставляет `keep`.
    fn remove_except(&self, keep: impl Fn(&str) -> bool) -> io::Result<()> {
        for e in fs::read_dir(&self.dir)? {
            let e = e?;
            let name = e.file_name();
            let Some(name) = name.to_str() else { continue };
            let base = name.strip_suffix(".tmp").unwrap_or(name);
            let ours = base == manifest::MANIFEST_NAME || is_signature(base) || is_package(base);
            if ours && !keep(name) {
                fs::remove_file(e.path())?;
            }
        }
        Ok(())
    }

    /// Действующий манифест на диске: проверяется заново при каждом чтении (срок, номер, подпись).
    fn stored(&self, record: Option<&Record>, now: u64) -> Option<Release> {
        let raw = small(
            &self.dir.join(manifest::MANIFEST_NAME),
            manifest::MAX_MANIFEST_BYTES as u64,
        )?;
        let sigs: Vec<Option<String>> = self
            .keys
            .iter()
            .map(|k| {
                let path = self.dir.join(manifest::signature_name(k)?);
                String::from_utf8(small(&path, manifest::MAX_SIGNATURE_BYTES as u64)?).ok()
            })
            .collect();
        let sigs: Vec<_> = sigs.iter().map(Option::as_deref).collect();
        manifest::accept(&raw, &sigs, &self.keys, record, now).ok()
    }

    pub fn status(&self) -> UpdateStatus {
        self.status_at(clock::now_secs())
    }

    fn status_at(&self, now: u64) -> UpdateStatus {
        let (state, allowed) = (self.lock().clone(), self.allowed());
        let release = allowed
            .then(|| self.stored(state.record.as_ref(), manifest::trusted_now(now)))
            .flatten();
        let (result, version) = match release {
            // Больше суток без удачной проверки (сбой, отклонённое перенаправление) — уже не «обновлений нет».
            Some(r) if r.version <= self.current && self.due(now) => {
                (UpdateResult::Unconfirmed, None)
            }
            Some(r) if r.version <= self.current => (UpdateResult::UpToDate, None),
            // SHA-256 сверен при скачивании; перед установкой его заново сверяет `update`.
            Some(r)
                if open(&self.dir.join(&r.package))
                    .and_then(|f| f.metadata().ok())
                    .is_some_and(|m| m.len() == r.size) =>
            {
                (UpdateResult::Available, Some(r.version.to_string()))
            }
            _ => (UpdateResult::Unconfirmed, None),
        };
        let checks = if allowed {
            UpdateChecks::On
        } else {
            UpdateChecks::Off
        };
        UpdateStatus::new(
            checks,
            result,
            version,
            state.confirmed.filter(|&t| t < YEAR_10000).map(clock::utc),
        )
        .expect("версия и время — по формату схемы")
    }

    /// Пора ли проверять: раз в сутки. Время ушло назад — тоже пора.
    fn due(&self, now: u64) -> bool {
        let last = self.lock().confirmed;
        last.is_none_or(|t| t > now || now - t >= DAY)
    }
}

/// Один проход загрузки.
pub struct Check<'a> {
    pub updates: &'a Updates,
    pub get: &'a Get<'a>,
    /// Служба работает (не останавливается).
    pub running: &'a dyn Fn() -> bool,
}

impl Check<'_> {
    /// Изменение на диске — только пока есть согласие. Отозвали между проверкой и записью — файл удалит [`run`].
    fn commit<T>(&self, f: impl FnOnce(&mut State) -> io::Result<T>) -> Result<T, Fail> {
        let mut m = self.updates.lock();
        if !self.updates.allowed() || !(self.running)() {
            return Err(Fail::Stopped);
        }
        f(&mut m).map_err(disk)
    }

    fn remember(&self, f: impl FnOnce(&mut State)) -> Result<(), Fail> {
        self.commit(|state| {
            let mut next = state.clone();
            f(&mut next);
            self.updates.save(&next)?;
            *state = next;
            Ok(())
        })
    }

    fn fetch(&self, name: &str, limit: u64, out: &mut dyn Write) -> Result<u16, Fail> {
        self.fetch_until(Instant::now() + FILE_TIME, name, limit, out)
    }

    /// Срок — один на запрос и его перенаправление: перед вторым запросом клиент отдаёт сюда пустую часть.
    fn fetch_until(
        &self,
        deadline: Instant,
        name: &str,
        limit: u64,
        out: &mut dyn Write,
    ) -> Result<u16, Fail> {
        let go = || (self.running)() && self.updates.allowed();
        if !go() {
            return Err(Fail::Stopped);
        }
        let mut why = Fail::Network;
        let got = (self.get)(name, limit, &mut |b| {
            if !go() {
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
        got.map_err(|e| match e {
            NetError::Redirect => Fail::Redirect,
            _ => why,
        })
    }

    fn package(&self, release: &Release) -> Result<(), Fail> {
        let u = self.updates;
        if free_space(&u.dir) < release.size.saturating_add(DISK_RESERVE) {
            return Err(Fail::Disk);
        }
        let (mut f, tmp) = self.commit(|_| u.tmp(&release.package))?;
        let got = self
            .fetch(&release.package, release.size, &mut f)
            .and_then(|status| {
                f.sync_all().map_err(disk)?;
                if status != 200 {
                    Err(Fail::Status)
                } else if !matches(&tmp, release) {
                    Err(Fail::Package)
                } else {
                    Ok(())
                }
            });
        drop(f);
        let done =
            got.and_then(|()| self.commit(|_| fs::rename(&tmp, u.dir.join(&release.package))));
        if done.is_err() {
            // Непроверенное на диске не остаётся. Уже удалено при отзыве согласия — не ошибка.
            let _ = fs::remove_file(&tmp);
        }
        done
    }

    /// Забрать манифест и, если он предлагает версию новее, её пакет.
    pub fn pass(&self, now: u64) -> Result<(), Fail> {
        let u = self.updates;
        if u.keys.is_empty() {
            return Err(Fail::NoKeys);
        }
        let mut raw = Vec::new();
        let limit = manifest::MAX_MANIFEST_BYTES as u64;
        if self.fetch(manifest::MANIFEST_NAME, limit, &mut raw)? != 200 {
            return Err(Fail::Status);
        }
        // Подписи нет (404) — обычное дело: выпуск подписан не всеми ключами.
        let mut signed = Vec::new();
        for k in &u.keys {
            let name = manifest::signature_name(k).ok_or(Fail::NoKeys)?;
            let mut sig = Vec::new();
            let limit = manifest::MAX_SIGNATURE_BYTES as u64;
            let sig = match self.fetch(&name, limit, &mut sig)? {
                200 => String::from_utf8(sig).ok(),
                404 => None,
                _ => return Err(Fail::Status),
            };
            signed.push((name, sig));
        }
        let sigs: Vec<_> = signed.iter().map(|(_, s)| s.as_deref()).collect();
        let record = u.lock().record.clone();
        let time = manifest::trusted_now(now);
        let release = manifest::accept(&raw, &sigs, &u.keys, record.as_ref(), time)
            .map_err(Fail::Manifest)?;
        let newer = release.version > u.current;

        // С этого места прежний манифест (например, отозванного выпуска) уже не действует.
        self.remember(|s| s.record = Some(release.record.clone()))?;
        self.commit(|_| {
            for (name, sig) in &signed {
                if let Some(sig) = sig {
                    u.write(name, sig.as_bytes())?;
                }
            }
            u.write(manifest::MANIFEST_NAME, &raw)?;
            u.remove_except(|n| {
                n == manifest::MANIFEST_NAME
                    || signed.iter().any(|(s, sig)| s == n && sig.is_some())
                    || newer && n == release.package
            })
        })?;
        if newer && !matches(&u.dir.join(&release.package), &release) {
            self.package(&release)?;
        }
        self.remember(|s| s.confirmed = Some(now))
    }
}

/// Цикл службы: раз в минуту смотрит на согласие и расписание; согласие дали заново — проверяет сразу (скачанное удалено
/// при отзыве). `wait` ждёт до следующего раза; `false` — остановка.
pub fn run(c: &Check, mut wait: impl FnMut(Duration) -> bool, log: impl Fn(&'static str)) {
    let (mut retry, mut fails, mut idle) = (None::<Instant>, 0u32, false);
    loop {
        if !c.updates.allowed() {
            if !idle {
                idle = c.updates.remove_except(|_| false).is_ok();
                log(if idle {
                    "update: checks are not allowed, nothing is requested"
                } else {
                    "update: checks are not allowed, old files not removed"
                });
            }
            (retry, fails) = (None, 0);
        } else if idle
            || retry.map_or_else(|| c.updates.due(clock::now_secs()), |t| Instant::now() >= t)
        {
            idle = false;
            match c.pass(clock::now_secs()) {
                Ok(()) => {
                    (retry, fails) = (None, 0);
                    log("update: checked");
                }
                Err(e) => {
                    log(e.line());
                    retry = Some(Instant::now() + pause(fails));
                    fails += 1;
                }
            }
        } else {
            idle = false;
        }
        if !wait(TICK) {
            return;
        }
    }
}

/// Пауза после сбоя: час, дальше вдвое дольше, но не больше суток.
fn pause(fails: u32) -> Duration {
    (RETRY * 2u32.pow(fails.min(5))).min(Duration::from_secs(DAY))
}

/// Поток обновлений. `drop` — остановка: загрузка обрывается на ближайшей части ответа. Поток не ждём: запрос ограничен по
/// времени, а недокачанный файл удалит следующий проход.
#[cfg(windows)]
pub struct Worker {
    updates: std::sync::Arc<Updates>,
    stopped: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _wake: std::sync::mpsc::Sender<()>,
}

#[cfg(windows)]
impl Worker {
    pub fn shared(&self) -> std::sync::Arc<Updates> {
        self.updates.clone()
    }
}

#[cfg(windows)]
impl Drop for Worker {
    fn drop(&mut self) {
        self.stopped
            .store(true, std::sync::atomic::Ordering::Relaxed);
    }
}

/// Запускает поток обновлений службы. `None` — каталога данных не узнать.
#[cfg(windows)]
pub fn start(log: crate::log::Log) -> Option<Worker> {
    use std::sync::{atomic::AtomicBool, atomic::Ordering, mpsc, Arc};
    const CURRENT: &str = env!("CARGO_PKG_VERSION");
    let current = Version::parse(CURRENT).expect("версия крейта — x.y.z (тест update_manifest)");
    let updates = Arc::new(Updates::new(
        default_dir()?,
        manifest::RELEASE_KEYS,
        current,
    ));
    let stopped = Arc::new(AtomicBool::new(false));
    let (wake, sleep) = mpsc::channel::<()>();
    let (shared, flag) = (updates.clone(), stopped.clone());
    std::thread::spawn(move || {
        let check = Check {
            updates: &shared,
            get: &web,
            running: &|| !flag.load(Ordering::Relaxed),
        };
        let wait = |d| sleep.recv_timeout(d) == Err(mpsc::RecvTimeoutError::Timeout);
        run(&check, wait, |m| log.line(m));
    });
    Some(Worker {
        updates,
        stopped,
        _wake: wake,
    })
}

#[cfg(test)]
mod tests {
    //! Ключи создаются в тестах, «сервер» — словарь в памяти: наружу ни одного запроса.
    use super::*;
    use crate::update_manifest::tests::{key, TestKey};
    use std::cell::{Cell, RefCell};
    use std::collections::HashMap;

    const NOW: u64 = 1_801_526_400; // 2027-02-02T00:00:00Z
    const CURRENT: Version = Version(0, 3, 0);
    const SIG: &str = "release-v1.json.main.minisig";

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("guardian-upd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d
    }

    fn updates(dir: &Path, k: &TestKey) -> Updates {
        Updates::new(dir.to_path_buf(), &[k.release("main")], CURRENT)
    }

    /// То, что делает помощник после окна UAC.
    fn allow(dir: &Path, on: bool) {
        if on {
            fs::write(dir.join(CONSENT), CONSENT_TEXT).unwrap();
        } else {
            fs::remove_file(dir.join(CONSENT)).unwrap();
        }
    }

    /// Подделка сервера: файлы по именам и журнал запросов.
    #[derive(Default)]
    struct Server {
        files: RefCell<HashMap<String, Vec<u8>>>,
        asked: RefCell<Vec<String>>,
    }

    impl Server {
        fn publish(&self, k: &TestKey, seq: u64, version: &str, package: &[u8]) {
            let sha: String = Sha256::digest(package)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            let raw = format!(
                r#"{{"schema":1,"purpose":"guardian-app-release","sequence":{seq},"issued":"2027-02-01T00:00:00Z","expires":"2027-03-01T00:00:00Z","version":"{version}","package":{{"name":"GuardianAI-{version}.msi","size":{},"sha256":"{sha}"}}}}"#,
                package.len()
            );
            let mut f = self.files.borrow_mut();
            f.insert(SIG.into(), k.sign(raw.as_bytes()).into_bytes());
            f.insert(manifest::MANIFEST_NAME.into(), raw.into_bytes());
            f.insert(format!("GuardianAI-{version}.msi"), package.to_vec());
        }

        fn get(&self, name: &str, limit: u64, sink: Chunk) -> Result<u16, NetError> {
            self.asked.borrow_mut().push(name.into());
            let Some(body) = self.files.borrow().get(name).cloned() else {
                return Ok(404);
            };
            if body.len() as u64 > limit {
                return Err(NetError::TooLarge);
            }
            for part in body.chunks(4) {
                sink(part)?;
            }
            Ok(200)
        }

        fn pass(&self, u: &Updates) -> Result<(), Fail> {
            let get = |n: &str, l: u64, s: Chunk| self.get(n, l, s);
            let running = || true;
            Check {
                updates: u,
                get: &get,
                running: &running,
            }
            .pass(NOW)
        }
    }

    fn files(dir: &Path) -> Vec<String> {
        let mut v: Vec<_> = fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        v.sort();
        v
    }

    fn seen(u: &Updates) -> (UpdateChecks, UpdateResult, Option<String>) {
        let s = u.status_at(NOW);
        (s.checks(), s.result(), s.version().map(str::to_owned))
    }

    /// Критерий 1: без «да» — ни одного запроса: ни до ответа, ни после «нет», ни с испорченным файлом состояния.
    #[test]
    fn no_request_without_permission() {
        let (d, k, s) = (tmp("consent"), key(1), Server::default());
        s.publish(&k, 2027020101, "0.3.1", b"new package");
        let cycle = |u: &Updates| {
            let get = |n: &str, l: u64, c: Chunk| s.get(n, l, c);
            let (running, left) = (|| true, Cell::new(3));
            let check = Check {
                updates: u,
                get: &get,
                running: &running,
            };
            let wait = |_| {
                left.set(left.get() - 1);
                left.get() > 0
            };
            run(&check, wait, |_| ());
            assert_eq!(check.pass(NOW), Err(Fail::Stopped));
        };
        let u = updates(&d, &k);
        cycle(&u);
        assert_eq!(seen(&u).0, UpdateChecks::Off);
        for bad in [
            "",
            "1",
            CONSENT_TEXT.trim_end(),
            "guardian update checks consent 1\n\n",
        ] {
            fs::write(d.join(CONSENT), bad).unwrap();
            cycle(&u);
            assert_eq!(seen(&u).0, UpdateChecks::Off);
        }
        // Память службы согласием не бывает, что бы в ней ни было.
        fs::remove_file(d.join(CONSENT)).unwrap();
        fs::write(d.join(STATE), r#"{"checks":true}"#).unwrap();
        cycle(&updates(&d, &k));
        assert!(s.asked.borrow().is_empty(), "{:?}", s.asked);
        // Тот же цикл с согласием запрос делает: проверка выше не пустая.
        allow(&d, true);
        let get = |n: &str, l: u64, c: Chunk| s.get(n, l, c);
        let check = Check {
            updates: &u,
            get: &get,
            running: &|| true,
        };
        run(&check, |_| false, |_| ());
        assert!(!s.asked.borrow().is_empty());
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn answer_is_kept_and_withdrawal_removes_files() {
        let (d, k, s) = (tmp("answer"), key(1), Server::default());
        s.publish(&k, 2027020101, "0.3.1", b"new package");
        let u = updates(&d, &k);
        allow(&d, true);
        s.pass(&u).unwrap();
        fs::write(d.join("foreign.txt"), "x").unwrap();
        assert!(updates(&d, &k).allowed(), "ответ пережил перезапуск");
        allow(&d, false);
        // Отозвано: скачанное не предлагается сразу, а удаляет его ближайший проход цикла.
        let off = (UpdateChecks::Off, UpdateResult::Unconfirmed, None);
        assert_eq!(seen(&u), off);
        let before = s.asked.borrow().len();
        let get = |n: &str, l: u64, c: Chunk| s.get(n, l, c);
        let check = Check {
            updates: &u,
            get: &get,
            running: &|| true,
        };
        let step = Cell::new(0);
        let wait = |_| {
            step.set(step.get() + 1);
            if step.get() == 1 {
                assert_eq!(files(&d), ["foreign.txt", STATE]);
                assert_eq!(s.asked.borrow().len(), before);
                assert!(!updates(&d, &k).allowed(), "после перезапуска «да» нет");
                // Удачная проверка была только что, но файлов нет: новое согласие не ждёт суток.
                u.lock().confirmed = Some(clock::now_secs());
                allow(&d, true);
            }
            step.get() < 2
        };
        run(&check, wait, |_| ());
        assert!(s.asked.borrow().len() > before);
        let _ = fs::remove_dir_all(&d);
    }

    /// Отзыв посреди загрузки: следующая часть не принимается, на диске ничего не остаётся.
    #[test]
    fn withdrawal_stops_a_running_download() {
        let (d, k, s) = (tmp("midway"), key(1), Server::default());
        s.publish(&k, 2027020101, "0.3.1", b"new package");
        let u = updates(&d, &k);
        allow(&d, true);
        let parts = Cell::new(0);
        let get = |n: &str, l: u64, sink: Chunk| {
            s.get(n, l, &mut |b| {
                if n.ends_with(".msi") {
                    parts.set(parts.get() + 1);
                    if parts.get() == 2 {
                        allow(&d, false);
                    }
                }
                sink(b)
            })
        };
        let check = Check {
            updates: &u,
            get: &get,
            running: &|| true,
        };
        assert_eq!(check.pass(NOW), Err(Fail::Stopped));
        assert_eq!(parts.get(), 2);
        assert_eq!(
            files(&d),
            [manifest::MANIFEST_NAME, SIG, STATE],
            "недокачанного нет"
        );
        run(&check, |_| false, |_| ());
        assert_eq!(files(&d), [STATE]);
        let _ = fs::remove_dir_all(&d);
    }

    /// Критерий 2: пакет, не прошедший проверку, удаляется и не предлагается.
    #[test]
    fn package_that_fails_the_check_is_removed() {
        let (d, k) = (tmp("package"), key(1));
        let package = "GuardianAI-0.3.1.msi";
        for bad in [&b"new packagX"[..], b"new", b"new package and more", b""] {
            let s = Server::default();
            s.publish(&k, 2027020101, "0.3.1", b"new package");
            s.files.borrow_mut().insert(package.into(), bad.to_vec());
            let u = updates(&d, &k);
            allow(&d, true);
            let want = if bad.len() > 11 {
                Fail::Network // предел — размер из манифеста: лишнее не читается
            } else {
                Fail::Package
            };
            assert_eq!(s.pass(&u), Err(want));
            assert_eq!(files(&d), [CONSENT, manifest::MANIFEST_NAME, SIG, STATE]);
            assert_eq!(seen(&u).1, UpdateResult::Unconfirmed);
            // Исправили на сервере — следующий проход принимает.
            s.publish(&k, 2027020101, "0.3.1", b"new package");
            s.pass(&u).unwrap();
            assert_eq!(seen(&u).1, UpdateResult::Available);
            // Пакет на диске испорчен при том же размере — заменяется.
            fs::write(d.join(package), b"new packagX").unwrap();
            s.pass(&u).unwrap();
            assert_eq!(fs::read(d.join(package)).unwrap(), b"new package");
            fs::remove_file(d.join(package)).unwrap();
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn rejected_manifest_changes_nothing() {
        let (d, k, s) = (tmp("manifest"), key(1), Server::default());
        let u = updates(&d, &k);
        allow(&d, true);
        s.publish(&key(2), 2027020101, "0.3.1", b"foreign key");
        assert_eq!(s.pass(&u), Err(Fail::Manifest(manifest::Reject::Signature)));
        assert_eq!(files(&d), [CONSENT]);
        assert!(!s.asked.borrow().iter().any(|n| n.ends_with(".msi")));
        s.publish(&k, 2027020102, "0.3.1", b"new package");
        s.pass(&u).unwrap();
        // Меньший номер (повтор старого манифеста) — отказ, принятое остаётся.
        s.publish(&k, 2027020101, "0.3.2", b"replayed");
        assert_eq!(s.pass(&u), Err(Fail::Manifest(manifest::Reject::Replay)));
        assert_eq!(seen(&u).2.as_deref(), Some("0.3.1"));
        let _ = fs::remove_dir_all(&d);
    }

    /// Отозванный выпуск: новый манифест указывает на прежнюю версию или на другой пакет, который ещё не скачался.
    #[test]
    fn recalled_release_is_no_longer_offered() {
        let (d, k, s) = (tmp("recall"), key(1), Server::default());
        let u = updates(&d, &k);
        allow(&d, true);
        s.publish(&k, 2027020101, "0.3.1", b"bad release");
        s.pass(&u).unwrap();
        s.publish(&k, 2027020102, "0.3.2", b"fixed release");
        s.files.borrow_mut().remove("GuardianAI-0.3.2.msi");
        assert_eq!(s.pass(&u), Err(Fail::Status));
        assert_eq!(seen(&u).1, UpdateResult::Unconfirmed);
        assert!(!d.join("GuardianAI-0.3.1.msi").exists());
        s.publish(&k, 2027020103, "0.3.0", b"installed");
        s.pass(&u).unwrap();
        assert_eq!(seen(&u).1, UpdateResult::UpToDate);
        assert_eq!(files(&d), [CONSENT, manifest::MANIFEST_NAME, SIG, STATE]);
        let _ = fs::remove_dir_all(&d);
    }

    /// Критерий 3 (служба): скачанное и проверенное обновление только лежит и предлагается. Запустить установку службе
    /// нечем — в её коде нет ни установки, ни запуска процессов.
    #[test]
    fn downloaded_update_only_waits_for_the_user() {
        let (d, k, s) = (tmp("waits"), key(1), Server::default());
        s.publish(&k, 2027020101, "0.3.1", b"new package");
        let u = updates(&d, &k);
        allow(&d, true);
        s.pass(&u).unwrap();
        s.pass(&u).unwrap();
        assert_eq!(
            files(&d),
            [
                "GuardianAI-0.3.1.msi",
                CONSENT,
                manifest::MANIFEST_NAME,
                SIG,
                STATE
            ]
        );
        assert_eq!(
            s.asked
                .borrow()
                .iter()
                .filter(|n| n.ends_with(".msi"))
                .count(),
            1,
            "тот же пакет второй раз не качается"
        );
        assert_eq!(
            seen(&u),
            (
                UpdateChecks::On,
                UpdateResult::Available,
                Some("0.3.1".into())
            )
        );
        for (name, src) in [
            ("service.rs", include_str!("service.rs")),
            ("scan.rs", include_str!("scan.rs")),
            ("update_download.rs", include_str!("update_download.rs")),
            ("ipc", include_str!("../../packages/ipc/src/lib.rs")),
            ("pipe.rs", include_str!("../../packages/ipc/src/pipe.rs")),
        ] {
            let code = src.split("#[cfg(test)]\n").next().unwrap();
            for word in [
                "launch_msiexec",
                "update::main",
                "CreateProcess",
                "Command::new",
            ] {
                assert!(!code.contains(word), "{name}: {word}");
            }
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn expired_manifest_is_not_up_to_date() {
        let (d, k, s) = (tmp("expired"), key(1), Server::default());
        let u = updates(&d, &k);
        allow(&d, true);
        s.publish(&k, 2027020101, "0.3.0", b"installed");
        s.pass(&u).unwrap();
        assert_eq!(seen(&u).1, UpdateResult::UpToDate);
        let late = u.status_at(NOW + 40 * DAY);
        assert_eq!(late.result(), UpdateResult::Unconfirmed);
        assert_eq!(late.confirmed_at(), Some("2027-02-02T00:00:00Z"));
        assert!(!u.due(NOW + DAY - 1) && u.due(NOW + DAY) && u.due(NOW - 1));
        let _ = fs::remove_dir_all(&d);
    }

    /// T-0210: куда можно перейти по перенаправлению GitHub.
    #[test]
    fn redirect_goes_only_to_github_file_hosts() {
        let (ep, path) = redirect_target(
            "https://release-assets.githubusercontent.com/a/1-2?sp=r&sig=a%2Fb%3D&x=c:d@e",
        )
        .unwrap();
        assert_eq!(
            (ep.host.as_str(), ep.port),
            ("release-assets.githubusercontent.com", 443)
        );
        assert_eq!(path, "/a/1-2?sp=r&sig=a%2Fb%3D&x=c:d@e");
        assert!(redirect_target("https://objects.githubusercontent.com/a").is_some());
        for bad in [
            "",
            "/a",
            "https://raw.githubusercontent.com/a",
            "https://gist.githubusercontent.com/a",
            "https://user-images.githubusercontent.com/a",
            "https://private-user-images.githubusercontent.com/a",
            "https://camo.githubusercontent.com/a",
            "https://x.release-assets.githubusercontent.com/a",
            "https://xrelease-assets.githubusercontent.com/a",
            "https://Release-assets.githubusercontent.com/a",
            "//release-assets.githubusercontent.com/a",
            "http://release-assets.githubusercontent.com/a",
            "HTTPS://release-assets.githubusercontent.com/a",
            " https://release-assets.githubusercontent.com/a",
            "https://release-assets.githubusercontent.com",
            "https://release-assets.githubusercontent.com?a=/",
            "https://release-assets.githubusercontent.com:443/a",
            "https://release-assets.githubusercontent.com:8443/a",
            "https://user@release-assets.githubusercontent.com/a",
            "https://user:pass@release-assets.githubusercontent.com/a",
            "https://example.com@release-assets.githubusercontent.com/a",
            "https://release-assets.githubusercontent.com@example.com/a",
            "https://release-assets.githubusercontent.com./a",
            "https://release-assets.githubusercontent.com.example/a",
            "https://xgithubusercontent.com/a",
            "https://a.xgithubusercontent.com/a",
            "https://githubusercontent.com/a",
            "https://.githubusercontent.com/a",
            "https://github.com/a",
            "https://example.com/.githubusercontent.com/a",
            "https://example.com\\.githubusercontent.com/a",
            "https://example.com#.githubusercontent.com/a",
            "https://release-assets.githubusercontent.com/a b",
            "https://release-assets.githubusercontent.com/a\r\nX: y",
            "https://release-assets.githubusercontent.com/a\\b",
            "https://release-assets.githubusercontent.com/a#b",
            "https://a.githubusercontent.com/ф",
        ] {
            assert!(redirect_target(bad).is_none(), "{bad:?}");
        }
    }

    /// Перенаправление отклонено — состояние не «обновлений нет», хотя вчерашний манифест ещё действует.
    #[test]
    fn refused_redirect_is_not_reported_as_up_to_date() {
        let (d, k, s) = (tmp("refused"), key(1), Server::default());
        let u = updates(&d, &k);
        allow(&d, true);
        s.publish(&k, 2027020101, "0.3.0", b"installed");
        s.pass(&u).unwrap();
        assert_eq!(seen(&u).1, UpdateResult::UpToDate);
        let later = NOW + DAY;
        let refuse = |_: &str, _: u64, _: Chunk| Err(NetError::Redirect);
        let check = Check {
            updates: &u,
            get: &refuse,
            running: &|| true,
        };
        assert_eq!(check.pass(later), Err(Fail::Redirect));
        // То же после перезапуска службы.
        for u in [&u, &updates(&d, &k)] {
            let status = u.status_at(later);
            assert_eq!(status.result(), UpdateResult::Unconfirmed);
            assert_eq!(status.confirmed_at(), Some("2027-02-02T00:00:00Z"));
        }
        // Следующая удачная проверка возвращает «обновлений нет».
        let get = |n: &str, l: u64, c: Chunk| s.get(n, l, c);
        let check = Check { get: &get, ..check };
        check.pass(later).unwrap();
        assert_eq!(u.status_at(later).result(), UpdateResult::UpToDate);
        let _ = fs::remove_dir_all(&d);
    }

    /// Между запросом и его перенаправлением проверяются общий срок и согласие: второго запроса нет.
    #[test]
    fn deadline_and_consent_are_checked_before_the_second_request() {
        let (d, k) = (tmp("between"), key(1));
        let u = updates(&d, &k);
        let second = Cell::new(0);
        let withdraw = Cell::new(false);
        let get = |_: &str, _: u64, sink: Chunk| {
            if withdraw.get() {
                allow(&d, false);
            }
            sink(&[])?; // так делает WinHttp::get_via_redirect
            second.set(second.get() + 1);
            Ok(200)
        };
        let check = Check {
            updates: &u,
            get: &get,
            running: &|| true,
        };
        let fetch = |end| check.fetch_until(end, "x", 9, &mut Vec::new());
        allow(&d, true);
        let now = Instant::now();
        assert_eq!(fetch(now + FILE_TIME), Ok(200));
        assert_eq!(fetch(now), Err(Fail::Network));
        withdraw.set(true);
        assert_eq!(fetch(now + FILE_TIME), Err(Fail::Stopped));
        assert_eq!(second.get(), 1);
        let _ = fs::remove_dir_all(&d);
    }

    /// Весь путь через настоящий клиент: «GitHub» отвечает 302, «узел файлов» отдаёт файл, дальше — обычная проверка
    /// подписи и SHA-256. Оба сервера локальные; правило адресов — рабочее.
    #[cfg(windows)]
    #[test]
    fn file_after_one_redirect_passes_the_usual_check() {
        use crate::winhttp::{tests as net, TIMEOUT};
        let (d, k) = (tmp("redirect"), key(1));
        for (signer, package, want) in [
            (&k, &b"new package"[..], Ok(())),
            (&k, &b"new packagX"[..], Err(Fail::Package)),
            (
                &key(2),
                &b"new package"[..],
                Err(Fail::Manifest(manifest::Reject::Signature)),
            ),
        ] {
            let s = Server::default();
            s.publish(signer, 2027020101, "0.3.1", b"new package");
            let mut files = s.files.take();
            files.insert("GuardianAI-0.3.1.msi".into(), package.to_vec());
            let (cdn, seen) = net::serve(Some(net::Cert::Good), move |path| {
                let name = path.strip_prefix("/f/")?.strip_suffix("?sig=secret")?;
                Some(net::http("200 OK", "", files.get(name)?))
            });
            let (github, _) = net::serve(Some(net::Cert::Good), |path| {
                let name = path.strip_prefix(PATH)?;
                let to = format!(
                    "location: https://release-assets.githubusercontent.com/f/{name}?sig=secret\r\n"
                );
                Some(net::http("302 Found", &to, b""))
            });
            let _ = fs::remove_dir_all(&d);
            fs::create_dir_all(&d).unwrap();
            let u = updates(&d, &k);
            allow(&d, true);
            let get = |n: &str, l: u64, c: Chunk| {
                net::client(&github, net::TEST_CA, TIMEOUT).get_via_redirect(
                    &format!("{PATH}{n}"),
                    l,
                    c,
                    &|to| redirect_target(to).map(|(_, path)| (cdn.clone(), path)),
                )
            };
            let check = Check {
                updates: &u,
                get: &get,
                running: &|| true,
            };
            assert_eq!(check.pass(NOW), want);
            let offered = seen_available(&u);
            assert_eq!(offered, want.is_ok());
            assert!(seen.lock().unwrap().len() >= 2);
        }
        let _ = fs::remove_dir_all(&d);
    }

    #[cfg(windows)]
    fn seen_available(u: &Updates) -> bool {
        seen(u).1 == UpdateResult::Available
    }

    #[test]
    fn build_has_fixed_release_address_and_no_keys() {
        assert_eq!(
            Endpoint::parse(HOST).map(|e| (e.host, e.port)),
            Some(("github.com".into(), 443))
        );
        let tag = PATH
            .strip_prefix("/y5dev/guardian-ai/releases/download/")
            .and_then(|t| t.strip_suffix('/'))
            .unwrap();
        assert!(!tag.is_empty() && !tag.contains('/') && tag != "latest");
        let (d, s) = (tmp("nokeys"), Server::default());
        let u = Updates::new(d.clone(), manifest::RELEASE_KEYS, CURRENT);
        allow(&d, true);
        assert_eq!(s.pass(&u), Err(Fail::NoKeys));
        assert!(s.asked.borrow().is_empty());
        assert_eq!(pause(0), RETRY);
        assert_eq!(pause(40), Duration::from_secs(DAY));
        // Имена файлов в каталоге — из шаблона, по которому их убирает и чинит установщик.
        for script in [
            include_str!("../scripts/install-service.ps1"),
            include_str!("../scripts/uninstall-service.ps1"),
        ] {
            assert!(script.contains(r"\.msi|state\.json|consent)(\.tmp)?"));
        }
        let _ = fs::remove_dir_all(&d);
    }
}
