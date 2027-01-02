//! Именованный канал Windows: сервер (служба) и клиент (десктоп).
//!
//! Сервер: один экземпляр канала на всё время работы (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `nMaxInstances = 1`) —
//! занять имя раньше службы нельзя незаметно (создание падает), а после старта второй экземпляр не создать.
//! DACL: SYSTEM + интерактивный пользователь активной консольной сессии, без Everyone/Authenticated Users/
//! Interactive; пользователю — только чтение/запись данных, без `FILE_CREATE_PIPE_INSTANCE`. Удалённые клиенты
//! отклоняются. Клиент проверяется до первого сообщения: сессия, SID пользователя из токена клиента, PID, а в
//! релизе — путь установки и подпись exe. Клиенты обслуживаются по одному, каждая операция с таймаутом — мусор и
//! зависшие клиенты не роняют службу.
//!
//! Клиент: проверяет, что сервер канала — процесс нашей службы (PID из канала = PID службы `GuardianAI` в SCM), и
//! разрешает серверу только идентификацию (`SECURITY_IDENTIFICATION`), а не действия от имени пользователя.
//! Канал есть, но его держит не служба — [`Link::Foreign`] (тревога в UI), а не «служба недоступна».
//!
//! data-inventory: DI-018 (сессия, SID, PID, путь и подпись exe клиента; SID загруженных профилей — только в
//! памяти, для выбора пользователя консоли).

use crate::{
    report_info, ActionJournal, HistoryReply, LocalData, ReportBackend, ReportInfo, Session,
    IO_TIMEOUT, MAX_MESSAGE, MAX_REPORT_MESSAGE, PIPE_NAME, SERVICE_NAME,
};
use guardian_shared_types::{
    parse_ipc_hello, parse_ipc_response, ActionRecord, CloudDevice, History, IpcCommand, IpcError,
    IpcRequest, IpcResponse, NotificationChange, NotificationOff, SchemaVersion, ServiceState,
};
use std::cell::Cell;
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND,
    ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, HANDLE, INVALID_HANDLE_VALUE,
    UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo,
    SetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, IsTokenRestricted, LookupAccountSidW,
    RevertToSelf, TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
    PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES,
    TOKEN_QUERY, TOKEN_USER,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED,
    FILE_READ_ATTRIBUTES, FILE_READ_DATA, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, READ_CONTROL, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT, SYNCHRONIZE,
    WRITE_DAC,
};
use windows_sys::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, DisconnectNamedPipe, GetNamedPipeClientProcessId,
    GetNamedPipeClientSessionId, GetNamedPipeServerProcessId, ImpersonateNamedPipeClient,
    SetNamedPipeHandleState, WaitNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS,
    PIPE_TYPE_MESSAGE, PIPE_WAIT,
};
use windows_sys::Win32::System::Registry::{RegEnumKeyExW, HKEY_USERS};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSDomainName, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSUserName, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentProcessId, GetCurrentThread, OpenProcessToken,
    OpenThreadToken, WaitForSingleObject,
};
use windows_sys::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

/// Права пользователя на канал: данные, атрибуты (режим сообщений), READ_CONTROL, SYNCHRONIZE.
/// Без `FILE_CREATE_PIPE_INSTANCE` (= `FILE_APPEND_DATA`, входит в GENERIC_WRITE) — свой экземпляр не поднять.
pub const CLIENT_ACCESS: u32 = FILE_READ_DATA
    | FILE_WRITE_DATA
    | FILE_READ_ATTRIBUTES
    | FILE_WRITE_ATTRIBUTES
    | READ_CONTROL
    | SYNCHRONIZE;
/// Имя exe десктопа в каталоге установки (рядом с exe службы).
pub const DESKTOP_EXE: &str = "guardian-desktop.exe";
/// Как часто сервер перечитывает пользователя консоли и флаг остановки, пока ждёт клиента.
const POLL: Duration = Duration::from_secs(1);

struct Handle(HANDLE);
// Дескриптор ядра можно использовать из любого потока.
unsafe impl Send for Handle {}
impl Drop for Handle {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.0) };
    }
}

/// Память, выделенная Windows через LocalAlloc (SDDL, строковые SID).
struct Local(*mut c_void);
impl Drop for Local {
    fn drop(&mut self) {
        unsafe { LocalFree(self.0) };
    }
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn from_wide(p: *const u16) -> String {
    let mut n = 0;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

fn last() -> io::Error {
    io::Error::last_os_error()
}

/// Ожидаемый клиент: номер сессии и строковый SID пользователя.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Peer {
    pub session: u32,
    pub user_sid: String,
}

/// Интерактивный пользователь активной консольной сессии; ошибка — фиксированная причина для журнала службы
/// (никто не вошёл или пользователя не определить однозначно — клиентов не пускаем).
///
/// SID не выводится из имени: `LookupAccountName` не находит учётные записи Microsoft, Entra ID и доменные без связи с
/// контроллером. Токен сессии (`WTSQueryUserToken`) требует `SeTcbPrivilege`, которой у LocalService нет; процессы
/// пользователя служба открыть не может, а `WTSEnumerateProcessesEx` не отдаёт ей SID процессов чужой сессии.
/// Поэтому кандидаты — загруженные профили: при входе Windows загружает куст пользователя в `HKEY_USERS\<SID>`
/// (перечислять разделы может любой, создавать — только система). Учётная запись (`S-1-5-21-…` — локальная, доменная,
/// Microsoft; `S-1-12-1-…` — Entra ID) обычно одна — это вошедший пользователь; если её имя по SID разрешается и не
/// совпадает с именем пользователя сессии по WTS — отказ (не разрешается — Entra ID, домен без контроллера —
/// принимаем). Если загружено
/// несколько профилей (быстрое переключение, runas, задачи от имени пользователя) — берём тот, чьё имя по SID
/// (`LookupAccountSid`: LSA разрешает SID вошедших пользователей локально, без контроллера) совпадает с именем
/// пользователя консольной сессии по WTS; не однозначно — отказ, клиента не пускаем.
// ponytail: только консольная сессия; RDP-сессии не обслуживаются — добавить, если появится такой сценарий.
pub fn console_user() -> Result<Peer, &'static str> {
    const NOBODY: &str = "ipc: console user: nobody logged on";
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return Err(NOBODY);
    }
    let user = wts_string(session, WTSUserName).unwrap_or_default();
    if user.is_empty() {
        return Err(NOBODY);
    }
    let name = || Some(format!("{}\\{user}", wts_string(session, WTSDomainName)?));
    let user_sid = pick_user(loaded_account_sids(), name, account_name)?;
    Ok(Peer { session, user_sid })
}

/// Учётная запись пользователя (а не SYSTEM, службы, DWM/UMFD и т. п.): локальная/доменная/Microsoft или Entra ID.
fn is_account_sid(sid: &str) -> bool {
    sid.starts_with("S-1-5-21-") || sid.starts_with("S-1-12-1-")
}

/// Выбор пользователя консоли из SID учётных записей с загруженным профилем. Единственный — он, если его имя
/// (`домен\имя`) не разрешается (Entra ID, домен без контроллера) или совпадает с именем пользователя сессии;
/// разрешилось в другое имя — отказ. Несколько — тот, чьё имя совпадает с именем пользователя сессии; иначе отказ.
fn pick_user(
    sids: Vec<String>,
    session_name: impl FnOnce() -> Option<String>,
    name_of: impl Fn(&str) -> Option<String>,
) -> Result<String, &'static str> {
    const MISMATCH: &str = "ipc: console user: name mismatch";
    let same =
        |n: &str, want: &Option<String>| want.as_deref().is_some_and(|w| same_account_name(n, w));
    match sids.len() {
        0 => return Err("ipc: console user: no loaded profile"),
        1 => {
            let sid = sids.into_iter().next().unwrap_or_default();
            return match name_of(&sid) {
                None => Ok(sid),
                Some(n) if same(&n, &session_name()) => Ok(sid),
                Some(_) => Err(MISMATCH),
            };
        }
        _ => {}
    }
    let want = session_name();
    let mut hit = sids
        .into_iter()
        .filter(|s| name_of(s).is_some_and(|n| same(&n, &want)));
    match (hit.next(), hit.next()) {
        (Some(s), None) => Ok(s),
        _ => Err("ipc: console user: ambiguous"),
    }
}

/// Имена учётных записей равны так, как их сравнивает Windows: ordinal без учёта регистра по таблице верхнего регистра
/// ОС — для любых букв, не только латиницы (WTS отдаёт имя, как его набрали при входе, LSA — как оно хранится).
fn same_account_name(a: &str, b: &str) -> bool {
    let (a, b): (Vec<u16>, Vec<u16>) = (a.encode_utf16().collect(), b.encode_utf16().collect());
    let (Ok(na), Ok(nb)) = (i32::try_from(a.len()), i32::try_from(b.len())) else {
        return false;
    };
    unsafe { CompareStringOrdinal(a.as_ptr(), na, b.as_ptr(), nb, 1) == CSTR_EQUAL }
}

/// SID учётных записей пользователей с загруженным профилем (разделы `HKEY_USERS`, без `…_Classes`).
fn loaded_account_sids() -> Vec<String> {
    let mut sids = Vec::new();
    for i in 0.. {
        let mut buf = [0u16; 256];
        let mut n = buf.len() as u32;
        let r = unsafe {
            RegEnumKeyExW(
                HKEY_USERS,
                i,
                buf.as_mut_ptr(),
                &mut n,
                null(),
                null_mut(),
                null_mut(),
                null_mut(),
            )
        };
        if r != 0 {
            break; // ERROR_NO_MORE_ITEMS или ошибка — дальше не читаем
        }
        let s = String::from_utf16_lossy(&buf[..n as usize]);
        if is_account_sid(&s) && is_sid_text(&s) {
            sids.push(s);
        }
    }
    sids
}

/// Строка вида `S-1-…` без посторонних символов (пойдёт в SDDL).
fn is_sid_text(s: &str) -> bool {
    s.starts_with("S-1-")
        && s.bytes()
            .all(|c| c.is_ascii_digit() || c == b'-' || c == b'S')
}

/// `домен\имя` учётной записи по SID (только для выбора среди нескольких учётных записей сессии).
fn account_name(sid: &str) -> Option<String> {
    let mut bin: PSID = null_mut();
    if unsafe { ConvertStringSidToSidW(wide(sid).as_ptr(), &mut bin) } == 0 {
        return None;
    }
    let _bin = Local(bin);
    let (mut name, mut name_len) = (vec![0u16; 256], 256u32);
    let (mut dom, mut dom_len) = (vec![0u16; 256], 256u32);
    let mut use_ = 0;
    let ok = unsafe {
        LookupAccountSidW(
            null(),
            bin,
            name.as_mut_ptr(),
            &mut name_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut use_,
        )
    };
    (ok != 0).then(|| format!("{}\\{}", from_wide(dom.as_ptr()), from_wide(name.as_ptr())))
}

/// Пользователь и сессия текущего процесса (тесты: сервер и клиент в одном процессе).
pub fn current_user() -> Option<Peer> {
    let mut session = 0;
    if unsafe { ProcessIdToSessionId(GetCurrentProcessId(), &mut session) } == 0 {
        return None;
    }
    let mut tok = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return None;
    }
    let tok = Handle(tok);
    Some(Peer {
        session,
        user_sid: token_user(tok.0)?,
    })
}

/// SID пользователя токена (`TokenUser`).
fn token_user(tok: HANDLE) -> Option<String> {
    let mut buf = vec![0u64; 64]; // TOKEN_USER + SID, выровнено
    let mut n = 0;
    let ok = unsafe {
        GetTokenInformation(
            tok,
            TokenUser,
            buf.as_mut_ptr().cast(),
            (buf.len() * 8) as u32,
            &mut n,
        )
    };
    if ok == 0 {
        return None;
    }
    let user = unsafe { &*(buf.as_ptr() as *const TOKEN_USER) };
    sid_string(user.User.Sid)
}

/// Возврат потока к собственному токену при выходе из области — на любом пути, включая ошибки и панику.
/// Не вернулись — процесс завершается: продолжать под чужим токеном нельзя.
struct Revert;
impl Drop for Revert {
    fn drop(&mut self) {
        if unsafe { RevertToSelf() } == 0 {
            std::process::abort();
        }
    }
}

/// SID пользователя клиента канала — из его токена: имперсонация на уровне, который разрешил клиент
/// (`SECURITY_IDENTIFICATION`: только узнать, кто это, без действий от его имени), `OpenThreadToken(TOKEN_QUERY)`
/// с проверкой доступа от имени самой службы (`OpenAsSelf`), затем `TokenUser`.
fn client_user(h: HANDLE) -> Option<String> {
    let tok = {
        let _revert = Revert;
        if unsafe { ImpersonateNamedPipeClient(h) } == 0 {
            return None;
        }
        let mut t = null_mut();
        if unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut t) } == 0 {
            return None;
        }
        Handle(t)
    };
    token_user(tok.0)
}

fn wts_string(session: u32, class: WTS_INFO_CLASS) -> Option<String> {
    let mut p = null_mut();
    let mut n = 0;
    if unsafe {
        WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, class, &mut p, &mut n)
    } == 0
    {
        return None;
    }
    let s = from_wide(p);
    unsafe { WTSFreeMemory(p.cast()) };
    Some(s)
}

fn sid_string(sid: PSID) -> Option<String> {
    let mut p = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return None;
    }
    let _free = Local(p.cast());
    let s = from_wide(p);
    // Строка уйдёт в SDDL: только вид S-1-…, без символов разметки SDDL.
    is_sid_text(&s).then_some(s)
}

/// Как SID выглядит в SDDL от Windows: встроенные администратор и гость — псевдонимы `LA`/`LG`, остальные — как есть.
pub fn sddl_trustee(sid: &str) -> &str {
    match sid.rsplit('-').next() {
        Some("500") if sid.starts_with("S-1-5-21-") => "LA",
        Some("501") if sid.starts_with("S-1-5-21-") => "LG",
        _ => sid,
    }
}

/// SDDL канала: защищённый DACL (без наследования), SYSTEM и, если есть, пользователь консоли.
pub fn sddl(user_sid: Option<&str>) -> String {
    let mut s = String::from("D:P(A;;GA;;;SY)");
    if let Some(u) = user_sid {
        s += &format!("(A;;0x{CLIENT_ACCESS:x};;;{u})");
    }
    s
}

fn security_descriptor(sddl: &str) -> io::Result<Local> {
    let w = wide(sddl);
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let ok = unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            w.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last());
    }
    Ok(Local(sd))
}

fn set_dacl(pipe: HANDLE, user_sid: Option<&str>) -> io::Result<()> {
    let sd = security_descriptor(&sddl(user_sid))?;
    let (mut present, mut defaulted, mut dacl) = (0, 0, null_mut());
    if unsafe { GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted) } == 0 {
        return Err(last());
    }
    let r = unsafe {
        SetSecurityInfo(
            pipe,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            dacl,
            null(),
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    Ok(())
}

/// Владелец и DACL объекта по дескриптору — в виде SDDL (для проверок и тестов).
fn security_sddl(h: HANDLE) -> io::Result<String> {
    let mut sd = null_mut();
    let r = unsafe {
        GetSecurityInfo(
            h,
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut sd,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    let _sd = Local(sd);
    let mut p = null_mut();
    let ok = unsafe {
        ConvertSecurityDescriptorToStringSecurityDescriptorW(
            sd,
            SDDL_REVISION_1,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut p,
            null_mut(),
        )
    };
    if ok == 0 {
        return Err(last());
    }
    let _p = Local(p.cast());
    Ok(from_wide(p))
}

/// Токен текущего процесса ограничен (restricted SID службы: `sc sidtype restricted`).
pub fn token_is_restricted() -> bool {
    let mut tok = null_mut();
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) } == 0 {
        return false;
    }
    let tok = Handle(tok);
    unsafe { IsTokenRestricted(tok.0) != 0 }
}

/// Перекрытая операция с таймаутом. OVERLAPPED живёт на стеке до завершения операции: при таймауте
/// операция отменяется и мы ждём её завершения (`GetOverlappedResult(.., TRUE)`), прежде чем выйти.
fn overlapped(
    h: HANDLE,
    timeout: Duration,
    start: impl FnOnce(*mut OVERLAPPED) -> i32,
) -> io::Result<u32> {
    let ev = unsafe { CreateEventW(null(), 1, 0, null()) };
    if ev.is_null() {
        return Err(last());
    }
    let ev = Handle(ev);
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    ov.hEvent = ev.0;
    if start(&mut ov) == 0 {
        match unsafe { GetLastError() } {
            ERROR_IO_PENDING => {}
            ERROR_PIPE_CONNECTED => return Ok(0),
            e => return Err(io::Error::from_raw_os_error(e as i32)),
        }
    }
    let ms = timeout.as_millis().min(u32::MAX as u128 - 1) as u32;
    let timed_out = unsafe { WaitForSingleObject(ev.0, ms) } != WAIT_OBJECT_0;
    if timed_out {
        unsafe { CancelIoEx(h, &ov) };
    }
    let mut n = 0;
    if unsafe { GetOverlappedResult(h, &ov, &mut n, 1) } != 0 {
        return Ok(n);
    }
    if timed_out {
        Err(io::ErrorKind::TimedOut.into())
    } else {
        Err(last())
    }
}

/// Одно сообщение (режим сообщений канала). Больше `max` — ошибка `ERROR_MORE_DATA`. `max` — `MAX_MESSAGE`
/// везде, кроме ответа на `latest_report` (`MAX_REPORT_MESSAGE`, только на клиенте).
fn recv(h: HANDLE, max: usize) -> io::Result<Vec<u8>> {
    recv_within(h, max, IO_TIMEOUT)
}

fn recv_within(h: HANDLE, max: usize, timeout: Duration) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; max];
    let n = overlapped(h, timeout, |ov| unsafe {
        ReadFile(h, buf.as_mut_ptr(), max as u32, null_mut(), ov)
    })?;
    buf.truncate(n as usize);
    Ok(buf)
}

fn send(h: HANDLE, data: &[u8], max: usize) -> io::Result<()> {
    send_within(h, data, max, IO_TIMEOUT)
}

fn send_within(h: HANDLE, data: &[u8], max: usize, timeout: Duration) -> io::Result<()> {
    if data.len() > max {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let n = overlapped(h, timeout, |ov| unsafe {
        WriteFile(h, data.as_ptr(), data.len() as u32, null_mut(), ov)
    })?;
    if n as usize != data.len() {
        return Err(io::ErrorKind::WriteZero.into());
    }
    Ok(())
}

// ---------------------------------------------------------------- сервер

/// Как служба проверяет exe клиента.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClientPolicy {
    /// Релиз: клиент — `guardian-desktop.exe` из каталога exe службы (каталог установки, запись только у
    /// администраторов) с действительной подписью тем же сертификатом, что и exe службы.
    Installed,
    /// Только debug-сборка и только с явным флагом службы: путь и подпись не проверяются (сессия и пользователь —
    /// проверяются). В release этого варианта нет.
    #[cfg(debug_assertions)]
    DevAnyPath,
}

/// Канал сервера. Создаётся один раз: имя занято — ошибка (кто-то поднял канал раньше службы).
pub struct Server {
    h: Handle,
    acl: Option<String>,
}

impl Server {
    /// `user_sid` — кого сразу пустить в DACL (в службе — пользователь консоли на момент старта); дальше DACL
    /// обновляет [`Server::serve`].
    pub fn create(name: &str, user_sid: Option<&str>) -> io::Result<Self> {
        let sd = security_descriptor(&sddl(user_sid))?;
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd.0,
            bInheritHandle: 0,
        };
        let h = unsafe {
            CreateNamedPipeW(
                wide(name).as_ptr(),
                PIPE_ACCESS_DUPLEX
                    | FILE_FLAG_OVERLAPPED
                    | FILE_FLAG_FIRST_PIPE_INSTANCE
                    | WRITE_DAC,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                MAX_MESSAGE as u32,
                MAX_MESSAGE as u32,
                0,
                &sa,
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(last());
        }
        Ok(Self {
            h: Handle(h),
            acl: user_sid.map(str::to_owned),
        })
    }

    /// Цикл обслуживания до `stop`. `expect` — кого пускать (в службе — [`console_user`]); перечитывается,
    /// пока сервер ждёт клиента, DACL канала меняется вслед за пользователем консоли; не определён — DACL только
    /// SYSTEM, причина пишется в журнал при каждой её смене. `snapshot` — текущий снимок состояния службы. `log`
    /// получает только фиксированные строки (без данных клиента). `journal` — журнал действий помощника исправлений (T-0033), только чтение. `local` — история для
    /// экспорта и учётные данные облака на устройстве (T-0044).
    #[allow(clippy::too_many_arguments)]
    pub fn serve(
        &self,
        expect: impl Fn() -> Result<Peer, &'static str>,
        policy: ClientPolicy,
        snapshot: &dyn Fn() -> String,
        reports: &dyn ReportBackend,
        journal: &dyn ActionJournal,
        local: &dyn LocalData,
        stop: &AtomicBool,
        log: &dyn Fn(&'static str),
    ) -> io::Result<()> {
        let h = self.h.0;
        if policy == ClientPolicy::Installed {
            // Подпись exe службы — один раз при старте, дальше из кэша (см. `own_signer`).
            let _ = own_signer();
        }
        let mut acl = self.acl.clone();
        let mut why = None;
        while !stop.load(Ordering::Relaxed) {
            let peer = expect();
            let now = peer.as_ref().err().copied();
            if let Some(w) = now.filter(|_| now != why) {
                log(w);
            }
            why = now;
            let user = peer.as_ref().ok().map(|p| p.user_sid.clone());
            if acl != user {
                set_dacl(h, user.as_deref())?;
                acl = user;
            }
            match overlapped(h, POLL, |ov| unsafe { ConnectNamedPipe(h, ov) }) {
                Ok(_) => {}
                Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                Err(_) => {
                    // Клиент успел отключиться (ERROR_NO_DATA) и т. п.: сбросить экземпляр и ждать дальше.
                    unsafe { DisconnectNamedPipe(h) };
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
            }
            let r = match &peer {
                Ok(p) => serve_one(h, p, policy, snapshot, reports, journal, local),
                Err(_) => Err("ipc: client rejected: no console user"),
            };
            if let Err(reason) = r {
                log(reason);
            }
            unsafe { DisconnectNamedPipe(h) };
        }
        Ok(())
    }
}

fn serve_one(
    h: HANDLE,
    peer: &Peer,
    policy: ClientPolicy,
    snapshot: &dyn Fn() -> String,
    reports: &dyn ReportBackend,
    journal: &dyn ActionJournal,
    local: &dyn LocalData,
) -> Result<(), &'static str> {
    // Общий срок на одного клиента: каждая операция — не дольше остатка срока (и не дольше `IO_TIMEOUT`), поэтому
    // медленный клиент не держит сервер дольше `CLIENT_DEADLINE` (плюс проверка клиента, она внутри срока).
    let end = Instant::now() + CLIENT_DEADLINE;
    let left = || {
        end.saturating_duration_since(Instant::now())
            .min(IO_TIMEOUT)
    };
    let (mut session, mut pid) = (u32::MAX, 0);
    if unsafe { GetNamedPipeClientSessionId(h, &mut session) } == 0 || session != peer.session {
        return Err("ipc: client rejected: session");
    }
    // Дальше данные пользователя отдаются по этому SID — из токена подключения (УГ-13).
    let client_sid = client_user(h)
        .filter(|sid| *sid == peer.user_sid)
        .ok_or("ipc: client rejected: user")?;
    if unsafe { GetNamedPipeClientProcessId(h, &mut pid) } == 0 || pid == 0 {
        return Err("ipc: client rejected: pid");
    }
    if policy == ClientPolicy::Installed {
        check_installed(pid)?;
    }
    let (s, hello) = Session::new(&snapshot()).map_err(|_| "ipc: client rejected: internal")?;
    let hello = serde_json::to_vec(&hello).map_err(|_| "ipc: client rejected: internal")?;
    send_within(h, &hello, MAX_MESSAGE, left()).map_err(|_| "ipc: client rejected: io")?;
    let req =
        recv_within(h, MAX_MESSAGE, left()).map_err(|_| "ipc: client rejected: io or oversized")?;
    let resp = s.answer_with(&req, &snapshot(), &client_sid, reports, journal, local);
    let out = serde_json::to_vec(&resp).map_err(|_| "ipc: client rejected: internal")?;
    // Увеличенный предел — только у ответа с отчётом, историей или страницей выгрузки; все остальные сообщения ≤
    // MAX_MESSAGE.
    let max =
        if resp.report().is_some() || resp.history().is_some() || resp.export_reports().is_some() {
            MAX_REPORT_MESSAGE
        } else {
            MAX_MESSAGE
        };
    send_within(h, &out, max, left()).map_err(|_| "ipc: client rejected: io")?;
    if let Some(report) = resp.report() {
        reports.delivered(report);
    }
    // Дождаться, пока клиент прочитает ответ и закроет канал (DisconnectNamedPipe выбросил бы непрочитанное).
    let mut b = [0u8; 1];
    let _ = overlapped(h, left(), |ov| unsafe {
        ReadFile(h, b.as_mut_ptr(), 1, null_mut(), ov)
    });
    match resp.error() {
        None => Ok(()),
        Some(_) => Err("ipc: client rejected: request refused"),
    }
}

fn check_installed(pid: u32) -> Result<(), &'static str> {
    // Пути образов клиента и самой службы — в одной (NT) форме, поэтому сравнимы напрямую.
    let client = process_image(pid).ok_or("ipc: client rejected: process")?;
    let own =
        process_image(unsafe { GetCurrentProcessId() }).ok_or("ipc: client rejected: internal")?;
    if !is_installed_desktop(&client, &own) {
        return Err("ipc: client rejected: path");
    }
    // Клиент — ровно `<каталог службы>\guardian-desktop.exe`: подпись проверяем у этого файла.
    let own_signer = own_signer().ok_or("ipc: client rejected: service unsigned")?;
    let own_exe = std::env::current_exe().map_err(|_| "ipc: client rejected: internal")?;
    if signer(&own_exe.with_file_name(DESKTOP_EXE)).as_deref() != Some(own_signer) {
        return Err("ipc: client rejected: signature");
    }
    Ok(())
}

/// Подписавший exe службы: проверяется один раз за жизнь процесса (при старте сервера) и кэшируется.
/// Неподписанная служба — `None` навсегда: клиентов не пускаем (fail closed).
fn own_signer() -> Option<&'static [u8]> {
    static OWN: OnceLock<Option<Vec<u8>>> = OnceLock::new();
    OWN.get_or_init(|| std::env::current_exe().ok().and_then(|p| signer(&p)))
        .as_deref()
}

/// Клиент — `guardian-desktop.exe` в том же каталоге, что и exe службы (без учёта регистра).
pub fn is_installed_desktop(client: &Path, service_exe: &Path) -> bool {
    let low = |p: Option<&Path>| p.map(|p| p.to_string_lossy().to_lowercase());
    low(client.parent()).is_some()
        && low(client.parent()) == low(service_exe.parent())
        && client
            .file_name()
            .is_some_and(|n| n.eq_ignore_ascii_case(DESKTOP_EXE))
}

/// Путь образа процесса в NT-форме (`\Device\HarddiskVolumeN\…`) без открытия процесса: служба под LocalService
/// с restricted SID не может открыть процесс пользователя даже на `PROCESS_QUERY_LIMITED_INFORMATION`.
/// `SystemProcessIdInformation` (88) — класс NtQuerySystemInformation, которым пользуются Диспетчер задач и
/// Process Explorer; прав на процесс не требует.
fn process_image(pid: u32) -> Option<PathBuf> {
    #[repr(C)]
    struct SystemProcessIdInformation {
        process_id: usize,
        image_name: UNICODE_STRING,
    }
    const SYSTEM_PROCESS_ID_INFORMATION: i32 = 88;
    let mut buf = vec![0u16; 32767];
    let mut info = SystemProcessIdInformation {
        process_id: pid as usize,
        image_name: UNICODE_STRING {
            Length: 0,
            MaximumLength: (buf.len() * 2) as u16,
            Buffer: buf.as_mut_ptr(),
        },
    };
    let st = unsafe {
        NtQuerySystemInformation(
            SYSTEM_PROCESS_ID_INFORMATION,
            (&mut info as *mut SystemProcessIdInformation).cast(),
            std::mem::size_of::<SystemProcessIdInformation>() as u32,
            null_mut(),
        )
    };
    let n = info.image_name.Length as usize / 2;
    (st == 0 && n > 0 && n <= buf.len()).then(|| PathBuf::from(String::from_utf16_lossy(&buf[..n])))
}

/// Сертификат подписавшего (DER), если подпись Authenticode действительна. Без сетевых запросов
/// (отзыв не проверяется, только кэш). `None` — нет подписи или она недействительна.
pub fn signer(path: &Path) -> Option<Vec<u8>> {
    let w = wide(&path.to_string_lossy());
    let mut file = WINTRUST_FILE_INFO {
        cbStruct: std::mem::size_of::<WINTRUST_FILE_INFO>() as u32,
        pcwszFilePath: w.as_ptr(),
        ..Default::default()
    };
    let mut data = WINTRUST_DATA {
        cbStruct: std::mem::size_of::<WINTRUST_DATA>() as u32,
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE,
        ..Default::default()
    };
    data.Anonymous.pFile = &mut file;
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    let hwnd = INVALID_HANDLE_VALUE;
    let ok =
        unsafe { WinVerifyTrust(hwnd, &mut action, (&mut data as *mut WINTRUST_DATA).cast()) } == 0;
    let cert = ok
        .then(|| unsafe {
            let prov = WTHelperProvDataFromStateData(data.hWVTStateData);
            if prov.is_null() {
                return None;
            }
            let sgnr = WTHelperGetProvSignerFromChain(prov, 0, 0, 0);
            if sgnr.is_null() || (*sgnr).csCertChain == 0 || (*sgnr).pasCertChain.is_null() {
                return None;
            }
            let c = (*(*sgnr).pasCertChain).pCert;
            if c.is_null() {
                return None;
            }
            Some(
                std::slice::from_raw_parts((*c).pbCertEncoded, (*c).cbCertEncoded as usize)
                    .to_vec(),
            )
        })
        .flatten();
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    unsafe { WinVerifyTrust(hwnd, &mut action, (&mut data as *mut WINTRUST_DATA).cast()) };
    cert
}

// ---------------------------------------------------------------- клиент

/// Соединение клиента с проверенным сервером.
pub struct Conn(Handle);

impl Conn {
    /// Открыть канал и проверить сервер: `server_ok(pid)` должен подтвердить процесс по ту сторону канала.
    pub fn open(name: &str, server_ok: impl Fn(u32) -> bool) -> io::Result<Self> {
        let w = wide(name);
        let mut retried = false;
        let h = loop {
            let h = unsafe {
                CreateFileW(
                    w.as_ptr(),
                    CLIENT_ACCESS,
                    0,
                    null(),
                    OPEN_EXISTING,
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    null_mut(),
                )
            };
            if h != INVALID_HANDLE_VALUE {
                break Handle(h);
            }
            let e = last();
            if retried || e.raw_os_error() != Some(ERROR_PIPE_BUSY as i32) {
                return Err(e);
            }
            retried = true;
            unsafe { WaitNamedPipeW(w.as_ptr(), IO_TIMEOUT.as_millis() as u32) };
        };
        let mode = PIPE_READMODE_MESSAGE;
        if unsafe { SetNamedPipeHandleState(h.0, &mode, null(), null()) } == 0 {
            return Err(last());
        }
        let mut pid = 0;
        if unsafe { GetNamedPipeServerProcessId(h.0, &mut pid) } == 0 || !server_ok(pid) {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "сервер канала — не служба Guardian",
            ));
        }
        Ok(Self(h))
    }

    pub fn recv(&self) -> io::Result<Vec<u8>> {
        recv(self.0 .0, MAX_MESSAGE)
    }

    /// Чтение ответа `latest_report`: до `MAX_REPORT_MESSAGE`.
    pub fn recv_report(&self) -> io::Result<Vec<u8>> {
        recv(self.0 .0, MAX_REPORT_MESSAGE)
    }

    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        send(self.0 .0, data, MAX_MESSAGE)
    }

    /// Владелец и DACL канала (SDDL).
    pub fn security(&self) -> io::Result<String> {
        security_sddl(self.0 .0)
    }
}

fn bad(e: impl std::error::Error + Send + Sync + 'static) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, e)
}

/// Одна команда: hello → запрос с токеном и снимком → ответ. Ответ проверен по схеме и привязан к снимку.
pub fn request(
    name: &str,
    command: IpcCommand,
    server_ok: impl Fn(u32) -> bool,
) -> io::Result<IpcResponse> {
    request_at(name, command, None, None, server_ok)
}

/// Как [`request`], с номером страницы `offset` (только `export_history`) или объектом `change` (только
/// `set_notifications`).
pub fn request_at(
    name: &str,
    command: IpcCommand,
    offset: Option<u32>,
    change: Option<NotificationChange>,
    server_ok: impl Fn(u32) -> bool,
) -> io::Result<IpcResponse> {
    let c = Conn::open(name, server_ok)?;
    let hello = c.recv()?;
    let hello = parse_ipc_hello(std::str::from_utf8(&hello).map_err(bad)?).map_err(bad)?;
    let req = IpcRequest::new(
        SchemaVersion::V20,
        hello.token().to_owned(),
        hello.snapshot_id().to_owned(),
        command,
        offset,
        change,
    )
    .map_err(bad)?;
    c.send(&serde_json::to_vec(&req).map_err(bad)?)?;
    // Увеличенный предел — только для `latest_report`, `history` и `export_history`: только они несут отчёты.
    let resp = if matches!(
        command,
        IpcCommand::LatestReport | IpcCommand::History | IpcCommand::ExportHistory
    ) {
        c.recv_report()?
    } else {
        c.recv()?
    };
    parse_ipc_response(std::str::from_utf8(&resp).map_err(bad)?).map_err(bad)
}

/// PID процесса службы `GuardianAI` по SCM (служба запущена, запускается или останавливается); `None` — процесса
/// службы нет. Создать или перенастроить службу может только администратор.
pub fn service_pid() -> Option<u32> {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return None;
        }
        let svc = OpenServiceW(scm, wide(SERVICE_NAME).as_ptr(), SERVICE_QUERY_STATUS);
        let mut st: SERVICE_STATUS_PROCESS = std::mem::zeroed();
        let mut n = 0;
        let ok = !svc.is_null()
            && QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&mut st as *mut SERVICE_STATUS_PROCESS).cast(),
                std::mem::size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut n,
            ) != 0;
        if !svc.is_null() {
            CloseServiceHandle(svc);
        }
        CloseServiceHandle(scm);
        (ok && st.dwProcessId != 0).then_some(st.dwProcessId)
    }
}

/// PID принадлежит процессу службы `GuardianAI` (SCM).
pub fn is_guardian_service(pid: u32) -> bool {
    pid != 0 && service_pid() == Some(pid)
}

/// Что десктоп видит на месте службы.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    /// Служба ответила по каналу (сервер проверен по SCM, ответ — по схеме).
    Running,
    /// Службы нет или она не ответила — состояние неизвестно.
    Unavailable,
    /// Канал есть, но держит его не служба: имя захвачено (УГ-02). Тревога, а не «недоступна». Так же выглядит и
    /// наш fail closed: служба не определила пользователя консоли, DACL — только SYSTEM (текст в UI — про оба случая).
    Foreign,
}

/// Общий срок обслуживания одного клиента на сервере: проверка клиента, hello, запрос, ответ (в том числе большой
/// отчёт) и ожидание закрытия — всё внутри него, каждая операция ещё и не дольше `IO_TIMEOUT`.
const CLIENT_DEADLINE: Duration = Duration::from_secs(6);

/// Сколько клиент ждёт, прежде чем счесть, что имя канала держит не служба: заведомо больше `CLIENT_DEADLINE`
/// (иначе зависший, но честный клиент впереди в очереди давал бы ложную тревогу «канал захвачен»).
const SERVER_HOLD: Duration = Duration::from_secs(10);

const _: () = assert!(SERVER_HOLD.as_secs() > CLIENT_DEADLINE.as_secs() + 2);

/// Состояние службы по каналу по умолчанию.
pub fn service_link() -> Link {
    link(PIPE_NAME, service_pid, in_console_session(), SERVER_HOLD)
}

/// Ответ службы на команду отчёта для десктопа.
#[derive(Debug, Clone, PartialEq)]
pub enum ReportReply {
    /// Служба ответила, ответ разобран по схеме и согласован (`report_info`).
    Answer(Box<ReportInfo>),
    /// Службы нет, она не ответила или ответила не так (в том числе противоречиво или с отчётом, не прошедшим
    /// схему) — состояние неизвестно, частично не показываем ничего.
    Unavailable,
    /// Канал держит не служба (тревога, как у [`Link::Foreign`]).
    Foreign,
}

/// Команда отчёта службе. Сначала обычная проверка связи (`service_link`): захват имени канала — тревога, а не
/// «нет отчёта»; ответ разбирается только `parse_ipc_response` (вместе с вложенным отчётом: те же проверки, что у
/// `parse_scan_report`) и сверяется `report_info`; сервер — процесс службы по SCM.
pub fn report_request(command: IpcCommand) -> ReportReply {
    match service_link() {
        Link::Foreign => ReportReply::Foreign,
        Link::Unavailable => ReportReply::Unavailable,
        Link::Running => match request(PIPE_NAME, command, |pid| {
            pid != 0 && service_pid() == Some(pid)
        }) {
            Ok(r) => report_info(&r).map_or(ReportReply::Unavailable, |i| {
                ReportReply::Answer(Box::new(i))
            }),
            Err(_) => ReportReply::Unavailable,
        },
    }
}

/// Последний отчёт службы (команда `latest_report`).
pub fn latest_report() -> ReportReply {
    report_request(IpcCommand::LatestReport)
}

/// Повторная проверка (команда `rescan`).
pub fn rescan() -> ReportReply {
    report_request(IpcCommand::Rescan)
}

/// Отмена идущей проверки (команда `cancel_scan`).
pub fn cancel_scan() -> ReportReply {
    report_request(IpcCommand::CancelScan)
}

/// Ответ службы на `action_log` для десктопа: как [`ReportReply`], только с журналом.
#[derive(Debug, Clone, PartialEq)]
pub enum ServiceReply<T> {
    /// Служба ответила, ответ разобран по схеме и согласован.
    Answer(T),
    /// Службы нет, она не ответила или ответила не так — результат неизвестен (это не «готово»).
    Unavailable,
    /// Канал держит не служба (тревога).
    Foreign,
}

impl<T> ServiceReply<T> {
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> ServiceReply<U> {
        match self {
            ServiceReply::Answer(v) => ServiceReply::Answer(f(v)),
            ServiceReply::Unavailable => ServiceReply::Unavailable,
            ServiceReply::Foreign => ServiceReply::Foreign,
        }
    }
}

fn service_request<T>(
    command: IpcCommand,
    offset: Option<u32>,
    change: Option<NotificationChange>,
    pick: impl FnOnce(&IpcResponse) -> Option<T>,
) -> ServiceReply<T> {
    match service_link() {
        Link::Foreign => ServiceReply::Foreign,
        Link::Unavailable => ServiceReply::Unavailable,
        Link::Running => match request_at(PIPE_NAME, command, offset, change, |pid| {
            pid != 0 && service_pid() == Some(pid)
        }) {
            Ok(r) => pick(&r).map_or(ServiceReply::Unavailable, ServiceReply::Answer),
            Err(_) => ServiceReply::Unavailable,
        },
    }
}

/// Журнал действий (`action_log`) — его читает служба, пишет помощник исправлений; от старых записей к новым.
pub fn action_log() -> ServiceReply<Vec<ActionRecord>> {
    service_request(IpcCommand::ActionLog, None, None, crate::action_log)
}

/// Страница истории для экспорта (`export_history`), начиная с файла `offset`.
pub fn export_history(offset: u32) -> ServiceReply<HistoryReply> {
    service_request(IpcCommand::ExportHistory, Some(offset), None, |r| {
        crate::history_reply(r, offset)
    })
}

/// Удалить учётные данные облака с устройства (`forget_device`). Только локально: в облако служба не обращается.
pub fn forget_device() -> ServiceReply<CloudDevice> {
    service_request(IpcCommand::ForgetDevice, None, None, crate::cloud_device)
}

/// История находок (`history`): служба строит её по своим отчётам.
pub fn history() -> ServiceReply<History> {
    service_request(IpcCommand::History, None, None, crate::history)
}

/// Согласие на загрузку данных об уязвимостях (`threat_data`): дано ли оно, по словам службы.
pub fn threat_data() -> ServiceReply<bool> {
    service_request(IpcCommand::ThreatData, None, None, crate::threat_data)
}

/// Какие уведомления выключены у учётной записи этого процесса (`notifications`): служба узнаёт её по токену подключения.
pub fn notifications_off() -> ServiceReply<Vec<NotificationOff>> {
    service_request(IpcCommand::Notifications, None, None, |r| {
        crate::notifications_off(r)?.ok()
    })
}

/// Выключить или включить уведомления (`set_notifications`); `Err` — код отказа, настройка прежняя.
pub fn set_notifications(
    change: NotificationChange,
) -> ServiceReply<Result<Vec<NotificationOff>, IpcError>> {
    service_request(
        IpcCommand::SetNotifications,
        None,
        Some(change),
        crate::notifications_off,
    )
}

/// Состояние обновлений программы (`update_status`).
pub fn update_status() -> ServiceReply<crate::UpdateStatus> {
    service_request(IpcCommand::UpdateStatus, None, None, crate::update_status)
}

/// Этот процесс — в активной консольной сессии (только её пользователя пускает DACL службы).
fn in_console_session() -> bool {
    let mut s = u32::MAX;
    unsafe {
        ProcessIdToSessionId(GetCurrentProcessId(), &mut s) != 0
            && s == WTSGetActiveConsoleSessionId()
    }
}

/// Классификация: канала нет — `Unavailable`; сервер канала — не процесс службы, или канал есть, а процесса службы
/// нет — `Foreign`. Канал есть, служба запущена, но канал недоступен (занят или DACL не пускает пользователя консоли)
/// дольше, чем наш сервер держит одного клиента, — тоже `Foreign`: имя держит кто-то другой (или поток соединений
/// забивает канал). Вне консольной сессии отказ в доступе ожидаем (DACL), это `Unavailable`.
fn link(name: &str, service_pid: impl Fn() -> Option<u32>, console: bool, hold: Duration) -> Link {
    let end = Instant::now() + hold;
    loop {
        let server = Cell::new(None);
        let r = request(name, IpcCommand::ServiceStatus, |pid| {
            server.set(Some(pid));
            pid != 0 && service_pid() == Some(pid)
        });
        let e = match r {
            Ok(r) if r.service_state() == Some(ServiceState::Running) => return Link::Running,
            Ok(_) => return Link::Unavailable,
            Err(_) if server.get().is_some() => {
                return if server.get() == service_pid() {
                    Link::Unavailable
                } else {
                    Link::Foreign
                };
            }
            Err(e) => e.raw_os_error().map_or(0, |c| c as u32),
        };
        if e == ERROR_FILE_NOT_FOUND || e == 0 {
            return Link::Unavailable;
        }
        // Канал существует, но открыть его не вышло.
        if service_pid().is_none() {
            return Link::Foreign;
        }
        if e == ERROR_ACCESS_DENIED && !console {
            return Link::Unavailable;
        }
        if Instant::now() >= end {
            return Link::Foreign;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::IpcError;
    use std::sync::atomic::AtomicUsize;
    use std::sync::Arc;
    use std::thread;

    fn name() -> String {
        format!(r"\\.\pipe\GuardianAI.test.{}", crate::new_uuid().unwrap())
    }

    fn me_peer() -> Result<Peer, &'static str> {
        current_user().ok_or("ipc: test: no user")
    }

    fn me(pid: u32) -> bool {
        pid == std::process::id()
    }

    /// Сервер в потоке этого процесса; возвращает флаг остановки и журнал отказов.
    fn spawn(
        name: &str,
        expect: fn() -> Result<Peer, &'static str>,
        policy: ClientPolicy,
    ) -> (
        Arc<AtomicBool>,
        Arc<std::sync::Mutex<Vec<String>>>,
        thread::JoinHandle<()>,
    ) {
        spawn_with(name, expect, policy, Arc::new(crate::NoReports))
    }

    fn spawn_with(
        name: &str,
        expect: fn() -> Result<Peer, &'static str>,
        policy: ClientPolicy,
        reports: Arc<dyn ReportBackend + Send>,
    ) -> (
        Arc<AtomicBool>,
        Arc<std::sync::Mutex<Vec<String>>>,
        thread::JoinHandle<()>,
    ) {
        let server = Server::create(name, expect().ok().map(|p| p.user_sid).as_deref()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (s, l) = (stop.clone(), log.clone());
        let snap = crate::new_uuid().unwrap();
        let t = thread::spawn(move || {
            server
                .serve(
                    expect,
                    policy,
                    &|| snap.clone(),
                    &*reports,
                    &crate::NoJournal,
                    &crate::NoLocalData,
                    &s,
                    &|m| l.lock().unwrap().push(m.to_owned()),
                )
                .unwrap();
        });
        (stop, log, t)
    }

    fn stop(
        s: (
            Arc<AtomicBool>,
            Arc<std::sync::Mutex<Vec<String>>>,
            thread::JoinHandle<()>,
        ),
    ) -> Vec<String> {
        s.0.store(true, Ordering::Relaxed);
        s.2.join().unwrap();
        let v = s.1.lock().unwrap().clone();
        v
    }

    #[test]
    fn sddl_has_only_system_and_user() {
        assert_eq!(sddl(None), "D:P(A;;GA;;;SY)");
        assert_eq!(
            sddl(Some("S-1-5-21-1-2-3-1001")),
            "D:P(A;;GA;;;SY)(A;;0x120183;;;S-1-5-21-1-2-3-1001)"
        );
    }

    #[test]
    fn trustee_alias() {
        assert_eq!(sddl_trustee("S-1-5-21-1-2-3-500"), "LA");
        assert_eq!(sddl_trustee("S-1-5-21-1-2-3-501"), "LG");
        assert_eq!(sddl_trustee("S-1-5-21-1-2-3-1001"), "S-1-5-21-1-2-3-1001");
        assert_eq!(sddl_trustee("S-1-5-18"), "S-1-5-18");
    }

    #[test]
    fn installed_desktop_path_rules() {
        let svc = Path::new(r"C:\Program Files\GuardianAI\guardian-agent.exe");
        assert!(is_installed_desktop(
            Path::new(r"c:\program files\guardianai\Guardian-Desktop.exe"),
            svc
        ));
        for bad in [
            r"C:\Users\u\AppData\Local\Temp\guardian-desktop.exe",
            r"C:\Program Files\GuardianAI\sub\guardian-desktop.exe",
            r"C:\Program Files\GuardianAI\evil.exe",
            r"guardian-desktop.exe",
        ] {
            assert!(!is_installed_desktop(Path::new(bad), svc), "{bad}");
        }
    }

    #[test]
    fn process_image_without_opening_process() {
        let me = process_image(std::process::id()).expect("свой образ");
        let exe = std::env::current_exe().unwrap();
        assert!(me.starts_with(r"\Device"), "{me:?}");
        assert_eq!(me.file_name(), exe.file_name());
        assert_eq!(process_image(u32::MAX - 3), None);
    }

    #[test]
    fn unsigned_exe_has_no_signer() {
        assert_eq!(signer(&std::env::current_exe().unwrap()), None);
        assert_eq!(signer(Path::new(r"C:\nonexistent\x.exe")), None);
    }

    #[test]
    fn signed_exe_has_signer() {
        // Любой exe со встроенной подписью Authenticode из стандартной поставки Windows/раннера.
        let candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\PowerShell\7\pwsh.exe",
        ];
        let Some(p) = candidates.iter().map(Path::new).find(|p| p.exists()) else {
            eprintln!("пропуск: нет exe со встроенной подписью");
            return;
        };
        let c = signer(p).expect("подпись");
        assert!(!c.is_empty());
        assert_eq!(signer(p), Some(c));
    }

    #[test]
    fn round_trip_and_acl() {
        let n = name();
        let srv = spawn(&n, me_peer, ClientPolicy::DevAnyPath);
        let r = request(&n, IpcCommand::ServiceStatus, me).unwrap();
        assert_eq!(r.service_state(), Some(ServiceState::Running));
        assert_eq!(r.error(), None);

        // DACL канала: защищён, только SYSTEM и текущий пользователь; ни Everyone, ни AU/IU/BU.
        let c = Conn::open(&n, me).unwrap();
        let sd = c.security().unwrap();
        let me = current_user().unwrap();
        let user = sddl_trustee(&me.user_sid);
        let dacl = &sd[sd.find("D:").unwrap()..];
        assert!(dacl.starts_with("D:P"), "{sd}");
        assert_eq!(dacl.matches("(A;").count(), 2, "{sd}");
        assert!(dacl.contains(";;;SY)"), "{sd}");
        assert!(dacl.contains(&format!("(A;;0x120183;;;{user})")), "{sd}");
        for bad in [";WD)", ";AU)", ";IU)", ";BU)", ";AN)"] {
            assert!(!dacl.contains(bad), "{bad} in {sd}");
        }
        drop(c);
        assert!(
            stop(srv).iter().all(|m| m.contains("io")),
            "только обрыв клиента без запроса"
        );
    }

    #[test]
    fn second_server_instance_is_refused() {
        let n = name();
        let _first = Server::create(&n, None).unwrap();
        assert!(
            Server::create(&n, None).is_err(),
            "FILE_FLAG_FIRST_PIPE_INSTANCE"
        );
    }

    #[test]
    fn client_rejects_foreign_server() {
        let n = name();
        let srv = spawn(&n, me_peer, ClientPolicy::DevAnyPath);
        let e = request(&n, IpcCommand::ServiceStatus, |_| false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        // Нашей службы `GuardianAI` с PID этого процесса нет.
        assert!(!is_guardian_service(std::process::id()));
        stop(srv);
    }

    #[test]
    fn server_checks_session_and_installed_path() {
        fn other_session() -> Result<Peer, &'static str> {
            me_peer().map(|p| Peer {
                session: p.session + 1,
                ..p
            })
        }
        let n = name();
        let srv = spawn(&n, other_session, ClientPolicy::DevAnyPath);
        assert!(request(&n, IpcCommand::ServiceStatus, me).is_err());
        assert_eq!(stop(srv), vec!["ipc: client rejected: session"]);

        // Тестовый exe — не guardian-desktop.exe: релизная политика отклоняет по пути.
        let n = name();
        let srv = spawn(&n, me_peer, ClientPolicy::Installed);
        assert!(request(&n, IpcCommand::ServiceStatus, me).is_err());
        assert_eq!(stop(srv), vec!["ipc: client rejected: path"]);
    }

    #[test]
    fn console_user_choice() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        let names = |s: &str| {
            Some(str::to_owned(match s {
                "S-1-5-21-1-2-3-1001" => r"PC\alice",
                "S-1-12-1-5-6-7-8" => r"AzureAD\Bob",
                _ => return None, // не разрешается (нет связи с контроллером)
            }))
        };
        let bob = || Some(r"azuread\bob".to_owned());
        let none = || None;
        let alice = || Some(r"pc\alice".to_owned());
        // Один профиль, имя не разрешается (Entra ID, домен без контроллера) — он.
        assert_eq!(
            pick_user(v(&["S-1-12-1-9-9-9-9"]), none, names).as_deref(),
            Ok("S-1-12-1-9-9-9-9")
        );
        // Один профиль, имя совпадает с пользователем сессии — он.
        assert_eq!(
            pick_user(v(&["S-1-5-21-1-2-3-1001"]), alice, names).as_deref(),
            Ok("S-1-5-21-1-2-3-1001")
        );
        // Один профиль, но его имя — не пользователь сессии (или имени сессии нет) — отказ.
        assert_eq!(
            pick_user(v(&["S-1-5-21-1-2-3-1001"]), bob, names),
            Err("ipc: console user: name mismatch")
        );
        assert_eq!(
            pick_user(v(&["S-1-5-21-1-2-3-1001"]), none, names),
            Err("ipc: console user: name mismatch")
        );
        // Кириллица и другой регистр: WTS — как набрали при входе, LSA — как хранится.
        let cyr = |s: &str| (s == "S-1-5-21-1-2-3-1003").then(|| r"PC\Юрий".to_owned());
        for typed in [r"pc\юрий", r"PC\ЮРИЙ", r"Pc\юРиЙ"] {
            assert_eq!(
                pick_user(v(&["S-1-5-21-1-2-3-1003"]), || Some(typed.to_owned()), cyr).as_deref(),
                Ok("S-1-5-21-1-2-3-1003"),
                "{typed}"
            );
            assert_eq!(
                pick_user(
                    v(&["S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1003"]),
                    || Some(typed.to_owned()),
                    |s| cyr(s).or_else(|| names(s))
                )
                .as_deref(),
                Ok("S-1-5-21-1-2-3-1003"),
                "{typed}"
            );
        }
        // Другое имя кириллицей — по-прежнему отказ.
        assert_eq!(
            pick_user(
                v(&["S-1-5-21-1-2-3-1003"]),
                || Some(r"PC\юля".to_owned()),
                cyr
            ),
            Err("ipc: console user: name mismatch")
        );
        assert!(same_account_name("ÉLODIE", "élodie") && !same_account_name("юрий", "юри"));
        // Несколько — по имени пользователя сессии.
        assert_eq!(
            pick_user(v(&["S-1-5-21-1-2-3-1001", "S-1-12-1-5-6-7-8"]), bob, names).as_deref(),
            Ok("S-1-12-1-5-6-7-8")
        );
        // Не однозначно, нет имён или никого — отказ (fail closed).
        let ambiguous = Err("ipc: console user: ambiguous");
        assert_eq!(
            pick_user(
                v(&["S-1-5-21-1-2-3-1001", "S-1-5-21-9-9-9-1002"]),
                bob,
                names
            ),
            ambiguous
        );
        assert_eq!(
            pick_user(v(&["S-1-5-21-1-2-3-1001", "S-1-12-1-5-6-7-8"]), none, names),
            ambiguous
        );
        assert_eq!(
            pick_user(v(&[]), bob, names),
            Err("ipc: console user: no loaded profile")
        );
        assert!(is_account_sid("S-1-5-21-1-2-3-500") && is_account_sid("S-1-12-1-5-6-7-8"));
        for s in ["S-1-5-18", "S-1-5-19", "S-1-5-90-0-1", "S-1-5-96-0-1"] {
            assert!(!is_account_sid(s), "{s}");
        }
    }

    #[test]
    fn console_user_is_me_when_in_console_session() {
        if !in_console_session() {
            eprintln!("пропуск: тест не в консольной сессии");
            return;
        }
        assert_eq!(console_user().ok(), current_user());
    }

    #[test]
    fn server_checks_user_from_client_token() {
        // DACL пускает Everyone, но ожидается «пользователь» S-1-1-0: SID из токена клиента — другой → отказ.
        fn everyone() -> Result<Peer, &'static str> {
            me_peer().map(|p| Peer {
                user_sid: "S-1-1-0".into(),
                ..p
            })
        }
        let n = name();
        let srv = spawn(&n, everyone, ClientPolicy::DevAnyPath);
        assert!(request(&n, IpcCommand::ServiceStatus, me).is_err());
        assert_eq!(stop(srv), vec!["ipc: client rejected: user"]);
        // Совпадение SID из токена со своим — `round_trip_and_acl`.
    }

    #[test]
    fn unknown_console_user_closes_pipe_and_logs_reason_once() {
        fn mismatch() -> Result<Peer, &'static str> {
            Err("ipc: console user: name mismatch")
        }
        let n = name();
        let srv = spawn(&n, mismatch, ClientPolicy::DevAnyPath);
        thread::sleep(POLL * 3); // несколько опросов — причина в журнале один раз
                                 // DACL только SYSTEM: клиент не открывает канал.
        assert!(Conn::open(&n, me).is_err());
        assert_eq!(stop(srv), vec!["ipc: console user: name mismatch"]);
    }

    #[test]
    fn unsigned_service_has_no_own_signer() {
        assert_eq!(own_signer(), None, "тестовый exe не подписан");
    }

    /// Клиент по нужному пути, служба (тестовый exe) не подписана: отказ именно по этой причине.
    #[test]
    fn unsigned_service_rejects_installed_desktop() {
        use std::os::windows::process::CommandExt;
        use windows_sys::Win32::System::Threading::CREATE_SUSPENDED;

        let exe = std::env::current_exe().unwrap();
        let desktop = exe.with_file_name(DESKTOP_EXE);
        std::fs::copy(&exe, &desktop).unwrap();
        // Приостановлен: нужен только путь образа процесса, код копии не выполняется.
        let mut child = std::process::Command::new(&desktop)
            .creation_flags(CREATE_SUSPENDED)
            .spawn()
            .unwrap();
        let result = check_installed(child.id());
        child.kill().unwrap();
        child.wait().unwrap();
        let _ = std::fs::remove_file(&desktop);
        assert_eq!(result, Err("ipc: client rejected: service unsigned"));
    }

    #[test]
    fn link_tells_foreign_server_from_absent_service() {
        let hold = Duration::from_millis(800);
        let pid = std::process::id();
        // Канала нет — служба недоступна, не тревога.
        assert_eq!(link(&name(), || None, true, hold), Link::Unavailable);
        assert_eq!(link(&name(), || Some(pid), true, hold), Link::Unavailable);

        // Сервер канала — процесс службы → работает; чей-то ещё → тревога.
        let n = name();
        let srv = spawn(&n, me_peer, ClientPolicy::DevAnyPath);
        assert_eq!(link(&n, || Some(pid), true, hold), Link::Running);
        assert_eq!(link(&n, || None, true, hold), Link::Foreign);
        assert_eq!(link(&n, || Some(pid + 1), true, hold), Link::Foreign);
        stop(srv);

        // Захватчик держит единственный экземпляр занятым (никого не пускает).
        let n = name();
        let squat = Server::create(&n, current_user().map(|p| p.user_sid).as_deref()).unwrap();
        let held = Conn::open(&n, me).unwrap();
        assert_eq!(
            link(&n, || None, true, hold),
            Link::Foreign,
            "службы нет, а канал есть"
        );
        let t = Instant::now();
        assert_eq!(
            link(&n, || Some(pid + 1), true, hold),
            Link::Foreign,
            "служба есть, канал не её"
        );
        assert!(t.elapsed() >= hold);
        drop((held, squat));

        // Захватчик не пускает пользователя (DACL только SYSTEM).
        let n = name();
        let _squat = Server::create(&n, None).unwrap();
        assert_eq!(link(&n, || Some(pid + 1), true, hold), Link::Foreign);
        // Вне консольной сессии отказ DACL службы ожидаем — не тревога.
        assert_eq!(link(&n, || Some(pid + 1), false, hold), Link::Unavailable);
    }

    #[test]
    fn garbage_oversize_and_silence_do_not_stop_server() {
        let n = name();
        let srv = spawn(&n, me_peer, ClientPolicy::DevAnyPath);

        // Мусор вместо запроса → bad_request, без цитирования.
        let c = Conn::open(&n, me).unwrap();
        c.recv().unwrap();
        c.send(b"SECRET garbage").unwrap();
        let r = parse_ipc_response(std::str::from_utf8(&c.recv().unwrap()).unwrap()).unwrap();
        assert_eq!(r.error(), Some(IpcError::BadRequest));
        drop(c);

        // Слишком большое сообщение → разрыв без ответа (send() такое не отправит — пишем в обход).
        let c = Conn::open(&n, me).unwrap();
        c.recv().unwrap();
        let big = vec![b' '; MAX_MESSAGE + 1];
        let h = c.0 .0;
        let _ = overlapped(h, IO_TIMEOUT, |ov| unsafe {
            WriteFile(h, big.as_ptr(), big.len() as u32, null_mut(), ov)
        });
        assert!(c.recv().is_err());
        drop(c);

        // Молчащий клиент → таймаут сервера.
        let c = Conn::open(&n, me).unwrap();
        c.recv().unwrap();
        thread::sleep(IO_TIMEOUT + Duration::from_millis(500));
        drop(c);

        // Повтор токена из другого соединения → bad_token.
        let c1 = Conn::open(&n, me).unwrap();
        let h1 = parse_ipc_hello(std::str::from_utf8(&c1.recv().unwrap()).unwrap()).unwrap();
        drop(c1);
        let c2 = Conn::open(&n, me).unwrap();
        c2.recv().unwrap();
        let replay = IpcRequest::new(
            SchemaVersion::V20,
            h1.token().into(),
            h1.snapshot_id().into(),
            IpcCommand::ServiceStatus,
            None,
            None,
        )
        .unwrap();
        c2.send(&serde_json::to_vec(&replay).unwrap()).unwrap();
        let r = parse_ipc_response(std::str::from_utf8(&c2.recv().unwrap()).unwrap()).unwrap();
        assert_eq!(r.error(), Some(IpcError::BadToken));
        drop(c2);

        // Сервер жив и отвечает.
        let r = request(&n, IpcCommand::ServiceStatus, me).unwrap();
        assert_eq!(r.service_state(), Some(ServiceState::Running));
        let log = stop(srv);
        assert!(log.iter().all(|m| !m.contains("SECRET")), "{log:?}");
        assert!(
            log.iter()
                .any(|m| m == "ipc: client rejected: request refused"),
            "{log:?}"
        );
        assert!(
            log.iter()
                .any(|m| m == "ipc: client rejected: io or oversized"),
            "{log:?}"
        );
    }

    /// Отчёт в несколько сотен килобайт (больше `MAX_MESSAGE`) доходит по настоящему каналу целиком и проходит
    /// разбор; остальные ответы остаются малыми.
    #[test]
    fn large_report_travels_whole_over_the_pipe() {
        struct Big(guardian_shared_types::ScanReport, Arc<AtomicUsize>);
        impl ReportBackend for Big {
            fn delivered(&self, report: &guardian_shared_types::ScanReport) {
                assert_eq!(report, &self.0);
                self.1.fetch_add(1, Ordering::Relaxed);
            }
            fn latest_report(&self, sid: &str) -> crate::ReportAnswer {
                // УГ-13: учётная запись — из токена подключения.
                assert_eq!(sid, current_user().unwrap().user_sid);
                crate::ReportAnswer {
                    state: guardian_shared_types::ReportState::Report,
                    report: Some(self.0.clone()),
                    progress: None,
                }
            }
            fn rescan(&self) -> crate::ReportAnswer {
                crate::ReportAnswer::state(guardian_shared_types::ReportState::TooOften)
            }
            fn cancel_scan(&self) -> crate::ReportAnswer {
                crate::ReportAnswer::state(guardian_shared_types::ReportState::NotRunning)
            }
        }
        let events: Vec<_> = (0..500)
            .map(|i| {
                serde_json::json!({
                    "schema_version": "2.0",
                    "event_id": format!("00000000-0000-4000-8000-{i:012}"),
                    "occurred_at": "2026-12-20T10:00:00Z",
                    "kind": "unusual_connection",
                    "component": "network",
                    "severity": "high",
                    "subject": {"name": "я".repeat(250)},
                    "anonymized": true
                })
            })
            .collect();
        let doc = serde_json::json!({
            "schema_version": "2.0",
            "report_id": "22222222-2222-4222-8222-222222222222",
            "generated_at": "2026-12-20T10:05:00Z",
            "score": 70,
            "status": "attention",
            "events": events,
            "checked_components": ["network"],
            "incomplete_components": [],
            "incomplete_reasons": [],
            "findings": [],
            "infection_assessment": "not_assessed"
        });
        let report = guardian_shared_types::parse_scan_report(&doc.to_string()).unwrap();
        assert!(serde_json::to_vec(&report).unwrap().len() > MAX_MESSAGE * 10);
        let n = name();
        let delivered = Arc::new(AtomicUsize::new(0));
        let srv = spawn_with(
            &n,
            me_peer,
            ClientPolicy::DevAnyPath,
            Arc::new(Big(report.clone(), delivered.clone())),
        );
        let r = request(&n, IpcCommand::LatestReport, me).unwrap();
        assert_eq!(r.report(), Some(&report));
        assert_eq!(report_info(&r).unwrap().report, Some(report));
        // Команды без отчёта по-прежнему отвечают коротким сообщением.
        let r = request(&n, IpcCommand::Rescan, me).unwrap();
        assert_eq!(
            r.report_state(),
            Some(guardian_shared_types::ReportState::TooOften)
        );
        assert!(r.report().is_none());
        stop(srv);
        // Передачей считается только ответ с отчётом.
        assert_eq!(delivered.load(Ordering::Relaxed), 1);
    }

    /// История больше `MAX_MESSAGE` доходит по настоящему каналу: сервер шлёт её с увеличенным пределом.
    #[test]
    fn large_history_travels_whole_over_the_pipe() {
        struct Long(guardian_shared_types::History);
        impl ReportBackend for Long {
            fn history(&self, sid: &str) -> guardian_shared_types::History {
                assert_eq!(sid, current_user().unwrap().user_sid);
                self.0.clone()
            }
            fn latest_report(&self, _: &str) -> crate::ReportAnswer {
                crate::ReportAnswer::state(guardian_shared_types::ReportState::NoReport)
            }
            fn rescan(&self) -> crate::ReportAnswer {
                self.latest_report("")
            }
            fn cancel_scan(&self) -> crate::ReportAnswer {
                self.latest_report("")
            }
        }
        let items = (0..200)
            .map(|i| {
                let f = serde_json::from_str(&format!(
                    r#"{{"rule_id":"R{i}","severity":"low","points":0}}"#
                ))
                .unwrap();
                let at = "2026-12-24T10:00:00Z".to_string();
                guardian_shared_types::HistoryItem::new(f, None, at.clone(), at, None).unwrap()
            })
            .collect();
        let h = guardian_shared_types::History::new(items, vec![], false, None).unwrap();
        assert!(serde_json::to_vec(&h).unwrap().len() > MAX_MESSAGE * 2);
        let n = name();
        let srv = spawn_with(
            &n,
            me_peer,
            ClientPolicy::DevAnyPath,
            Arc::new(Long(h.clone())),
        );
        let r = request(&n, IpcCommand::History, me).unwrap();
        assert_eq!(crate::history(&r), Some(h));
        stop(srv);
    }
}
