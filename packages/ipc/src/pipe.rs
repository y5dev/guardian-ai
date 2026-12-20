//! Именованный канал Windows: сервер (служба) и клиент (десктоп).
//!
//! Сервер: один экземпляр канала на всё время работы (`FILE_FLAG_FIRST_PIPE_INSTANCE`, `nMaxInstances = 1`) —
//! занять имя раньше службы нельзя незаметно (создание падает), а после старта второй экземпляр не создать.
//! DACL: SYSTEM + интерактивный пользователь активной консольной сессии, без Everyone/Authenticated Users/
//! Interactive; пользователю — только чтение/запись данных, без `FILE_CREATE_PIPE_INSTANCE`. Удалённые клиенты
//! отклоняются. Клиент проверяется до первого сообщения: сессия, PID, а в релизе — путь установки и подпись exe.
//! Клиенты обслуживаются по одному, каждая операция с таймаутом — мусор и зависшие клиенты не роняют службу.
//!
//! Клиент: проверяет, что сервер канала — процесс нашей службы (PID из канала = PID службы `GuardianAI` в SCM), и
//! разрешает серверу только идентификацию (`SECURITY_IDENTIFICATION`), а не действия от имени пользователя.
//!
//! data-inventory: DI-018 (сессия, PID, путь и подпись exe клиента; SID пользователя консоли — только в памяти).

use crate::{Session, IO_TIMEOUT, MAX_MESSAGE, PIPE_NAME, SERVICE_NAME};
use guardian_shared_types::{
    parse_ipc_hello, parse_ipc_response, IpcCommand, IpcRequest, IpcResponse, SchemaVersion,
    ServiceState,
};
use std::ffi::c_void;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use windows_sys::Wdk::System::SystemInformation::NtQuerySystemInformation;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, LocalFree, ERROR_IO_PENDING, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    HANDLE, INVALID_HANDLE_VALUE, UNICODE_STRING, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertSecurityDescriptorToStringSecurityDescriptorW, ConvertSidToStringSidW,
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SetSecurityInfo,
    SDDL_REVISION_1, SE_KERNEL_OBJECT,
};
use windows_sys::Win32::Security::WinTrust::{
    WTHelperGetProvSignerFromChain, WTHelperProvDataFromStateData, WinVerifyTrust,
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Security::{
    GetSecurityDescriptorDacl, GetTokenInformation, IsTokenRestricted, LookupAccountNameW,
    TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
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
    GetNamedPipeClientSessionId, GetNamedPipeServerProcessId, SetNamedPipeHandleState,
    WaitNamedPipeW, PIPE_READMODE_MESSAGE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
    PIPE_WAIT,
};
use windows_sys::Win32::System::RemoteDesktop::{
    ProcessIdToSessionId, WTSDomainName, WTSFreeMemory, WTSGetActiveConsoleSessionId,
    WTSQuerySessionInformationW, WTSUserName, WTS_CURRENT_SERVER_HANDLE, WTS_INFO_CLASS,
};
use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_STATUS_PROCESS,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, GetCurrentProcessId, OpenProcessToken, WaitForSingleObject,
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

/// Интерактивный пользователь активной консольной сессии; `None` — никто не вошёл.
// ponytail: только консольная сессия; RDP-сессии не обслуживаются — добавить, если появится такой сценарий.
pub fn console_user() -> Option<Peer> {
    let session = unsafe { WTSGetActiveConsoleSessionId() };
    if session == u32::MAX {
        return None;
    }
    let user = wts_string(session, WTSUserName)?;
    let domain = wts_string(session, WTSDomainName)?;
    if user.is_empty() {
        return None;
    }
    let user_sid = account_sid(&format!("{domain}\\{user}"))?;
    Some(Peer { session, user_sid })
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
    let mut buf = vec![0u64; 64]; // TOKEN_USER + SID, выровнено
    let mut n = 0;
    let ok = unsafe {
        GetTokenInformation(
            tok.0,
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
    Some(Peer {
        session,
        user_sid: sid_string(user.User.Sid)?,
    })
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

fn account_sid(account: &str) -> Option<String> {
    let name = wide(account);
    let (mut sid, mut sid_len) = (vec![0u64; 16], 128u32);
    let (mut dom, mut dom_len) = (vec![0u16; 256], 256u32);
    let mut use_ = 0;
    let ok = unsafe {
        LookupAccountNameW(
            null(),
            name.as_ptr(),
            sid.as_mut_ptr().cast(),
            &mut sid_len,
            dom.as_mut_ptr(),
            &mut dom_len,
            &mut use_,
        )
    };
    if ok == 0 {
        return None;
    }
    sid_string(sid.as_mut_ptr().cast())
}

fn sid_string(sid: PSID) -> Option<String> {
    let mut p = null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut p) } == 0 {
        return None;
    }
    let _free = Local(p.cast());
    let s = from_wide(p);
    // Строка уйдёт в SDDL: только вид S-1-…, без символов разметки SDDL.
    (s.starts_with("S-1-")
        && s.bytes()
            .all(|c| c.is_ascii_digit() || c == b'-' || c == b'S'))
    .then_some(s)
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

/// Одно сообщение (режим сообщений канала). Больше `MAX_MESSAGE` — ошибка `ERROR_MORE_DATA`.
fn recv(h: HANDLE) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; MAX_MESSAGE];
    let n = overlapped(h, IO_TIMEOUT, |ov| unsafe {
        ReadFile(h, buf.as_mut_ptr(), MAX_MESSAGE as u32, null_mut(), ov)
    })?;
    buf.truncate(n as usize);
    Ok(buf)
}

fn send(h: HANDLE, data: &[u8]) -> io::Result<()> {
    if data.len() > MAX_MESSAGE {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let n = overlapped(h, IO_TIMEOUT, |ov| unsafe {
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
    /// пока сервер ждёт клиента, DACL канала меняется вслед за пользователем консоли. `snapshot` — текущий снимок
    /// состояния службы. `log` получает только фиксированные строки (без данных клиента).
    pub fn serve(
        &self,
        expect: fn() -> Option<Peer>,
        policy: ClientPolicy,
        snapshot: &dyn Fn() -> String,
        stop: &AtomicBool,
        log: &dyn Fn(&'static str),
    ) -> io::Result<()> {
        let h = self.h.0;
        let mut acl = self.acl.clone();
        while !stop.load(Ordering::Relaxed) {
            let peer = expect();
            let user = peer.as_ref().map(|p| p.user_sid.clone());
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
                Some(p) => serve_one(h, p, policy, snapshot),
                None => Err("ipc: client rejected: no console user"),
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
) -> Result<(), &'static str> {
    let (mut session, mut pid) = (u32::MAX, 0);
    if unsafe { GetNamedPipeClientSessionId(h, &mut session) } == 0 || session != peer.session {
        return Err("ipc: client rejected: session");
    }
    if unsafe { GetNamedPipeClientProcessId(h, &mut pid) } == 0 || pid == 0 {
        return Err("ipc: client rejected: pid");
    }
    if policy == ClientPolicy::Installed {
        check_installed(pid)?;
    }
    let (s, hello) = Session::new(&snapshot()).map_err(|_| "ipc: client rejected: internal")?;
    let hello = serde_json::to_vec(&hello).map_err(|_| "ipc: client rejected: internal")?;
    send(h, &hello).map_err(|_| "ipc: client rejected: io")?;
    let req = recv(h).map_err(|_| "ipc: client rejected: io or oversized")?;
    let resp = s.answer(&req, &snapshot());
    let out = serde_json::to_vec(&resp).map_err(|_| "ipc: client rejected: internal")?;
    send(h, &out).map_err(|_| "ipc: client rejected: io")?;
    // Дождаться, пока клиент прочитает ответ и закроет канал (DisconnectNamedPipe выбросил бы непрочитанное).
    let mut b = [0u8; 1];
    let _ = overlapped(h, IO_TIMEOUT, |ov| unsafe {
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
    let own_exe = std::env::current_exe().map_err(|_| "ipc: client rejected: internal")?;
    let desktop = own_exe.with_file_name(DESKTOP_EXE);
    let own_signer = signer(&own_exe).ok_or("ipc: client rejected: service unsigned")?;
    if signer(&desktop).as_deref() != Some(own_signer.as_slice()) {
        return Err("ipc: client rejected: signature");
    }
    Ok(())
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
        recv(self.0 .0)
    }

    pub fn send(&self, data: &[u8]) -> io::Result<()> {
        send(self.0 .0, data)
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
    let c = Conn::open(name, server_ok)?;
    let hello = c.recv()?;
    let hello = parse_ipc_hello(std::str::from_utf8(&hello).map_err(bad)?).map_err(bad)?;
    let req = IpcRequest::new(
        SchemaVersion::V20,
        hello.token().to_owned(),
        hello.snapshot_id().to_owned(),
        command,
    )
    .map_err(bad)?;
    c.send(&serde_json::to_vec(&req).map_err(bad)?)?;
    let resp = c.recv()?;
    parse_ipc_response(std::str::from_utf8(&resp).map_err(bad)?).map_err(bad)
}

/// PID принадлежит запущенной службе `GuardianAI` (SCM; создать или перенастроить службу может только администратор).
pub fn is_guardian_service(pid: u32) -> bool {
    unsafe {
        let scm = OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT);
        if scm.is_null() {
            return false;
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
        ok && st.dwCurrentState == SERVICE_RUNNING && pid != 0 && st.dwProcessId == pid
    }
}

/// Служба запущена и ответила по каналу по умолчанию (сервер проверен по SCM, ответ — по схеме).
pub fn service_running() -> bool {
    matches!(
        request(PIPE_NAME, IpcCommand::ServiceStatus, is_guardian_service),
        Ok(r) if r.service_state() == Some(ServiceState::Running)
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use guardian_shared_types::IpcError;
    use std::sync::Arc;
    use std::thread;

    fn name() -> String {
        format!(r"\\.\pipe\GuardianAI.test.{}", crate::new_uuid().unwrap())
    }

    fn me(pid: u32) -> bool {
        pid == std::process::id()
    }

    /// Сервер в потоке этого процесса; возвращает флаг остановки и журнал отказов.
    fn spawn(
        name: &str,
        expect: fn() -> Option<Peer>,
        policy: ClientPolicy,
    ) -> (
        Arc<AtomicBool>,
        Arc<std::sync::Mutex<Vec<String>>>,
        thread::JoinHandle<()>,
    ) {
        let server = Server::create(name, expect().map(|p| p.user_sid).as_deref()).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let log = Arc::new(std::sync::Mutex::new(Vec::new()));
        let (s, l) = (stop.clone(), log.clone());
        let snap = crate::new_uuid().unwrap();
        let t = thread::spawn(move || {
            server
                .serve(expect, policy, &|| snap.clone(), &s, &|m| {
                    l.lock().unwrap().push(m.to_owned())
                })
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
        let srv = spawn(&n, current_user, ClientPolicy::DevAnyPath);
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
        let srv = spawn(&n, current_user, ClientPolicy::DevAnyPath);
        let e = request(&n, IpcCommand::ServiceStatus, |_| false).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        // Нашей службы `GuardianAI` с PID этого процесса нет.
        assert!(!is_guardian_service(std::process::id()));
        stop(srv);
    }

    #[test]
    fn server_checks_session_and_installed_path() {
        fn other_session() -> Option<Peer> {
            current_user().map(|p| Peer {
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
        let srv = spawn(&n, current_user, ClientPolicy::Installed);
        assert!(request(&n, IpcCommand::ServiceStatus, me).is_err());
        assert_eq!(stop(srv), vec!["ipc: client rejected: path"]);
    }

    #[test]
    fn garbage_oversize_and_silence_do_not_stop_server() {
        let n = name();
        let srv = spawn(&n, current_user, ClientPolicy::DevAnyPath);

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
}
