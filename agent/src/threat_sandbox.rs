//! Запуск процесса разбора без прав и без сети (T-0155): AppContainer без единой возможности (capability) и задание
//! (job) с пределами. data-inventory: DI-026.
//!
//! - **Сеть.** У контейнера нет `internetClient`/`privateNetworkClientServer`: соединения, в том числе на этот же
//!   компьютер, запрещает сама Windows.
//! - **Файлы, реестр, процессы.** Низкая целостность и отдельный SID: доступ есть только там, где он дан всем
//!   контейнерам (в основном чтение системных файлов). Входной файл и выход — два унаследованных дескриптора, других
//!   процесс не получает. Второй процесс он не запустит (`ActiveProcessLimit = 1`).
//! - **Пределы.** Память — предел задания, время — [`Limits::time`], объём вывода — [`Limits::output`]. Задание
//!   закрылось (в том числе вместе со службой) — процесс завершён.
//!
//! Профиль контейнера не регистрируется (CreateProcessW с `SECURITY_CAPABILITIES` его требует, а служба с ограниченным
//! токеном создать его не может): токен контейнера делает `NtCreateLowBoxToken` из своего же токена, SID выводится из
//! имени. На диске и в реестре следов нет. Не удалось создать токен — процесса нет, и загрузки нет.

use guardian_rules_engine::threat_set::Kind;
use std::ffi::c_void;
use std::fs::File;
use std::io::{self, Read};
use std::mem::{size_of, size_of_val, zeroed};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::Path;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    SetHandleInformation, HANDLE, HANDLE_FLAG_INHERIT, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Isolation::DeriveAppContainerSidFromAppContainerName;
use windows_sys::Win32::Security::{
    FreeSid, PSID, TOKEN_ASSIGN_PRIMARY, TOKEN_DUPLICATE, TOKEN_QUERY,
};
use windows_sys::Win32::System::JobObjects::*;
use windows_sys::Win32::System::SystemServices::JOB_OBJECT_UILIMIT_ALL;
use windows_sys::Win32::System::Threading::*;

/// Имя контейнера. Права этому SID нигде не выдаются.
const CONTAINER: &str = "GuardianAI.ThreatDataParser";

/// Политики смягчения из winbase.h (`PROCESS_CREATION_MITIGATION_POLICY_*_ALWAYS_ON`; в windows-sys их нет).
const MITIGATIONS: u64 = 1 << 28 // WIN32K_SYSTEM_CALL_DISABLE: без системных вызовов окон и графики
    | 1 << 36 // PROHIBIT_DYNAMIC_CODE: без создания исполняемой памяти
    | 1 << 52 // IMAGE_LOAD_NO_REMOTE: без DLL с сетевых путей
    | 1 << 56; // IMAGE_LOAD_NO_LOW_LABEL: без DLL с низкой целостностью
/// `PROCESS_CREATION_CHILD_PROCESS_RESTRICTED`: второй рубеж к `ActiveProcessLimit`.
const NO_CHILDREN: u32 = 1;

#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub memory: usize,
    pub time: Duration,
    pub output: u64,
}

/// Разбор идёт потоком: на файле 2026 года (722 МБ JSON) процесс занимает 3 МБ
/// памяти, работает 15 с и отдаёт 16 МБ.
pub const LIMITS: Limits = Limits {
    memory: 128 * 1024 * 1024,
    time: Duration::from_secs(600),
    output: 128 * 1024 * 1024,
};

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn check(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[link(name = "ntdll")]
unsafe extern "system" {
    fn NtCreateLowBoxToken(
        token: *mut HANDLE,
        existing: HANDLE,
        access: u32,
        attributes: *const c_void,
        package: PSID,
        capability_count: u32,
        capabilities: *const c_void,
        handle_count: u32,
        handles: *const HANDLE,
    ) -> i32;
}

/// Токен контейнера из токена этого процесса: те же ограничения плюс низкая целостность, без возможностей.
fn container_token() -> io::Result<OwnedHandle> {
    let sid = Sid::new()?;
    let (mut own, mut token) = (null_mut(), null_mut());
    // SAFETY: псевдодескриптор своего процесса; дескрипторы сразу переходят во владение; SID живёт до конца функции.
    unsafe {
        check(OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_DUPLICATE | TOKEN_QUERY,
            &mut own,
        ))?;
        let own = OwnedHandle::from_raw_handle(own);
        let status = NtCreateLowBoxToken(
            &mut token,
            own.as_raw_handle(),
            TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY,
            null(),
            sid.0,
            0,
            null(),
            0,
            null(),
        );
        if status < 0 {
            return Err(io::Error::from_raw_os_error(status)); // NTSTATUS: в журнал идёт числом
        }
        Ok(OwnedHandle::from_raw_handle(token))
    }
}

/// SID контейнера; память освобождает `FreeSid`.
struct Sid(PSID);

impl Sid {
    fn new() -> io::Result<Self> {
        let mut sid = null_mut();
        // SAFETY: имя живёт до конца вызова, `sid` — выход.
        let hr = unsafe {
            DeriveAppContainerSidFromAppContainerName(wide(CONTAINER.as_ref()).as_ptr(), &mut sid)
        };
        if hr < 0 || sid.is_null() {
            return Err(io::Error::from_raw_os_error(hr));
        }
        Ok(Self(sid))
    }
}

impl Drop for Sid {
    fn drop(&mut self) {
        // SAFETY: SID выделен DeriveAppContainerSidFromAppContainerName и освобождается один раз.
        unsafe { FreeSid(self.0) };
    }
}

fn job(limits: Limits) -> io::Result<OwnedHandle> {
    // SAFETY: без имени и атрибутов; дескриптор сразу переходит во владение.
    let h = unsafe { CreateJobObjectW(null(), null()) };
    check(i32::from(!h.is_null()))?;
    let job = unsafe { OwnedHandle::from_raw_handle(h) };
    // SAFETY: структура из чисел, нули допустимы.
    let mut i: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { zeroed() };
    i.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        | JOB_OBJECT_LIMIT_ACTIVE_PROCESS
        | JOB_OBJECT_LIMIT_PROCESS_MEMORY
        | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    i.BasicLimitInformation.ActiveProcessLimit = 1;
    i.ProcessMemoryLimit = limits.memory;
    // SAFETY: структура и её размер соответствуют классу.
    check(unsafe {
        SetInformationJobObject(
            h,
            JobObjectExtendedLimitInformation,
            (&i as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast(),
            size_of_val(&i) as u32,
        )
    })?;
    let ui = |limits| {
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            UIRestrictionsClass: limits,
        };
        // SAFETY: структура и её размер соответствуют классу.
        check(unsafe {
            SetInformationJobObject(
                h,
                JobObjectBasicUIRestrictions,
                (&ui as *const JOBOBJECT_BASIC_UI_RESTRICTIONS).cast(),
                size_of_val(&ui) as u32,
            )
        })
    };
    // Бит IME (0x100) Windows 10 не знает и отвергает всё значение: там — остальные восемь.
    ui(JOB_OBJECT_UILIMIT_ALL).or_else(|_| ui(0xFF))?;
    Ok(job)
}

/// Список атрибутов запуска. Значения живут у вызывающего дольше списка.
struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut size = 0;
        // SAFETY: первый вызов только узнаёт размер; буфер выровнен по usize и не меньше размера.
        unsafe { InitializeProcThreadAttributeList(null_mut(), count, 0, &mut size) };
        let mut buf = vec![0usize; size.div_ceil(size_of::<usize>())];
        check(unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), count, 0, &mut size)
        })?;
        Ok(Self(buf))
    }

    fn ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    fn set<T>(&mut self, attribute: u32, value: &T) -> io::Result<()> {
        // SAFETY: список инициализирован; `value` переживает запуск (см. `spawn`).
        check(unsafe {
            UpdateProcThreadAttribute(
                self.ptr(),
                0,
                attribute as usize,
                (value as *const T).cast(),
                size_of::<T>(),
                null_mut(),
                null(),
            )
        })
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: список инициализирован в `new`.
        unsafe { DeleteProcThreadAttributeList(self.ptr()) };
    }
}

/// Дескрипторы наследуемы, пока значение живо.
struct Inherit([HANDLE; 2]);

impl Inherit {
    fn new(handles: [HANDLE; 2]) -> io::Result<Self> {
        let s = Self(handles);
        for h in handles {
            // SAFETY: дескрипторы открыты вызывающим.
            check(unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) })?;
        }
        Ok(s)
    }
}

impl Drop for Inherit {
    fn drop(&mut self) {
        for h in self.0 {
            // SAFETY: дескрипторы переживают это значение (ссылки у `spawn`).
            unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, 0) };
        }
    }
}

/// Запускает `exe args` в контейнере внутри `job`: stdin — `input`, stdout — `output`. Других дескрипторов и
/// консоли у процесса нет, в окружении — только `SystemRoot`, текущий каталог — System32.
fn spawn(
    exe: &Path,
    args: &[&str],
    job: &OwnedHandle,
    input: &impl AsRawHandle,
    output: &impl AsRawHandle,
) -> io::Result<OwnedHandle> {
    let token = container_token()?;
    let handles: [HANDLE; 2] = [input.as_raw_handle(), output.as_raw_handle()];
    // Наследуемы только на время запуска: иначе файл достался бы и другому процессу, который запустит служба.
    let _inherit = Inherit::new(handles)?;
    let jobs: [HANDLE; 1] = [job.as_raw_handle()];
    let mut attrs = Attributes::new(4)?;
    attrs.set(PROC_THREAD_ATTRIBUTE_MITIGATION_POLICY, &MITIGATIONS)?;
    attrs.set(PROC_THREAD_ATTRIBUTE_CHILD_PROCESS_POLICY, &NO_CHILDREN)?;
    attrs.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    attrs.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &jobs)?;

    // SAFETY: структуры из чисел и указателей, нули допустимы.
    let (mut si, mut pi): (STARTUPINFOEXW, PROCESS_INFORMATION) = unsafe { (zeroed(), zeroed()) };
    si.StartupInfo.cb = size_of::<STARTUPINFOEXW>() as u32;
    si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    si.StartupInfo.hStdInput = handles[0];
    si.StartupInfo.hStdOutput = handles[1];
    si.lpAttributeList = attrs.ptr();
    // Аргументы — только константы из кода, без пробелов и кавычек.
    let mut cmd = wide(format!("\"{}\" {}", exe.display(), args.join(" ")).as_ref());
    let cwd = wide(r"C:\Windows\System32".as_ref());
    let env = wide("SystemRoot=C:\\Windows\0".as_ref());
    // SAFETY: все строки, структуры и значения атрибутов живут до конца вызова. Консоли нет (DETACHED_PROCESS): для неё
    // понадобился бы второй процесс (conhost), а задание разрешает один.
    check(unsafe {
        CreateProcessAsUserW(
            token.as_raw_handle(),
            wide(exe.as_os_str()).as_ptr(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
                | DETACHED_PROCESS
                | BELOW_NORMAL_PRIORITY_CLASS,
            env.as_ptr() as *const c_void,
            cwd.as_ptr(),
            (&si as *const STARTUPINFOEXW).cast(),
            &mut pi,
        )
    })?;
    // SAFETY: оба дескриптора получены сейчас и больше никому не принадлежат.
    unsafe {
        drop(OwnedHandle::from_raw_handle(pi.hThread));
        Ok(OwnedHandle::from_raw_handle(pi.hProcess))
    }
}

/// Запускает процесс и отдаёт его вывод в `sink`. `Ok` — процесс сам завершился с кодом 0 в пределах `limits`. `go`
/// вернул `false` (служба останавливается, согласие отозвано) — процесс завершается.
pub fn run(
    exe: &Path,
    args: &[&str],
    input: &File,
    limits: Limits,
    go: &(dyn Fn() -> bool + Sync),
    sink: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let job = job(limits)?;
    let (mut reader, writer) = io::pipe()?;
    let process = spawn(exe, args, &job, input, &writer)?;
    drop(writer); // иначе чтение не увидит конца
    let kill = || {
        // SAFETY: дескриптор задания открыт до конца функции.
        unsafe { TerminateJobObject(job.as_raw_handle(), 1) };
    };
    let killed = AtomicBool::new(false);
    let deadline = Instant::now() + limits.time;
    let out = std::thread::scope(|s| {
        s.spawn(|| {
            // SAFETY: дескриптор процесса открыт до конца функции.
            while unsafe { WaitForSingleObject(process.as_raw_handle(), 100) } != WAIT_OBJECT_0 {
                if Instant::now() >= deadline || !go() {
                    killed.store(true, Ordering::Relaxed);
                    return kill();
                }
            }
        });
        let (mut buf, mut total) = (vec![0u8; 1 << 16], 0u64);
        loop {
            let r = match reader.read(&mut buf) {
                Ok(0) => return Ok(()),
                Ok(n) => {
                    total += n as u64;
                    if total > limits.output {
                        Err(io::Error::other("вывод больше предела"))
                    } else {
                        sink(&buf[..n])
                    }
                }
                Err(e) => Err(e),
            };
            if r.is_err() {
                kill();
                return r;
            }
        }
    });
    out?;
    let mut code = 1;
    // SAFETY: процесс завершён (сторож дождался), дескриптор открыт.
    check(unsafe { GetExitCodeProcess(process.as_raw_handle(), &mut code) })?;
    if killed.load(Ordering::Relaxed) {
        return Err(io::Error::other("процесс разбора прерван"));
    }
    if code != 0 {
        return Err(io::Error::from_raw_os_error(code as i32)); // код выхода: в журнал идёт числом
    }
    Ok(())
}

/// Разбор файла службой: этот же exe с подкомандой [`crate::threat_parse::ARG`].
pub fn parse(
    exe: &Path,
    kind: Kind,
    input: &File,
    go: &(dyn Fn() -> bool + Sync),
    sink: &mut dyn FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let args = [
        crate::threat_parse::ARG,
        crate::threat_parse::kind_arg(kind),
    ];
    run(exe, &args, input, LIMITS, go, sink)
}

/// Что процесс разбора пробует открыть под токеном службы (`--dev-check-threat-parser`, tests/service_lifecycle.rs).
/// Строка журнала и код Windows: 5 — отказ в доступе, 0 — открылось, 2 — объекта нет.
#[cfg(debug_assertions)]
pub const PROBES: [&str; 9] = [
    "threat data: parser probe list data",
    "threat data: parser probe read log",
    "threat data: parser probe write log",
    "threat data: parser probe create in data",
    "threat data: parser probe create in threats",
    "threat data: parser probe read key",
    "threat data: parser probe read update key",
    "threat data: parser probe write key",
    "threat data: parser probe open pipe",
];

/// Подкоманда `parse-threat-data probe` (только debug): код Windows на каждую строку [`PROBES`].
#[cfg(debug_assertions)]
pub fn probe() -> Vec<i32> {
    use std::fs::OpenOptions;
    use windows_sys::Win32::System::Registry::*;
    let code = |r: io::Result<()>| r.map_or_else(|e| e.raw_os_error().unwrap_or(-1), |()| 0);
    let data = Path::new(r"C:\ProgramData\GuardianAI");
    let log = data.join("logs").join("agent.log");
    let create = |p: std::path::PathBuf| code(File::create(p).map(drop));
    let key = |name: &str, access| {
        let (k, mut h) = (wide(name.as_ref()), null_mut());
        // SAFETY: строка с нулём; открытый ключ закроется с концом процесса.
        unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, k.as_ptr(), 0, access, &mut h) as i32 }
    };
    // Канала может ещё не быть (служба стартует) или все экземпляры заняты (231): ждём определённого ответа.
    let end = Instant::now() + Duration::from_secs(8);
    let pipe = loop {
        let open = OpenOptions::new()
            .read(true)
            .write(true)
            .open(guardian_ipc::PIPE_NAME);
        let c = code(open.map(drop));
        if ![2, 231].contains(&c) || Instant::now() > end {
            break c;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    vec![
        code(std::fs::read_dir(data).map(drop)),
        code(File::open(&log).map(drop)),
        code(OpenOptions::new().append(true).open(&log).map(drop)),
        create(data.join("probe.tmp")),
        create(data.join("threats").join("probe.tmp")),
        key(r"SOFTWARE\GuardianAI", KEY_READ | KEY_WOW64_64KEY),
        key(r"SOFTWARE\GuardianAI\Update", KEY_READ | KEY_WOW64_64KEY),
        key(r"SOFTWARE\GuardianAI", KEY_SET_VALUE | KEY_WOW64_64KEY),
        pipe,
    ]
}

/// Запускает [`probe`] в контейнере с рабочими пределами и отдаёт её коды.
#[cfg(debug_assertions)]
pub fn run_probe(exe: &Path) -> io::Result<Vec<i32>> {
    let mut out = Vec::new();
    let args = [crate::threat_parse::ARG, "probe"];
    run(
        exe,
        &args,
        &File::open("NUL")?,
        LIMITS,
        &|| true,
        &mut |b| {
            out.extend_from_slice(b);
            Ok(())
        },
    )?;
    let text = String::from_utf8_lossy(&out);
    Ok(text.lines().filter_map(|l| l.parse().ok()).collect())
}
