//! Процесс разбора CISA KEV и NVD на настоящей Windows (T-0155): права, сеть, пределы. Проверки «изнутри» — этот же
//! тестовый exe, запущенный в контейнере с `--exact probe_*`. Наружу не уходит ничего: адрес проверки —
//! зарезервированный 192.0.2.1 (RFC 5737), и соединение запрещает Windows до отправки пакета.
#![cfg(windows)]

use flate2::{write::GzEncoder, Compression};
use guardian_agent::threat_sandbox::{parse, run, Limits, LIMITS};
use guardian_rules_engine::threat_set::{read, Kind};
use std::fs::File;
use std::io::{self, Write};
use std::net::{TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const AGENT: &str = env!("CARGO_BIN_EXE_guardian-agent");

fn tmp(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("guardian-sandbox-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn file(dir: &Path, data: &[u8]) -> File {
    let p = dir.join("input.bin");
    std::fs::write(&p, data).unwrap();
    File::open(p).unwrap()
}

fn gz(chunks: impl Iterator<Item = Vec<u8>>) -> Vec<u8> {
    let mut e = GzEncoder::new(Vec::new(), Compression::fast());
    chunks.for_each(|c| e.write_all(&c).unwrap());
    e.finish().unwrap()
}

fn collect(kind: Kind, input: &File) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    parse(Path::new(AGENT), kind, input, &|| true, &mut |b| {
        out.extend_from_slice(b);
        Ok(())
    })?;
    Ok(out)
}

const KEV: &[u8] = br#"{"dateReleased":"2027-01-01T00:00:00Z","vulnerabilities":[{"cveID":"CVE-2026-0001","vendorProject":"V","product":"P"}]}"#;

#[test]
fn real_parser_works_inside_the_container() {
    let d = tmp("ok");
    let input = file(&d, KEV);
    let out = collect(Kind::Kev, &input).expect("разбор в контейнере");
    assert_eq!(read(&out[..]).unwrap().records, 1);
    // Входной файл наследуем только на время запуска: другой процесс службы его не получит.
    let mut flags = 0;
    // SAFETY: дескриптор файла открыт.
    unsafe {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Foundation::{GetHandleInformation, HANDLE_FLAG_INHERIT};
        assert_ne!(GetHandleInformation(input.as_raw_handle(), &mut flags), 0);
        assert_eq!(
            flags & HANDLE_FLAG_INHERIT,
            0,
            "дескриптор остался наследуемым"
        );
    }
    let nvd = br#"{"timestamp":"2027-01-01T00:00:00","vulnerabilities":[{"cve":{"id":"CVE-2026-0001"}}]}"#;
    let out = collect(Kind::Nvd, &file(&d, &gz([nvd.to_vec()].into_iter()))).expect("разбор NVD");
    assert_eq!(read(&out[..]).unwrap().records, 1);
    let _ = std::fs::remove_dir_all(d);
}

/// user32.dll при загрузке открывает оконную станцию службы, куда контейнеру нельзя: с ней разбор под службой не стартует
/// (0xC0000142), а под обычным пользователем работает. Поэтому её в процессе быть не должно (`/DELAYLOAD`, build.rs).
#[test]
fn parser_process_does_not_load_user32() {
    use std::process::{Command, Stdio};
    let mut p = Command::new(AGENT)
        .args(["parse-threat-data", "kev"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(1)); // загрузился и ждёт stdin
    let list = Command::new(r"C:\Windows\System32\tasklist.exe")
        .args(["/m", "/fi", &format!("PID eq {}", p.id())])
        .output()
        .unwrap();
    p.kill().unwrap();
    p.wait().unwrap();
    let list = String::from_utf8_lossy(&list.stdout).to_lowercase();
    assert!(list.contains("kernel32.dll"), "список DLL получен: {list}");
    assert!(!list.contains("user32.dll"), "{list}");
}

/// Негодный файл — код выхода не 0, зависание — завершение по времени, раздувание памяти — по пределу задания. Вызвавший
/// процесс каждый раз получает ошибку и работает дальше.
#[test]
fn crash_hang_and_memory_growth_end_as_errors() {
    let d = tmp("bad");
    assert!(collect(Kind::Kev, &file(&d, b"not json")).is_err());

    // Зависание: на stdin — канал, в который никто не пишет.
    let (silent, _keep) = io::pipe().unwrap();
    let silent = File::from(std::os::windows::io::OwnedHandle::from(silent));
    let quick = Limits {
        time: Duration::from_secs(2),
        ..LIMITS
    };
    let args = ["parse-threat-data", "kev"];
    let t = Instant::now();
    assert!(run(
        Path::new(AGENT),
        &args,
        &silent,
        quick,
        &|| true,
        &mut |_| Ok(())
    )
    .is_err());
    assert!(
        (1..10).contains(&t.elapsed().as_secs()),
        "{:?}",
        t.elapsed()
    );

    // Остановка службы или отзыв согласия не ждут предела времени.
    let t = Instant::now();
    assert!(run(
        Path::new(AGENT),
        &args,
        &silent,
        LIMITS,
        &|| false,
        &mut |_| Ok(())
    )
    .is_err());
    assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());

    // Память: один и тот же запрос на 200 МБ проходит при пределе 512 МБ и обрывается при 64 МБ.
    let args = [
        "probe_memory",
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ];
    let (me, input) = (std::env::current_exe().unwrap(), file(&d, b""));
    let take = |memory| {
        run(
            &me,
            &args,
            &input,
            Limits { memory, ..LIMITS },
            &|| true,
            &mut |_| Ok(()),
        )
    };
    take(512 << 20).expect("в пределах");
    assert!(take(64 << 20).is_err());

    // Предел вывода.
    let none = Limits {
        output: 10,
        ..LIMITS
    };
    let args = ["parse-threat-data", "kev"];
    assert!(run(
        Path::new(AGENT),
        &args,
        &file(&d, KEV),
        none,
        &|| true,
        &mut |_| Ok(())
    )
    .is_err());

    assert!(
        collect(Kind::Kev, &file(&d, KEV)).is_ok(),
        "следующий разбор работает"
    );
    let _ = std::fs::remove_dir_all(d);
}

#[test]
#[ignore = "запускается внутри контейнера тестом crash_hang_and_memory_growth_end_as_errors"]
fn probe_memory() {
    assert_eq!(std::hint::black_box(vec![1u8; 200 << 20]).len(), 200 << 20);
}

/// Токен и возможности процесса в контейнере: выполняется внутри него (`--ignored`), пишет строки в stdout.
#[test]
#[ignore = "запускается внутри контейнера тестом container_has_no_network_and_no_rights"]
fn probe_inside_container() {
    use windows_sys::Win32::Security::*;
    use windows_sys::Win32::System::Threading::{
        GetCurrentProcess, GetProcessMitigationPolicy, OpenProcessToken, ProcessChildProcessPolicy,
        ProcessDynamicCodePolicy, ProcessImageLoadPolicy, ProcessSystemCallDisablePolicy,
    };
    let mut given = String::new();
    io::stdin().read_line(&mut given).unwrap();
    let (port, secret) = given.trim().split_once('|').unwrap();

    let number = |class: TOKEN_INFORMATION_CLASS| {
        let mut buf = [0u64; 512];
        let (mut token, mut n) = (std::ptr::null_mut(), 0);
        // SAFETY: псевдодескриптор своего процесса; буфер с запасом, его размер передан.
        unsafe {
            assert_ne!(
                OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token),
                0
            );
            let size = std::mem::size_of_val(&buf) as u32;
            assert_ne!(
                GetTokenInformation(token, class, buf.as_mut_ptr().cast(), size, &mut n),
                0
            );
        }
        buf
    };
    println!(
        "\nprobe appcontainer={}",
        number(TokenIsAppContainer)[0] as u32
    );
    println!("probe capabilities={}", number(TokenCapabilities)[0] as u32);
    let level = number(TokenIntegrityLevel);
    // SAFETY: TOKEN_MANDATORY_LABEL с SID внутри того же буфера.
    let rid = unsafe {
        let sid = (*level.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
        *GetSidSubAuthority(sid, 0)
    };
    println!("probe integrity={rid:#x}");

    let code = |r: io::Result<()>| {
        r.map_or_else(
            |e| e.raw_os_error().unwrap_or(-1).to_string(),
            |()| "ok".into(),
        )
    };
    let policy = |p| {
        let mut flags = 0u32;
        // SAFETY: все эти политики — u32 флагов; размер передан.
        let ok = unsafe {
            GetProcessMitigationPolicy(GetCurrentProcess(), p, (&mut flags as *mut u32).cast(), 4)
        };
        assert_ne!(ok, 0, "политика {p}");
        flags & 3
    };
    println!("probe no_win32k={}", policy(ProcessSystemCallDisablePolicy));
    println!("probe no_dynamic_code={}", policy(ProcessDynamicCodePolicy));
    println!("probe image_load={}", policy(ProcessImageLoadPolicy)); // 1 — не с сети, 2 — не с низкой целостностью
    println!("probe no_children={}", policy(ProcessChildProcessPolicy));
    let second = Duration::from_secs(3);
    let tcp = |a: &str| code(TcpStream::connect_timeout(&a.parse().unwrap(), second).map(drop));
    println!("probe tcp_internet={}", tcp("192.0.2.1:443"));
    println!(
        "probe tcp_this_computer={}",
        tcp(&format!("127.0.0.1:{port}"))
    );
    // Отправка UDP «успешна», но пакет Windows отбрасывает: доставку проверяет вызвавший тест.
    let sent = UdpSocket::bind("0.0.0.0:0")
        .and_then(|s| s.send_to(b"from container", format!("127.0.0.1:{port}")));
    println!("probe udp_send={}", code(sent.map(drop)));
    println!(
        "probe read_user_file={}",
        code(File::open(secret).map(drop))
    );
    let beside = Path::new(secret).with_file_name("created.txt");
    println!(
        "probe create_user_file={}",
        code(File::create(beside).map(drop))
    );
    println!(
        "probe write_programdata={}",
        code(File::create(r"C:\ProgramData\guardian-probe.txt").map(drop))
    );
    let child = std::process::Command::new(r"C:\Windows\System32\whoami.exe").status();
    println!(
        "probe start_process={}",
        child.map_or_else(|e| e.to_string(), |_| "ok".into())
    );
}

#[test]
fn container_has_no_network_and_no_rights() {
    let d = tmp("probe");
    let secret = d.join("secret.txt");
    std::fs::write(&secret, "x").unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let udp = UdpSocket::bind(("127.0.0.1", port)).unwrap();
    let input = file(&d, format!("{port}|{}\n", secret.display()).as_bytes());
    let args = [
        "probe_inside_container",
        "--exact",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ];
    let mut out = Vec::new();
    let me = std::env::current_exe().unwrap();
    let r = run(&me, &args, &input, LIMITS, &|| true, &mut |b| {
        out.extend_from_slice(b);
        Ok(())
    });
    let text = String::from_utf8_lossy(&out).into_owned();
    let probes: Vec<_> = text
        .lines()
        .filter_map(|l| l.strip_prefix("probe "))
        .collect();
    println!("{}", probes.join("\n")); // вывод для PR: cargo test … -- --nocapture
    r.unwrap_or_else(|e| panic!("{e}: {text}"));
    let get = |k: &str| {
        let line = probes
            .iter()
            .find_map(|l| l.strip_prefix(k)?.strip_prefix('='));
        line.unwrap_or_else(|| panic!("нет {k}: {text}"))
    };
    assert_eq!((get("appcontainer"), get("capabilities")), ("1", "0"));
    assert_eq!(get("integrity"), "0x1000", "низкая целостность");
    for k in ["no_win32k", "no_dynamic_code", "no_children"] {
        assert_eq!(get(k), "1", "{k}");
    }
    assert_eq!(get("image_load"), "3");
    // 10013 — WSAEACCES: запрещено Windows, а не «не ответил».
    assert_eq!(get("tcp_internet"), "10013");
    assert_ne!(get("tcp_this_computer"), "ok");
    for k in ["read_user_file", "create_user_file", "write_programdata"] {
        assert_eq!(get(k), "5", "{k}: нет доступа");
    }
    assert_ne!(get("start_process"), "ok");
    // Дошёл только пакет обычного процесса, отправленный позже пакета из контейнера.
    let own = UdpSocket::bind("127.0.0.1:0").unwrap();
    own.send_to(b"ordinary", ("127.0.0.1", port)).unwrap();
    udp.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    let mut buf = [0; 64];
    let n = udp.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"ordinary", "UDP из контейнера не доставлен");
    assert!(!d.join("created.txt").exists());
    // Тот же файл и порт обычному процессу доступны: запрещает именно контейнер.
    assert!(File::open(&secret).is_ok() && TcpStream::connect(("127.0.0.1", port)).is_ok());
    let _ = std::fs::remove_dir_all(d);
}
