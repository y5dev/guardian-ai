//! ВРЕМЕННЫЙ замер T-0223 (#459), в слияние не идёт. Пишет прямо в stderr: такой вывод libtest не перехватывает.
#![cfg(windows)]

use guardian_agent::threat_sandbox::{run, LIMITS};
use std::fs::File;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

const AGENT: &str = env!("CARGO_BIN_EXE_guardian-agent");

fn say(line: String) {
    // Не eprintln!: его libtest перехватывает и у прошедшего теста не показывает.
    let text = format!("T0223 {line}\n");
    io::stderr().write_all(text.as_bytes()).unwrap();
}

/// (до первого вопроса `go`, от него до возврата `run`), мс.
fn cancel_once() -> (u128, u128) {
    let (silent, _keep) = io::pipe().unwrap();
    let silent = File::from(std::os::windows::io::OwnedHandle::from(silent));
    let asked = OnceLock::new();
    let go = || {
        asked.get_or_init(Instant::now);
        false
    };
    let args = ["parse-threat-data", "kev"];
    let t = Instant::now();
    assert!(
        run(Path::new(AGENT), &args, &silent, LIMITS, &go, &mut |_| Ok(
            ()
        ))
        .is_err()
    );
    let asked: &Instant = asked.get().unwrap();
    ((*asked - t).as_millis(), asked.elapsed().as_millis())
}

fn series(name: &str, n: usize) {
    let (mut before, mut after): (Vec<_>, Vec<_>) = (0..n).map(|_| cancel_once()).unzip();
    before.sort_unstable();
    after.sort_unstable();
    let slow = after.iter().filter(|&&ms| ms >= 4000).count();
    say(format!(
        "{name}: n={n} до отмены мс медиана={} макс={}; от отмены до возврата мс медиана={} макс={}; >=4с: {slow}",
        before[n / 2],
        before[n - 1],
        after[n / 2],
        after[n - 1]
    ));
}

/// Исполняемые файлы тестов этого crate: target/debug/build/guardian-agent/<хеш>/out/<имя>-<хеш>.exe.
fn test_exes(prefix: &str) -> Vec<PathBuf> {
    let me = std::env::current_exe().unwrap();
    let package = me.ancestors().nth(3).unwrap();
    let mut found = Vec::new();
    for unit in std::fs::read_dir(package).unwrap().flatten() {
        let Ok(out) = std::fs::read_dir(unit.path().join("out")) else {
            continue;
        };
        for f in out.flatten().map(|f| f.path()) {
            let name = f.file_name().unwrap().to_string_lossy().into_owned();
            if name.starts_with(prefix) && name.ends_with(".exe") {
                found.push(f);
            }
        }
    }
    found
}

#[test]
fn measure() {
    series("без нагрузки", 20);

    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        for _ in 0..2 * std::thread::available_parallelism().unwrap().get() {
            s.spawn(|| {
                while !stop.load(Ordering::Relaxed) {
                    std::hint::spin_loop();
                }
            });
        }
        series("загрузка процессора", 20);
        stop.store(true, Ordering::Relaxed);
    });

    // Соседний тест: обычный std::process::Command, процесс живёт 6 с.
    let stop = AtomicBool::new(false);
    std::thread::scope(|s| {
        s.spawn(|| {
            let mut alive: Vec<(Instant, std::process::Child)> = Vec::new();
            while !stop.load(Ordering::Relaxed) {
                let child = Command::new(AGENT)
                    .args(["parse-threat-data", "kev"])
                    .stdin(Stdio::piped())
                    .stdout(Stdio::null())
                    .spawn()
                    .unwrap();
                alive.push((Instant::now(), child));
                alive.retain_mut(|(born, c)| {
                    let keep = born.elapsed() < Duration::from_secs(6);
                    if !keep {
                        let _ = c.kill();
                        let _ = c.wait();
                    }
                    keep
                });
                std::thread::sleep(Duration::from_millis(30));
            }
            for (_, mut c) in alive {
                let _ = c.kill();
                let _ = c.wait();
            }
        });
        series("рядом std::process::Command", 20);
        stop.store(true, Ordering::Relaxed);
    });

    let exes = test_exes("threat_sandbox-");
    assert_eq!(exes.len(), 1, "{exes:?}");
    let (mut failed, t) = (0, Instant::now());
    for i in 0..20 {
        let out = Command::new(&exes[0]).output().unwrap();
        if !out.status.success() {
            failed += 1;
            say(format!(
                "прогон {i}: {}",
                String::from_utf8_lossy(&out.stdout)
            ));
        }
    }
    say(format!(
        "threat_sandbox 20 раз: упало {failed}, всего {} с",
        t.elapsed().as_secs()
    ));
}
