//! Нагрузка фоновой проверки на настоящей машине (T-0037): те же этапы, что в службе. Отдельный процесс — `com::init`
//! один на процесс. Пороги — docs/PERF_BASELINE.md (CPU проверки ≤ 5 с, пик памяти ≤ 500 МБ).
#![cfg(windows)]

use guardian_agent::baseline::Baseline;
use guardian_agent::report_state::LiveReport;
use guardian_agent::scan::{full_scan, Outcome, Run};
use std::sync::Arc;
use std::time::Instant;
use windows_sys::Win32::Foundation::FILETIME;
use windows_sys::Win32::System::ProcessStatus::{K32GetProcessMemoryInfo, PROCESS_MEMORY_COUNTERS};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessTimes};

fn cpu_secs() -> f64 {
    let zero = FILETIME {
        dwLowDateTime: 0,
        dwHighDateTime: 0,
    };
    let (mut created, mut exited, mut kernel, mut user) = (zero, zero, zero, zero);
    // SAFETY: четыре выходные структуры живы; GetCurrentProcess — псевдо-дескриптор.
    let ok = unsafe {
        GetProcessTimes(
            GetCurrentProcess(),
            &mut created,
            &mut exited,
            &mut kernel,
            &mut user,
        )
    };
    assert_ne!(ok, 0);
    let t = |f: FILETIME| (u64::from(f.dwHighDateTime) << 32) | u64::from(f.dwLowDateTime);
    (t(kernel) + t(user)) as f64 / 1e7
}

fn peak_ws_mb() -> f64 {
    // SAFETY: структура нулевая с заданным cb; GetCurrentProcess — псевдо-дескриптор.
    let mut m: PROCESS_MEMORY_COUNTERS = unsafe { std::mem::zeroed() };
    m.cb = std::mem::size_of::<PROCESS_MEMORY_COUNTERS>() as u32;
    unsafe { K32GetProcessMemoryInfo(GetCurrentProcess(), &mut m, m.cb) };
    m.PeakWorkingSetSize as f64 / 1_048_576.0
}

#[test]
fn background_scan_cost_is_within_thresholds() {
    let com = guardian_agent::com::init().expect("COM");
    let (live, base) = (LiveReport::new(), Arc::new(Baseline::in_memory()));
    // Второй проход — установившийся режим службы: кэш подписей прогрет, база снята.
    for pass in ["first", "steady"] {
        let (cpu, t) = (cpu_secs(), Instant::now());
        let out = full_scan(com, &live, &base, None, &Run::default());
        let (cpu, wall, peak) = (cpu_secs() - cpu, t.elapsed().as_secs_f64(), peak_ws_mb());
        println!("background scan ({pass}): cpu {cpu:.2} s, wall {wall:.2} s, peak working set {peak:.1} MiB");
        assert!(matches!(out, Outcome::Done(_)), "проверка не завершилась");
        assert!(peak <= 500.0, "пик памяти {peak} МиБ");
        // CPU отладочной сборки на порядок выше release — порог проверяется только там, где он измерен.
        if !cfg!(debug_assertions) {
            assert!(cpu <= 5.0, "CPU проверки {cpu} с");
        }
    }
}
