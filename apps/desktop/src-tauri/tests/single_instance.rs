// T-0228: пока первый экземпляр работает, повторный запуск не открывает второе окно, а разворачивает окно первого.
// Окно первого изображает обычное окно с тем же заголовком: процесс теста — тот же exe.
#![cfg(windows)]
#[path = "../src/startup.rs"]
mod startup;

use guardian_ipc::elevation::Rights;
use guardian_ipc::single_instance::{acquire, NAME, TITLE};
use std::ptr::{null, null_mut};
use std::sync::Mutex;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateWindowExW, DestroyWindow, DispatchMessageW, IsIconic, PeekMessageW, ShowWindow, MSG,
    PM_REMOVE, SW_MINIMIZE, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
};

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

fn window(title: &str) -> HWND {
    let (class, title) = (wide("STATIC"), wide(title));
    // SAFETY: строки с нулём живут весь вызов, остальные аргументы — пустые.
    let w = unsafe {
        CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            0,
            0,
            200,
            100,
            null_mut(),
            null_mut(),
            null_mut(),
            null(),
        )
    };
    assert!(!w.is_null(), "окно не создано");
    w
}

/// Разобрать очередь сообщений: разворачивание окна приходит через неё.
fn pump() {
    // SAFETY: msg — наша структура.
    unsafe {
        let mut msg: MSG = std::mem::zeroed();
        while PeekMessageW(&mut msg, null_mut(), 0, 0, PM_REMOVE) != 0 {
            DispatchMessageW(&msg);
        }
    }
}

/// Имя мьютекса одно на всех: тесты этого файла идут по очереди.
static SERIAL: Mutex<()> = Mutex::new(());

#[test]
fn refusal_for_rights_does_not_take_the_name() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let mut taken = None;
    startup::start(Rights::Elevated, |_| taken = Some(acquire(NAME).1), || {});
    assert_eq!(taken, Some(false));
}

#[test]
fn title_matches_the_main_window() {
    assert!(include_str!("../src/lib.rs").contains(&format!(".title(\"{TITLE}\")")));
}

#[test]
fn second_start_restores_first_window_and_opens_nothing() {
    let _serial = SERIAL.lock().unwrap_or_else(|e| e.into_inner());
    let (mut second, mut minimized) = (false, true);
    startup::start(
        Rights::Standard,
        |_| {},
        || {
            let w = window(TITLE);
            // SAFETY: окно только что создано этим потоком.
            unsafe { ShowWindow(w, SW_MINIMIZE) };
            pump();
            startup::start(Rights::Standard, |_| {}, || second = true);
            pump();
            // SAFETY: то же окно.
            unsafe {
                minimized = IsIconic(w) != 0;
                DestroyWindow(w);
            }
        },
    );
    assert!(!second, "повторный запуск открыл второе окно");
    assert!(!minimized, "окно первого не развёрнуто");
}
