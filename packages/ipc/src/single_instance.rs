//! Один экземпляр десктопа на сеанс Windows (T-0228): повторный запуск выводит вперёд окно уже работающего и
//! завершается. Пространство `Local\` и перечень окон своего рабочего стола — другие учётные записи не мешают.
//! Живёт здесь, а не в `apps/desktop`: десктопу читать систему нельзя (гейт каталога данных).
//!
//! data-inventory: DI-018 (путь exe процесса окна — только для сравнения со своим)

use crate::pipe::process_image;
use std::path::Path;
use std::ptr::{null, null_mut};
use std::thread::sleep;
use std::time::{Duration, Instant};
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowExW, GetWindowThreadProcessId, IsIconic, IsWindowVisible, SetForegroundWindow,
    ShowWindowAsync, SW_RESTORE,
};

/// Имя мьютекса.
pub const NAME: &str = "Local\\GuardianAI-desktop";
/// Заголовок главного окна — тот же, что задаёт десктоп.
pub const TITLE: &str = "Guardian AI";
/// Сколько ждать окно первого: два щелчка подряд приходят раньше, чем оно создано.
const WAIT: Duration = Duration::from_secs(5);

/// Удерживаемое имя; освобождается при уничтожении.
pub struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: дескриптор получен от CreateMutexW и закрывается один раз.
            unsafe { CloseHandle(self.0) };
        }
    }
}

/// Занять имя. `true` — оно уже занято (или его не дают открыть).
pub fn acquire(name: &str) -> (Instance, bool) {
    let wide: Vec<u16> = name.encode_utf16().chain([0]).collect();
    // SAFETY: имя с нулём живёт весь вызов; атрибуты по умолчанию.
    let (handle, error) = unsafe {
        let handle = CreateMutexW(null(), 0, wide.as_ptr());
        (handle, GetLastError())
    };
    let taken = handle.is_null() || error == ERROR_ALREADY_EXISTS;
    (Instance(handle), taken)
}

/// Открыть приложение (`open`) или вывести вперёд окно уже запущенного. Имя занято, а окна нет (чужой процесс,
/// первый экземпляр завис) — открыться как обычно.
pub fn run(open: impl FnOnce()) {
    run_named(NAME, open);
}

fn run_named(name: &str, open: impl FnOnce()) {
    let (_held, taken) = acquire(name);
    if !(taken && activate_running()) {
        open();
    }
}

/// Видимое (в том числе свёрнутое) окно с нашим заголовком у процесса `exe`. Заголовки сравнивает сама Windows:
/// тексты чужих окон в наш процесс не попадают.
fn find_window(exe: &Path) -> Option<HWND> {
    let title: Vec<u16> = TITLE.encode_utf16().chain([0]).collect();
    let mut window: HWND = null_mut();
    loop {
        // SAFETY: строка с нулём живёт весь вызов; прежнее окно (или ноль) задаёт, откуда продолжать.
        window = unsafe { FindWindowExW(null_mut(), window, null(), title.as_ptr()) };
        if window.is_null() {
            return None;
        }
        let mut pid = 0;
        // SAFETY: pid — локальная переменная; функции принимают и уже закрытое окно.
        let visible = unsafe {
            GetWindowThreadProcessId(window, &mut pid);
            IsWindowVisible(window) != 0
        };
        if visible && process_image(pid).as_deref() == Some(exe) {
            return Some(window);
        }
    }
}

fn activate_running() -> bool {
    let Some(exe) = process_image(std::process::id()) else {
        return false;
    };
    let end = Instant::now() + WAIT;
    loop {
        if let Some(window) = find_window(&exe) {
            // SAFETY: функции принимают и уже закрытое окно. Async — зависший первый не подвесит нас.
            unsafe {
                if IsIconic(window) != 0 {
                    ShowWindowAsync(window, SW_RESTORE);
                }
                SetForegroundWindow(window);
            }
            return true;
        }
        if Instant::now() >= end {
            return false;
        }
        sleep(Duration::from_millis(100));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(tag: &str) -> String {
        format!("Local\\guardian-test-{}-{tag}", std::process::id())
    }

    #[test]
    fn second_acquire_sees_running_until_first_releases() {
        let name = name("acquire");
        let first = acquire(&name);
        assert!(!first.1);
        assert!(acquire(&name).1);
        drop(first);
        assert!(!acquire(&name).1);
    }

    #[test]
    fn taken_name_without_window_still_opens() {
        let name = name("no-window");
        let _foreign = acquire(&name);
        let mut opened = false;
        run_named(&name, || opened = true);
        assert!(opened);
    }
}
