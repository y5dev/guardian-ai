//! Один экземпляр десктопа на сеанс Windows (T-0228): повторный запуск выводит вперёд окно уже работающего и
//! завершается. Пространство `Local\` и перечень окон своего рабочего стола — другие учётные записи не мешают.
//! Живёт здесь, а не в `apps/desktop`: десктопу читать систему нельзя (гейт каталога данных).
//!
//! data-inventory: DI-018 (путь exe процесса окна — только для сравнения со своим)

use crate::pipe::process_image;
use std::path::PathBuf;
use std::ptr::null;
use std::thread::sleep;
use std::time::{Duration, Instant};
use windows_sys::core::BOOL;
use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_ALREADY_EXISTS, HANDLE, HWND, LPARAM,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    EnumWindows, GetWindowTextW, GetWindowThreadProcessId, IsIconic, IsWindowVisible,
    SetForegroundWindow, ShowWindowAsync, SW_RESTORE,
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

struct Search {
    exe: PathBuf,
    found: Option<HWND>,
}

/// Видимое (в том числе свёрнутое) окно с нашим заголовком у процесса с тем же путём exe.
unsafe extern "system" fn matches(window: HWND, param: LPARAM) -> BOOL {
    // SAFETY: param — указатель на Search, живущий весь вызов EnumWindows; буфер и pid — локальные.
    unsafe {
        let search = &mut *(param as *mut Search);
        let mut title = [0u16; 64];
        let len = GetWindowTextW(window, title.as_mut_ptr(), title.len() as i32);
        let mut pid = 0;
        GetWindowThreadProcessId(window, &mut pid);
        if IsWindowVisible(window) != 0
            && String::from_utf16_lossy(&title[..len.max(0) as usize]) == TITLE
            && process_image(pid).as_ref() == Some(&search.exe)
        {
            search.found = Some(window);
            return 0;
        }
    }
    1
}

fn activate_running() -> bool {
    let Some(exe) = process_image(std::process::id()) else {
        return false;
    };
    let mut search = Search { exe, found: None };
    let end = Instant::now() + WAIT;
    loop {
        // SAFETY: callback получает указатель на search только на время вызова.
        unsafe { EnumWindows(Some(matches), &mut search as *mut Search as LPARAM) };
        if let Some(window) = search.found {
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
