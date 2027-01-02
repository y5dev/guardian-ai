//! С какими правами запущен процесс (УГ-21): общая проверка окна и консольной утилиты. Обеим права администратора не
//! нужны, с ними обе отказываются работать.
//!
//! data-inventory: DI-028 (docs/DATA_INVENTORY.md)

/// Права текущего процесса по его токену.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rights {
    /// Обычные права — единственный случай, когда можно работать.
    Standard,
    /// Повышенный токен: «Запуск от имени администратора».
    Elevated,
    /// Права администратора без разделения токена: UAC выключен, встроенный администратор или SYSTEM. Обычный запуск
    /// здесь не помогает.
    ElevatedWithoutUac,
    /// Токен не прочитан или его признаки противоречат друг другу: считается повышенным.
    Unknown,
}

// Значения TOKEN_ELEVATION_TYPE; с windows-sys сверяет тест.
const TYPE_DEFAULT: i32 = 1;
const TYPE_FULL: i32 = 2;
const TYPE_LIMITED: i32 = 3;

/// Решение по `TokenElevation` и `TokenElevationType`; `None` — прочитать не удалось. Общее для всех ОС: тест идёт и
/// на Linux.
pub fn classify(elevated: Option<bool>, kind: Option<i32>) -> Rights {
    match (elevated, kind) {
        (Some(false), Some(TYPE_DEFAULT | TYPE_LIMITED)) => Rights::Standard,
        (Some(true), Some(TYPE_FULL)) => Rights::Elevated,
        (Some(true), Some(TYPE_DEFAULT)) => Rights::ElevatedWithoutUac,
        _ => Rights::Unknown,
    }
}

/// Права текущего процесса.
#[cfg(windows)]
pub fn current() -> Rights {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenElevationType, TOKEN_INFORMATION_CLASS,
        TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    // SAFETY: токен открывается на чтение для своего процесса и закрывается; оба класса возвращают одно 32-битное
    // значение (TOKEN_ELEVATION и TOKEN_ELEVATION_TYPE), буфер ровно такого размера.
    unsafe {
        let mut tok = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
            return Rights::Unknown;
        }
        let read = |class: TOKEN_INFORMATION_CLASS| {
            let (mut value, mut len) = (0i32, 0u32);
            let size = std::mem::size_of::<i32>() as u32;
            let ok =
                GetTokenInformation(tok, class, (&mut value as *mut i32).cast(), size, &mut len);
            (ok != 0 && len == size).then_some(value)
        };
        let rights = classify(
            read(TokenElevation).map(|v| v != 0),
            read(TokenElevationType),
        );
        CloseHandle(tok);
        rights
    }
}

#[cfg(not(windows))]
pub fn current() -> Rights {
    Rights::Standard
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_fully_read_ordinary_token_is_standard() {
        for (elevated, kind, want) in [
            (Some(false), Some(TYPE_DEFAULT), Rights::Standard),
            (Some(false), Some(TYPE_LIMITED), Rights::Standard),
            (Some(true), Some(TYPE_FULL), Rights::Elevated),
            (Some(true), Some(TYPE_DEFAULT), Rights::ElevatedWithoutUac),
            // Не прочитано, противоречиво или неизвестный тип.
            (None, None, Rights::Unknown),
            (None, Some(TYPE_LIMITED), Rights::Unknown),
            (Some(false), None, Rights::Unknown),
            (Some(true), None, Rights::Unknown),
            (Some(false), Some(TYPE_FULL), Rights::Unknown),
            (Some(true), Some(TYPE_LIMITED), Rights::Unknown),
            (Some(false), Some(0), Rights::Unknown),
        ] {
            assert_eq!(classify(elevated, kind), want, "{elevated:?} {kind:?}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn own_token_is_read() {
        use windows_sys::Win32::Security as s;
        assert_eq!(s::TokenElevationTypeDefault, TYPE_DEFAULT);
        assert_eq!(s::TokenElevationTypeFull, TYPE_FULL);
        assert_eq!(s::TokenElevationTypeLimited, TYPE_LIMITED);
        // Права у машины разработчика и раннера разные, но прочитаться токен обязан.
        assert_ne!(current(), Rights::Unknown);
    }
}
