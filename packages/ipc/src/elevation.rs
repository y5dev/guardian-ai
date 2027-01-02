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
    /// Права администратора без разделения токена: UAC выключен или это встроенный администратор. Обычный запуск
    /// здесь не помогает.
    ElevatedWithoutUac,
    /// SYSTEM или служба с правами администратора: к настройке UAC отношения не имеет.
    Service,
    /// Токен не прочитан или его признаки противоречат друг другу: считается повышенным.
    Unknown,
}

// Значения TOKEN_ELEVATION_TYPE; с windows-sys сверяет тест.
const TYPE_DEFAULT: i32 = 1;
const TYPE_FULL: i32 = 2;
const TYPE_LIMITED: i32 = 3;

/// Что прочитано о токене; `None` — прочитать не удалось.
#[derive(Debug, Clone, Copy)]
pub struct Token {
    /// `TokenElevation`.
    pub elevated: Option<bool>,
    /// `TokenElevationType`.
    pub kind: Option<i32>,
    /// Группа «Администраторы» включена (deny-only у отфильтрованного токена не считается). Не зависит от двух
    /// признаков выше.
    pub admin: Option<bool>,
    /// SYSTEM, LocalService, NetworkService или процесс службы.
    pub service: Option<bool>,
}

/// Решение по признакам токена. Общее для всех ОС: тест идёт и на Linux.
pub fn classify(t: Token) -> Rights {
    match (t.elevated, t.kind, t.admin) {
        (Some(false), Some(TYPE_DEFAULT | TYPE_LIMITED), Some(false)) => Rights::Standard,
        (Some(true), Some(TYPE_FULL), Some(_)) => Rights::Elevated,
        // Токен не разделён: для отказа хватает любого из двух признаков.
        (Some(true), Some(TYPE_DEFAULT), Some(_))
        | (Some(false), Some(TYPE_DEFAULT), Some(true)) => match t.service {
            Some(false) => Rights::ElevatedWithoutUac,
            Some(true) => Rights::Service,
            None => Rights::Unknown,
        },
        _ => Rights::Unknown,
    }
}

/// Права текущего процесса.
#[cfg(windows)]
pub fn current() -> Rights {
    classify(own_token())
}

/// Включён ли в токене процесса встроенный SID (пользователь или группа).
#[cfg(windows)]
fn has_sid(kind: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> Option<bool> {
    use std::ptr::null_mut;
    use windows_sys::Win32::Security::{
        CheckTokenMembership, CreateWellKnownSid, SECURITY_MAX_SID_SIZE,
    };
    // u32 — ради выравнивания SID.
    let mut sid = [0u32; SECURITY_MAX_SID_SIZE as usize / 4];
    let (mut len, mut member) = (SECURITY_MAX_SID_SIZE, 0);
    let psid = sid.as_mut_ptr().cast();
    // SAFETY: буфер размера SECURITY_MAX_SID_SIZE вмещает любой SID; нулевой токен — токен вызывающего потока.
    unsafe {
        (CreateWellKnownSid(kind, null_mut(), psid, &mut len) != 0
            && CheckTokenMembership(null_mut(), psid, &mut member) != 0)
            .then_some(member != 0)
    }
}

#[cfg(windows)]
fn own_token() -> Token {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::Security::{
        GetTokenInformation, TokenElevation, TokenElevationType, WinBuiltinAdministratorsSid,
        WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid, WinServiceSid,
        TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
    let (mut elevated, mut kind) = (None, None);
    // SAFETY: токен открывается на чтение для своего процесса и закрывается; оба класса возвращают одно 32-битное
    // значение (TOKEN_ELEVATION и TOKEN_ELEVATION_TYPE), буфер ровно такого размера.
    unsafe {
        let mut tok = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) != 0 {
            let read = |class: TOKEN_INFORMATION_CLASS| {
                let (mut value, mut len) = (0i32, 0u32);
                let size = std::mem::size_of::<i32>() as u32;
                let out = (&mut value as *mut i32).cast();
                let ok = GetTokenInformation(tok, class, out, size, &mut len);
                (ok != 0 && len == size).then_some(value)
            };
            elevated = read(TokenElevation).map(|v| v != 0);
            kind = read(TokenElevationType);
            CloseHandle(tok);
        }
    }
    let services = [
        WinLocalSystemSid,
        WinServiceSid,
        WinLocalServiceSid,
        WinNetworkServiceSid,
    ];
    Token {
        elevated,
        kind,
        admin: has_sid(WinBuiltinAdministratorsSid),
        service: services
            .into_iter()
            .try_fold(false, |any, sid| Some(has_sid(sid)? || any)),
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
        let (def, full, lim) = (Some(TYPE_DEFAULT), Some(TYPE_FULL), Some(TYPE_LIMITED));
        let (yes, no) = (Some(true), Some(false));
        for (elevated, kind, admin, service, want) in [
            (no, def, no, no, Rights::Standard),
            (no, lim, no, no, Rights::Standard),
            (yes, full, yes, no, Rights::Elevated),
            (yes, full, no, no, Rights::Elevated),
            // Токен не разделён: каждый из двух признаков отказывает сам по себе.
            (yes, def, yes, no, Rights::ElevatedWithoutUac),
            (yes, def, no, no, Rights::ElevatedWithoutUac),
            (no, def, yes, no, Rights::ElevatedWithoutUac),
            // SYSTEM и службы с правами администратора.
            (yes, def, yes, yes, Rights::Service),
            (yes, def, yes, None, Rights::Unknown),
            // Не прочитано, противоречиво или неизвестный тип.
            (None, None, None, None, Rights::Unknown),
            (None, lim, no, no, Rights::Unknown),
            (no, None, no, no, Rights::Unknown),
            (yes, None, yes, no, Rights::Unknown),
            (no, def, None, no, Rights::Unknown),
            (no, lim, None, no, Rights::Unknown),
            (yes, full, None, no, Rights::Unknown),
            (no, lim, yes, no, Rights::Unknown),
            (no, full, no, no, Rights::Unknown),
            (yes, lim, yes, no, Rights::Unknown),
            (no, Some(0), no, no, Rights::Unknown),
        ] {
            let t = Token {
                elevated,
                kind,
                admin,
                service,
            };
            assert_eq!(classify(t), want, "{t:?}");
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
        // Напрямую в stderr, а не eprintln!: вывод прошедшего теста cargo прячет, а в логе CI он нужен.
        use std::io::Write;
        let (rights, token) = (current(), own_token());
        writeln!(
            std::io::stderr(),
            "токен процесса теста: {rights:?}, {token:?}"
        )
        .unwrap();
        assert_ne!(rights, Rights::Unknown);
        assert!(token.service.is_some());
    }
}
