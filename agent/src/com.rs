//! Безопасность COM процесса службы. COM (MTA) и `CoInitializeSecurity` задаются ровно один раз за процесс, до
//! первого WMI-запроса любого модуля: сборщики (`defender::collect`, `firewall::collect`) принимают
//! [`ComSecurity`], а получить его можно только из [`init`]. Единственный модуль агента с COM FFI.
//!
//! Зачем самим: крейт `wmi`, найдя COM неинициализированным, вызывает `CoIncrementMTAUsage` и `CoInitializeSecurity`
//! с `pSecDesc = NULL` и `EOAC_NONE` — по документации это пускает входящие COM-вызовы от любого клиента, включая
//! анонимных. Если COM уже инициализирован (наш случай после `init`), `wmi` безопасность не трогает, а повторный
//! `CoInitializeSecurity` всё равно вернул бы `RPC_E_TOO_LATE` — действуют наши параметры.
//!
//! Параметры (служба только читает WMI и сама COM-объектов не публикует):
//! - входящие вызовы: дескриптор с DACL «только SYSTEM» (`COM_RIGHTS_EXECUTE[_LOCAL]`); остальных COM отклонит;
//! - аутентификация `RPC_C_AUTHN_LEVEL_PKT_PRIVACY`: максимальный уровень; входящие ниже него COM отклоняет,
//!   исходящие прокси крейт `wmi` по умолчанию ставит на `CALL`, поэтому каждый модуль после подключения вызывает
//!   `con.set_proxy_blanket(AuthLevel::PktPrivacy)` сам (так в `defender` и `firewall`; для локальных вызовов это
//!   бесплатно). Новый модуль с WMI делает то же;
//! - имперсонация `RPC_C_IMP_LEVEL_IMPERSONATE`: только для исходящих вызовов; минимум, с которым работают провайдеры
//!   WMI (`IDENTIFY` им мало). `DELEGATE` (сетевая передача учётных данных) не нужен;
//! - `EOAC_SECURE_REFS` (аутентифицированный подсчёт ссылок), `EOAC_DISABLE_AAA` (никаких активаций
//!   «под личностью вызывающего» из привилегированного процесса), `EOAC_NO_CUSTOM_MARSHAL` (только системные
//!   маршалеры) — флаги, которые документация рекомендует клиентам и критичным службам;
//! - службы аутентификации — `-1` (выбирает COM, Schannel не выбирается).

use std::sync::OnceLock;
use windows_sys::Win32::Security::{
    AddAccessAllowedAce, CreateWellKnownSid, InitializeAcl, InitializeSecurityDescriptor,
    SetSecurityDescriptorDacl, SetSecurityDescriptorGroup, SetSecurityDescriptorOwner,
    WinLocalSystemSid, ACL, ACL_REVISION, SECURITY_DESCRIPTOR, SECURITY_MAX_SID_SIZE,
};
use windows_sys::Win32::System::Com::{
    CoIncrementMTAUsage, CoInitializeSecurity, COM_RIGHTS_EXECUTE, COM_RIGHTS_EXECUTE_LOCAL,
    EOAC_DISABLE_AAA, EOAC_NO_CUSTOM_MARSHAL, EOAC_SECURE_REFS, RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
    RPC_C_IMP_LEVEL_IMPERSONATE,
};

/// `SECURITY_DESCRIPTOR_REVISION` (winnt.h); константа из windows-sys требует лишнюю фичу.
const SD_REVISION: u32 = 1;
/// Сбой advapi32 при сборке дескриптора (точный код не нужен: вход у функций постоянный).
const E_FAIL: i32 = 0x8000_4005u32 as i32;

/// Доказательство, что безопасность COM процесса задана нами (см. [`init`]). Не создаётся снаружи модуля.
#[derive(Debug)]
pub struct ComSecurity(());

/// Абсолютный дескриптор безопасности и его SID/DACL. Живёт до конца процесса (утекает намеренно, ~200 байт):
/// COM может обращаться к нему после `CoInitializeSecurity`.
#[repr(C)]
struct Descriptor {
    sd: SECURITY_DESCRIPTOR,
    sid: [u32; SECURITY_MAX_SID_SIZE as usize / 4],
    acl: [u32; 32], // ACL (8) + ACE (8) + SID (до 68) байт, выравнивание по DWORD
}

/// Инициализирует COM и безопасность процесса один раз; повторные вызовы возвращают тот же результат.
/// Ошибка — HRESULT; `RPC_E_TOO_LATE` (0x80010119) значит, что параметры успел задать кто-то другой, и это ошибка.
pub fn init() -> Result<&'static ComSecurity, i32> {
    static INIT: OnceLock<Result<ComSecurity, i32>> = OnceLock::new();
    INIT.get_or_init(init_once).as_ref().map_err(|e| *e)
}

fn init_once() -> Result<ComSecurity, i32> {
    let mut cookie = std::ptr::null_mut();
    // SAFETY: cookie — валидный указатель на выход. Счётчик MTA не уменьшаем: MTA нужен до конца процесса, и
    // любой поток без своей апартаменты (в т. ч. потоки, где работает `wmi`) входит в него неявно.
    let hr = unsafe { CoIncrementMTAUsage(&mut cookie) };
    if hr < 0 {
        return Err(hr);
    }
    let d = system_only_descriptor()?;
    // SAFETY: d.sd — инициализированный абсолютный дескриптор, живущий до конца процесса (leak); остальные
    // указатели — NULL, где документация это допускает (asAuthSvc при cAuthSvc = -1, pAuthList, reserved).
    let hr = unsafe {
        CoInitializeSecurity(
            &d.sd as *const SECURITY_DESCRIPTOR as *mut _,
            -1,
            std::ptr::null(),
            std::ptr::null(),
            RPC_C_AUTHN_LEVEL_PKT_PRIVACY,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            std::ptr::null(),
            (EOAC_SECURE_REFS | EOAC_DISABLE_AAA | EOAC_NO_CUSTOM_MARSHAL) as u32,
            std::ptr::null(),
        )
    };
    if hr < 0 {
        return Err(hr);
    }
    Ok(ComSecurity(()))
}

/// Дескриптор: владелец и группа — SYSTEM, DACL — один ACE «SYSTEM может вызывать (локально и удалённо)».
fn system_only_descriptor() -> Result<&'static mut Descriptor, i32> {
    // SAFETY: Descriptor — POD из целых и указателей; нули — допустимое начальное состояние перед Initialize*.
    let d: &'static mut Descriptor = Box::leak(Box::new(unsafe { std::mem::zeroed() }));
    let ok = |b: i32| if b != 0 { Ok(()) } else { Err(E_FAIL) };
    let sid = d.sid.as_mut_ptr().cast();
    let acl = d.acl.as_mut_ptr().cast::<ACL>();
    let sd = (&mut d.sd as *mut SECURITY_DESCRIPTOR).cast();
    let mut sid_len = SECURITY_MAX_SID_SIZE;
    // SAFETY: все указатели — на поля `d` нужного размера и выравнивания, `d` живёт до конца процесса; размеры
    // буферов переданы в байтах (sid — SECURITY_MAX_SID_SIZE, acl — 128).
    unsafe {
        ok(CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sid,
            &mut sid_len,
        ))?;
        ok(InitializeAcl(acl, size_of_val(&d.acl) as u32, ACL_REVISION))?;
        ok(AddAccessAllowedAce(
            acl,
            ACL_REVISION,
            COM_RIGHTS_EXECUTE | COM_RIGHTS_EXECUTE_LOCAL,
            sid,
        ))?;
        ok(InitializeSecurityDescriptor(sd, SD_REVISION))?;
        ok(SetSecurityDescriptorOwner(sd, sid, 0))?;
        ok(SetSecurityDescriptorGroup(sd, sid, 0))?;
        ok(SetSecurityDescriptorDacl(sd, 1, acl, 0))?;
    }
    Ok(d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use windows_sys::Win32::Foundation::RPC_E_TOO_LATE;

    /// Порядок: наш вызов — первый в процессе (иначе `init` вернул бы `RPC_E_TOO_LATE`), повторный `init` не
    /// вызывает COM снова, а чужой `CoInitializeSecurity` после нас (так делает `wmi`) уже ничего не меняет.
    #[test]
    fn init_once_and_first() {
        let a = init().expect("наша безопасность COM задана первой");
        let b = init().unwrap();
        assert!(std::ptr::eq(a, b));
        // SAFETY: параметры как у крейта `wmi` (pSecDesc = NULL), проверяем только код возврата.
        let hr = unsafe {
            CoInitializeSecurity(
                std::ptr::null_mut(),
                -1,
                std::ptr::null(),
                std::ptr::null(),
                0,
                RPC_C_IMP_LEVEL_IMPERSONATE,
                std::ptr::null(),
                0,
                std::ptr::null(),
            )
        };
        assert_eq!(hr, RPC_E_TOO_LATE);
    }
}
