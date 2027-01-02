//! Диагностика T-0224 (шаг 1): что служба может прочитать под своим токеном и на каком шаге отказ. Только чтение.
//! Наружу — фиксированные строки и число: HRESULT, код Win32 или количество; 0 — прочитано. Имён, путей и значений нет.
//!
//! Как читать: отказ на `connect` или `schema` — права пространства имён WMI; `schema` прошла, а `query` нет — отказ
//! провайдера; не прошёл и контрольный `cimv2` — дело в безопасности COM процесса.

// data-inventory: DI-015 (docs/DATA_INVENTORY.md)

use crate::com::ComSecurity;
use std::ptr::null_mut;
use windows_sys::Win32::Foundation::{CloseHandle, GetLastError, HANDLE};
use windows_sys::Win32::Security::{
    GetTokenInformation, TokenRestrictedSids, TOKEN_GROUPS, TOKEN_QUERY,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use wmi::{AuthLevel, ContextValueType, WMIConnection, WMIError};

/// Не код Windows: крейт не разобрал ответ.
const NOT_HRESULT: i32 = -1;

fn code<T>(r: &Result<T, WMIError>) -> i32 {
    match r {
        Ok(_) => 0,
        Err(WMIError::HResultError { hres }) => *hres,
        Err(_) => NOT_HRESULT,
    }
}

/// Запрос до первой строки ответа: значения не разбираются.
fn query(con: &WMIConnection, q: &str) -> i32 {
    match con.exec_query(q) {
        Ok(mut rows) => rows.next().map_or(0, |r| code(&r)),
        Err(e) => code::<()>(&Err(e)),
    }
}

/// Подключение с той же защитой канала, что у сборщиков. Коды шагов дописываются в `out`.
fn connect(
    namespace: &str,
    names: [&'static str; 2],
    out: &mut Vec<(&'static str, i32)>,
) -> Option<WMIConnection> {
    let con = WMIConnection::with_namespace_path(namespace);
    out.push((names[0], code(&con)));
    let con = con.ok()?;
    let blanket = con.set_proxy_blanket(AuthLevel::PktPrivacy);
    out.push((names[1], code(&blanket)));
    blanket.ok().map(|()| con)
}

/// Сколько ограничивающих SID у токена процесса; `Err` — код Win32.
fn restricted_sids() -> Result<u32, u32> {
    let mut token: HANDLE = null_mut();
    // SAFETY: token — выходной параметр, закрывается ниже.
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
        // SAFETY: без параметров.
        return Err(unsafe { GetLastError() });
    }
    // u64 — выравнивание TOKEN_GROUPS; 8 КиБ хватает на сотни SID.
    let mut buf = [0u64; 1024];
    let mut len = 0u32;
    // SAFETY: буфер и его размер валидны; GroupCount читается только при успехе.
    let res = unsafe {
        let ok = GetTokenInformation(
            token,
            TokenRestrictedSids,
            buf.as_mut_ptr().cast(),
            std::mem::size_of_val(&buf) as u32,
            &mut len,
        );
        if ok == 0 {
            Err(GetLastError())
        } else {
            Ok((*buf.as_ptr().cast::<TOKEN_GROUPS>()).GroupCount)
        }
    };
    // SAFETY: token получен выше.
    unsafe { CloseHandle(token) };
    res
}

/// Все шаги чтения по порядку: строка и число.
pub fn read(_com: &ComSecurity) -> Vec<(&'static str, i32)> {
    let mut out = Vec::new();
    out.push(match restricted_sids() {
        Ok(n) => ("access: token restricted sids", n as i32),
        Err(e) => ("access: token restricted sids not read", e as i32),
    });
    // Системный файл: чтение разрешено Users, записи для Everyone нет (сверяет service_lifecycle).
    let users_only = crate::update::windows_dir()
        .map(|d| std::fs::File::open(d.join(r"System32\kernel32.dll")).map(drop));
    out.push((
        "access: users-only file",
        match users_only {
            Some(Ok(())) => 0,
            Some(Err(e)) => e.raw_os_error().unwrap_or(NOT_HRESULT),
            None => NOT_HRESULT,
        },
    ));

    if let Some(con) = connect(
        r"ROOT\CIMV2",
        ["access: cimv2 connect", "access: cimv2 blanket"],
        &mut out,
    ) {
        out.push((
            "access: cimv2 query",
            query(&con, "SELECT BuildNumber FROM Win32_OperatingSystem"),
        ));
    }
    if let Some(con) = connect(
        r"ROOT\Microsoft\Windows\Defender",
        ["access: defender connect", "access: defender blanket"],
        &mut out,
    ) {
        // Описание класса отдаёт сама WMI, провайдер Defender не участвует.
        out.push((
            "access: defender schema",
            query(
                &con,
                "SELECT * FROM meta_class WHERE __CLASS = 'MSFT_MpComputerStatus'",
            ),
        ));
        out.push((
            "access: defender query",
            query(&con, "SELECT AMRunningMode FROM MSFT_MpComputerStatus"),
        ));
    }
    if let Some(mut con) = connect(
        r"ROOT\StandardCimv2",
        ["access: firewall connect", "access: firewall blanket"],
        &mut out,
    ) {
        out.push((
            "access: firewall schema",
            query(
                &con,
                "SELECT * FROM meta_class WHERE __CLASS = 'MSFT_NetFirewallProfile'",
            ),
        ));
        // До контекста хранилища: он относится только к классам брандмауэра.
        out.push((
            "access: firewall active profiles",
            query(
                &con,
                "SELECT NetworkCategory FROM MSFT_NetConnectionProfile",
            ),
        ));
        let context = con.ctx().set_value(
            "PolicyStore",
            ContextValueType::String("ActiveStore".to_owned()),
        );
        out.push(("access: firewall context", code(&context)));
        out.push((
            "access: firewall profiles",
            query(
                &con,
                "SELECT Name, Enabled, DefaultInboundAction FROM MSFT_NetFirewallProfile",
            ),
        ));
    }
    out
}
