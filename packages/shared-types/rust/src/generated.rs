// ГЕНЕРИРУЕТСЯ из packages/shared-types/schema/guardian.schema.json (node gen.mjs). Не править руками.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};
use std::fmt;

/// Верхняя граница размера документа при разборе (защита от раздувания до разбора serde).
// ponytail: одна общая граница; уточнить по типам, если реальные документы окажутся заметно меньше.
pub const MAX_DOCUMENT_BYTES: usize = 8 * 1024 * 1024;

/// Ошибка разбора или проверки. parse_*: только категория serde_json, строка и столбец (serde цитирует входное значение — оно не попадает в ошибку); validate(): имя поля и фиксированная причина.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

fn err(field: &str, reason: &str) -> Error {
    Error(format!("{field}: {reason}"))
}

fn check_uuid(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() == 36
        && b.iter().enumerate().all(|(i, &c)| {
            if matches!(i, 8 | 13 | 18 | 23) { c == b'-' } else { c.is_ascii_digit() || (b'a'..=b'f').contains(&c) }
        })
}

fn check_timestamp(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() < 20 {
        return false;
    }
    let digits = [0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15, 17, 18].iter().all(|&i| b[i].is_ascii_digit());
    let seps = b[4] == b'-' && b[7] == b'-' && b[10] == b'T' && b[13] == b':' && b[16] == b':';
    digits
        && seps
        && match &b[19..] {
            [b'Z'] => true,
            [b'.', mid @ .., b'Z'] => !mid.is_empty() && mid.iter().all(u8::is_ascii_digit),
            _ => false,
        }
}

fn check_rule_id(s: &str) -> bool {
    match s.split_once('-') {
        Some((a, n)) => (2..=4).contains(&a.len()) && a.bytes().all(|c| c.is_ascii_uppercase()) && n.len() == 3 && n.bytes().all(|c| c.is_ascii_digit()),
        None => false,
    }
}

fn check_ipc_token(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}

fn check_safe_text(s: &str) -> bool {
    s.chars().all(|c| {
        !c.is_control() && !matches!(c, '\u{AD}' | '\u{600}'..='\u{605}' | '\u{61C}' | '\u{6DD}' | '\u{70F}' | '\u{890}'..='\u{891}' | '\u{8E2}' | '\u{180E}' | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' | '\u{2066}'..='\u{206F}' | '\u{FEFF}' | '\u{FFF9}'..='\u{FFFB}' | '\u{110BD}' | '\u{110CD}' | '\u{13430}'..='\u{1343F}' | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0001}' | '\u{E0020}'..='\u{E007F}' | '\u{2028}' | '\u{2029}' | '\u{E000}'..='\u{F8FF}' | '\u{F0000}'..='\u{FFFFD}' | '\u{100000}'..='\u{10FFFD}')
    })
}

fn check_path(s: &str) -> bool {
    let is_sep = |c: char| c == '\\' || c == '/';
    if !check_safe_text(s) {
        return false;
    }
    let l = s.to_ascii_lowercase();
    if l.starts_with("file:") {
        return false;
    }
    let mut it = l.chars();
    if matches!((it.next(), it.next(), it.next(), it.next()), (Some(a), Some('?'), Some('?'), Some(b)) if is_sep(a) && is_sep(b)) {
        return false;
    }
    let cs: Vec<char> = l.chars().collect();
    if cs.windows(2).any(|w| is_sep(w[0]) && is_sep(w[1])) {
        return false;
    }
    let rest = if cs.len() >= 2 && cs[0].is_ascii_alphabetic() && cs[1] == ':' { &l[2..] } else { l.as_str() };
    match rest.strip_prefix(is_sep) {
        Some(r) => ["users", "documents and settings"]
            .iter()
            .all(|seg| !r.strip_prefix(seg).is_some_and(|t| t.starts_with(is_sep))),
        None => true,
    }
}

/// Версия схемы; обязательна в каждом документе. Несовместимое изменение — новое значение. 2.0: перечисление ActionId вместо шаблона строки и kind check_failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchemaVersion {
    #[serde(rename = "2.0")]
    V20,
}

/// check_failed — проверка компонента не удалась (состояние получить не вышло): это не «исправно» и не «нет событий», потребитель обязан считать компонент непроверенным. unusual_connection — сетевое соединение процесса с необычным признаком (T-0026): повод обратить внимание, а не доказательство заражения; адреса в событие не входят.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EventKind {
    #[serde(rename = "protection_state_changed")]
    ProtectionStateChanged,
    #[serde(rename = "update_missing")]
    UpdateMissing,
    #[serde(rename = "autostart_added")]
    AutostartAdded,
    #[serde(rename = "program_installed")]
    ProgramInstalled,
    #[serde(rename = "threat_detected")]
    ThreatDetected,
    #[serde(rename = "check_failed")]
    CheckFailed,
    #[serde(rename = "unusual_connection")]
    UnusualConnection,
}

/// Встроенный компонент защиты Windows, к которому относится событие.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Component {
    #[serde(rename = "defender")]
    Defender,
    #[serde(rename = "firewall")]
    Firewall,
    #[serde(rename = "smartscreen")]
    Smartscreen,
    #[serde(rename = "windows_update")]
    WindowsUpdate,
    #[serde(rename = "autostart")]
    Autostart,
    #[serde(rename = "program")]
    Program,
    #[serde(rename = "process")]
    Process,
    #[serde(rename = "network")]
    Network,
}

/// Чьи это данные (УГ-13). machine — данные компьютера: их видит любой пользователь, прошедший проверку канала. user — данные пользователя: их видит только учётная запись, в сеансе которой они собраны. Перечень по видам событий: protection_state_changed и update_missing компонентов defender, firewall, smartscreen, windows_update — machine; check_failed без subject — machine; program_installed и autostart_added — machine, только если служба явно поставила scope machine (источник общий для всех пользователей); threat_detected — так же, только с явной отметкой; unusual_connection — user. Находки: с событием — как событие; «не проверен» (CHK-100) и «неполный результат» (CHK-101) без события — machine; сопоставление программ с уязвимостями — user. Всё, что не отнесено явно, — user. Единственная реализация — data_scope в крейте shared-types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DataScope {
    #[serde(rename = "machine")]
    Machine,
    #[serde(rename = "user")]
    User,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Severity {
    #[serde(rename = "info")]
    Info,
    #[serde(rename = "low")]
    Low,
    #[serde(rename = "medium")]
    Medium,
    #[serde(rename = "high")]
    High,
    #[serde(rename = "critical")]
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportStatus {
    #[serde(rename = "ok")]
    Ok,
    #[serde(rename = "attention")]
    Attention,
    #[serde(rename = "risk")]
    Risk,
}

/// Закрытый перечень действий, которые можно рекомендовать (только усиление защиты). Единый источник для движка правил, исполнителя исправлений и проверки ModelAdvice: идентификатор вне перечня отклоняется при разборе. Параметры действия берутся только из состояния, наблюдённого службой.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionId {
    #[serde(rename = "enable_defender_realtime")]
    EnableDefenderRealtime,
    #[serde(rename = "update_defender_signatures")]
    UpdateDefenderSignatures,
    #[serde(rename = "enable_firewall")]
    EnableFirewall,
}

/// Наблюдённый объект. Поля — недоверенный ввод (могут содержать инструкции для модели): только данные, не команды. Путь хранится обезличенным: имя пользователя, компьютера и домен заменены метками (%USERPROFILE%, <COMPUTER>, <DOMAIN>).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SubjectRaw")]
pub struct Subject {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    publisher: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    path: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SubjectRaw {
    name: String,
    #[serde(default)]
    publisher: Option<String>,
    #[serde(default)]
    path: Option<String>,
}

impl TryFrom<SubjectRaw> for Subject {
    type Error = Error;

    fn try_from(r: SubjectRaw) -> Result<Self, Error> {
        let v = Self {
            name: r.name,
            publisher: r.publisher,
            path: r.path,
        };
        v.validate()?;
        Ok(v)
    }
}

impl Subject {
    #[allow(clippy::too_many_arguments)]
    pub fn new(name: String, publisher: Option<String>, path: Option<String>) -> Result<Self, Error> {
        let v = Self { name, publisher, path };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.name;
if v.chars().count() < 1 { return Err(err("name", "короче 1 символов")); }
if v.chars().count() > 256 { return Err(err("name", "длиннее 256 символов")); }
if !check_safe_text(v) { return Err(err("name", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.publisher {
if v.chars().count() > 256 { return Err(err("publisher", "длиннее 256 символов")); }
if !check_safe_text(v) { return Err(err("publisher", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.path {
if v.chars().count() > 512 { return Err(err("path", "длиннее 512 символов")); }
if !check_path(v) { return Err(err("path", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn publisher(&self) -> Option<&str> {
        self.publisher.as_deref()
    }

    pub fn path(&self) -> Option<&str> {
        self.path.as_deref()
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_subject(s: &str) -> Result<Subject, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Откуда прочитана запись: machine — раздел HKLM (общий для компьютера); user — раздел пользователя. Закрытый перечень, не строка из реестра.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ProgramSource {
    #[serde(rename = "machine")]
    Machine,
    #[serde(rename = "user")]
    User,
}

/// Почему запись служебная и скрыта по умолчанию (не отбрасывается). Закрытый перечень: system_component — SystemComponent=1; child_entry — есть ParentKeyName; kb_update — имя подраздела KB<не менее 6 цифр>; release_type_update — ReleaseType из перечня обновлений.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HiddenReason {
    #[serde(rename = "system_component")]
    SystemComponent,
    #[serde(rename = "child_entry")]
    ChildEntry,
    #[serde(rename = "kb_update")]
    KbUpdate,
    #[serde(rename = "release_type_update")]
    ReleaseTypeUpdate,
}

/// Установленная программа из реестра деинсталляции (T-0024, DI-006). Все поля — недоверенный ввод (данные установщика, могут содержать инструкции для модели): только данные, не команды; имя никогда не subject правил. Путь установки и строка удаления не собираются.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "InstalledProgramRaw")]
pub struct InstalledProgram {
    name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    publisher: Option<String>,
    source: ProgramSource,
    #[serde(skip_serializing_if = "Option::is_none")]
    hidden: Option<HiddenReason>,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstalledProgramRaw {
    name: String,
    #[serde(default)]
    publisher: Option<String>,
    source: ProgramSource,
    #[serde(default)]
    hidden: Option<HiddenReason>,
    #[serde(default)]
    version: Option<String>,
}

impl TryFrom<InstalledProgramRaw> for InstalledProgram {
    type Error = Error;

    fn try_from(r: InstalledProgramRaw) -> Result<Self, Error> {
        let v = Self {
            name: r.name,
            publisher: r.publisher,
            source: r.source,
            hidden: r.hidden,
            version: r.version,
        };
        v.validate()?;
        Ok(v)
    }
}

impl InstalledProgram {
    #[allow(clippy::too_many_arguments)]
    pub fn new(name: String, publisher: Option<String>, source: ProgramSource, hidden: Option<HiddenReason>, version: Option<String>) -> Result<Self, Error> {
        let v = Self { name, publisher, source, hidden, version };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.name;
if v.chars().count() < 1 { return Err(err("name", "короче 1 символов")); }
if v.chars().count() > 256 { return Err(err("name", "длиннее 256 символов")); }
if !check_safe_text(v) { return Err(err("name", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.publisher {
if v.chars().count() > 256 { return Err(err("publisher", "длиннее 256 символов")); }
if !check_safe_text(v) { return Err(err("publisher", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.version {
if v.chars().count() > 64 { return Err(err("version", "длиннее 64 символов")); }
if !check_safe_text(v) { return Err(err("version", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn publisher(&self) -> Option<&str> {
        self.publisher.as_deref()
    }

    pub fn source(&self) -> ProgramSource {
        self.source
    }

    pub fn hidden(&self) -> Option<HiddenReason> {
        self.hidden
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_installed_program(s: &str) -> Result<InstalledProgram, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "SecurityEventRaw")]
pub struct SecurityEvent {
    schema_version: SchemaVersion,
    event_id: String,
    occurred_at: String,
    kind: EventKind,
    component: Component,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject: Option<Subject>,
    anonymized: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<DataScope>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecurityEventRaw {
    schema_version: SchemaVersion,
    event_id: String,
    occurred_at: String,
    kind: EventKind,
    component: Component,
    severity: Severity,
    #[serde(default)]
    subject: Option<Subject>,
    anonymized: bool,
    #[serde(default)]
    scope: Option<DataScope>,
}

impl TryFrom<SecurityEventRaw> for SecurityEvent {
    type Error = Error;

    fn try_from(r: SecurityEventRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            event_id: r.event_id,
            occurred_at: r.occurred_at,
            kind: r.kind,
            component: r.component,
            severity: r.severity,
            subject: r.subject,
            anonymized: r.anonymized,
            scope: r.scope,
        };
        v.validate()?;
        Ok(v)
    }
}

impl SecurityEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, event_id: String, occurred_at: String, kind: EventKind, component: Component, severity: Severity, subject: Option<Subject>, anonymized: bool, scope: Option<DataScope>) -> Result<Self, Error> {
        let v = Self { schema_version, event_id, occurred_at, kind, component, severity, subject, anonymized, scope };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.event_id;
if !check_uuid(v) { return Err(err("event_id", "не соответствует шаблону")); }
        }
        {
            let v = &self.occurred_at;
if v.chars().count() > 40 { return Err(err("occurred_at", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("occurred_at", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    pub fn occurred_at(&self) -> &str {
        &self.occurred_at
    }

    pub fn kind(&self) -> EventKind {
        self.kind
    }

    pub fn component(&self) -> Component {
        self.component
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn subject(&self) -> Option<&Subject> {
        self.subject.as_ref()
    }

    pub fn anonymized(&self) -> bool {
        self.anonymized
    }

    pub fn scope(&self) -> Option<DataScope> {
        self.scope
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_security_event(s: &str) -> Result<SecurityEvent, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Пакет событий службы для облака (T-0031, POST /v1/events/batch). Облако сверх схемы требует anonymized: true, компонент из каталога данных с leaves_device on_consent и уникальные event_id; нарушение отклоняет весь пакет. Повтор пакета отклоняется по одноразовому значению запроса (ADR 0004).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "EventBatchRaw")]
pub struct EventBatch {
    schema_version: SchemaVersion,
    events: Vec<SecurityEvent>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EventBatchRaw {
    schema_version: SchemaVersion,
    events: Vec<SecurityEvent>,
}

impl TryFrom<EventBatchRaw> for EventBatch {
    type Error = Error;

    fn try_from(r: EventBatchRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            events: r.events,
        };
        v.validate()?;
        Ok(v)
    }
}

impl EventBatch {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, events: Vec<SecurityEvent>) -> Result<Self, Error> {
        let v = Self { schema_version, events };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.events;
if v.is_empty() { return Err(err("events", "меньше 1 элементов")); }
if v.len() > 100 { return Err(err("events", "больше 100 элементов")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn events(&self) -> &[SecurityEvent] {
        &self.events
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_event_batch(s: &str) -> Result<EventBatch, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Метки subject.name, которые ставят только наши сборщики (SUBJECT_* в shared-types); имя из данных системы сюда не попадает. updates_servers_blocked служба больше не ставит (T-0195), значение — для чтения прежних отчётов.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SubjectLabel {
    #[serde(rename = "defender_passive")]
    DefenderPassive,
    #[serde(rename = "defender_absent")]
    DefenderAbsent,
    #[serde(rename = "defender_tamper_off")]
    DefenderTamperOff,
    #[serde(rename = "updates_disabled")]
    UpdatesDisabled,
    #[serde(rename = "reboot_pending")]
    RebootPending,
    #[serde(rename = "os_unsupported")]
    OsUnsupported,
    #[serde(rename = "os_esu_2027")]
    OsEsu2027,
    #[serde(rename = "os_esu_2028")]
    OsEsu2028,
    #[serde(rename = "os_esu_unknown")]
    OsEsuUnknown,
    #[serde(rename = "updates_redirected")]
    UpdatesRedirected,
    #[serde(rename = "updates_access_disabled")]
    UpdatesAccessDisabled,
    #[serde(rename = "update_service_disabled")]
    UpdateServiceDisabled,
    #[serde(rename = "updates_paused")]
    UpdatesPaused,
    #[serde(rename = "updates_internet_blocked")]
    UpdatesInternetBlocked,
    #[serde(rename = "updates_server_missing")]
    UpdatesServerMissing,
    #[serde(rename = "updates_servers_blocked")]
    UpdatesServersBlocked,
    #[serde(rename = "updates_blocked_hosts")]
    UpdatesBlockedHosts,
    #[serde(rename = "updates_blocked_firewall")]
    UpdatesBlockedFirewall,
    #[serde(rename = "third_party_av_active")]
    ThirdPartyAvActive,
    #[serde(rename = "third_party_firewall_active")]
    ThirdPartyFirewallActive,
    #[serde(rename = "fw_profile_inactive")]
    FwProfileInactive,
    #[serde(rename = "fw_public_inactive")]
    FwPublicInactive,
    #[serde(rename = "listens_all_interfaces")]
    ListensAllInterfaces,
    #[serde(rename = "unsigned_unusual_outbound")]
    UnsignedUnusualOutbound,
    #[serde(rename = "third_party_av_unverified")]
    ThirdPartyAvUnverified,
    #[serde(rename = "third_party_firewall_unverified")]
    ThirdPartyFirewallUnverified,
    #[serde(rename = "smartscreen_off_policy")]
    SmartscreenOffPolicy,
    #[serde(rename = "smartscreen_off_machine")]
    SmartscreenOffMachine,
    #[serde(rename = "smartscreen_edge_off_policy")]
    SmartscreenEdgeOffPolicy,
}

/// Оценка вероятности заражения — отдельно от score (состояния защиты компьютера) и на него не влияет. not_assessed — проверка на заражение не выполнялась (это не «чисто»); indicators_found — есть событие threat_detected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InfectionAssessment {
    #[serde(rename = "not_assessed")]
    NotAssessed,
    #[serde(rename = "indicators_found")]
    IndicatorsFound,
}

/// Находка движка правил и вычет баллов за неё (Security Score v0). Текста из событий (имена, пути, издатели) здесь нет: только id правила, ссылка на событие и наша метка subject.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ReportFindingRaw")]
pub struct ReportFinding {
    rule_id: String,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    component: Option<Component>,
    #[serde(skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_label: Option<SubjectLabel>,
    points: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportFindingRaw {
    rule_id: String,
    severity: Severity,
    #[serde(default)]
    component: Option<Component>,
    #[serde(default)]
    event_id: Option<String>,
    #[serde(default)]
    subject_label: Option<SubjectLabel>,
    points: u32,
}

impl TryFrom<ReportFindingRaw> for ReportFinding {
    type Error = Error;

    fn try_from(r: ReportFindingRaw) -> Result<Self, Error> {
        let v = Self {
            rule_id: r.rule_id,
            severity: r.severity,
            component: r.component,
            event_id: r.event_id,
            subject_label: r.subject_label,
            points: r.points,
        };
        v.validate()?;
        Ok(v)
    }
}

impl ReportFinding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(rule_id: String, severity: Severity, component: Option<Component>, event_id: Option<String>, subject_label: Option<SubjectLabel>, points: u32) -> Result<Self, Error> {
        let v = Self { rule_id, severity, component, event_id, subject_label, points };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.rule_id;
if v.chars().count() < 1 { return Err(err("rule_id", "короче 1 символов")); }
if v.chars().count() > 16 { return Err(err("rule_id", "длиннее 16 символов")); }
if !check_safe_text(v) { return Err(err("rule_id", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.event_id {
if !check_uuid(v) { return Err(err("event_id", "не соответствует шаблону")); }
        }
        {
            let v = &self.points;
if *v > 100 { return Err(err("points", "больше 100")); }
        }
        Ok(())
    }

    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn component(&self) -> Option<Component> {
        self.component
    }

    pub fn event_id(&self) -> Option<&str> {
        self.event_id.as_deref()
    }

    pub fn subject_label(&self) -> Option<SubjectLabel> {
        self.subject_label
    }

    pub fn points(&self) -> u32 {
        self.points
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_report_finding(s: &str) -> Result<ReportFinding, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Почему результат по компоненту неполный (закрытый перечень; новую причину добавляет только агент). user_profile_unread — профиль пользователя не читается (HKCU, папки пользователя), служба работает под своей учётной записью; source_unread — раздел или источник системы не прочитан (нет доступа, сбой чтения, не видны пути процессов); limit_reached — урезано по пределу (слишком много записей); baseline_reset — база мониторинга пропала и начата заново, прежние изменения неизвестны.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IncompleteReason {
    #[serde(rename = "user_profile_unread")]
    UserProfileUnread,
    #[serde(rename = "source_unread")]
    SourceUnread,
    #[serde(rename = "limit_reached")]
    LimitReached,
    #[serde(rename = "baseline_reset")]
    BaselineReset,
}

/// Одна причина неполноты компонента. У компонента их может быть несколько (например, профиль и раздел HKLM): тогда в отчёте несколько записей.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "IncompleteGapRaw")]
pub struct IncompleteGap {
    component: Component,
    reason: IncompleteReason,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IncompleteGapRaw {
    component: Component,
    reason: IncompleteReason,
}

impl TryFrom<IncompleteGapRaw> for IncompleteGap {
    type Error = Error;

    fn try_from(r: IncompleteGapRaw) -> Result<Self, Error> {
        let v = Self {
            component: r.component,
            reason: r.reason,
        };
        v.validate()?;
        Ok(v)
    }
}

impl IncompleteGap {
    #[allow(clippy::too_many_arguments)]
    pub fn new(component: Component, reason: IncompleteReason) -> Result<Self, Error> {
        let v = Self { component, reason };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        Ok(())
    }

    pub fn component(&self) -> Component {
        self.component
    }

    pub fn reason(&self) -> IncompleteReason {
        self.reason
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_incomplete_gap(s: &str) -> Result<IncompleteGap, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Открытый источник сведений об уязвимостях (docs/THREAT_SOURCES.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatSourceId {
    #[serde(rename = "cisa_kev")]
    CisaKev,
    #[serde(rename = "nvd")]
    Nvd,
}

/// fresh — все файлы действуют и использованы; partial — часть файлов устарела или не разобрана и не использована; expired — старше срока, не использовались; unavailable — файла нет или он не разобран.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatSourceState {
    #[serde(rename = "fresh")]
    Fresh,
    #[serde(rename = "partial")]
    Partial,
    #[serde(rename = "expired")]
    Expired,
    #[serde(rename = "unavailable")]
    Unavailable,
}

/// Достоверность совпадения: high — версия в уязвимом диапазоне NVD и издатель подтверждён; medium — версия в диапазоне, но издатель не подтверждён или есть доп. условия; low — только совпадение названия, версия не проверялась.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Confidence {
    #[serde(rename = "low")]
    Low,
    #[serde(rename = "medium")]
    Medium,
    #[serde(rename = "high")]
    High,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ThreatSourceRaw")]
pub struct ThreatSource {
    source: ThreatSourceId,
    state: ThreatSourceState,
    #[serde(skip_serializing_if = "Option::is_none")]
    as_of: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ThreatSourceRaw {
    source: ThreatSourceId,
    state: ThreatSourceState,
    #[serde(default)]
    as_of: Option<String>,
}

impl TryFrom<ThreatSourceRaw> for ThreatSource {
    type Error = Error;

    fn try_from(r: ThreatSourceRaw) -> Result<Self, Error> {
        let v = Self {
            source: r.source,
            state: r.state,
            as_of: r.as_of,
        };
        v.validate()?;
        Ok(v)
    }
}

impl ThreatSource {
    #[allow(clippy::too_many_arguments)]
    pub fn new(source: ThreatSourceId, state: ThreatSourceState, as_of: Option<String>) -> Result<Self, Error> {
        let v = Self { source, state, as_of };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(v) = &self.as_of {
if v.chars().count() > 40 { return Err(err("as_of", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("as_of", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn source(&self) -> ThreatSourceId {
        self.source
    }

    pub fn state(&self) -> ThreatSourceState {
        self.state
    }

    pub fn as_of(&self) -> Option<&str> {
        self.as_of.as_deref()
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_threat_source(s: &str) -> Result<ThreatSource, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Установленная программа, совпавшая с записью об уязвимости. Это не доказательство, что компьютер уязвим: см. confidence.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "VulnerabilityMatchRaw")]
pub struct VulnerabilityMatch {
    cve: String,
    program: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    source: ThreatSourceId,
    as_of: String,
    confidence: Confidence,
    known_exploited: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VulnerabilityMatchRaw {
    cve: String,
    program: String,
    #[serde(default)]
    version: Option<String>,
    source: ThreatSourceId,
    as_of: String,
    confidence: Confidence,
    known_exploited: bool,
}

impl TryFrom<VulnerabilityMatchRaw> for VulnerabilityMatch {
    type Error = Error;

    fn try_from(r: VulnerabilityMatchRaw) -> Result<Self, Error> {
        let v = Self {
            cve: r.cve,
            program: r.program,
            version: r.version,
            source: r.source,
            as_of: r.as_of,
            confidence: r.confidence,
            known_exploited: r.known_exploited,
        };
        v.validate()?;
        Ok(v)
    }
}

impl VulnerabilityMatch {
    #[allow(clippy::too_many_arguments)]
    pub fn new(cve: String, program: String, version: Option<String>, source: ThreatSourceId, as_of: String, confidence: Confidence, known_exploited: bool) -> Result<Self, Error> {
        let v = Self { cve, program, version, source, as_of, confidence, known_exploited };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.cve;
if v.chars().count() < 1 { return Err(err("cve", "короче 1 символов")); }
if v.chars().count() > 32 { return Err(err("cve", "длиннее 32 символов")); }
if !check_safe_text(v) { return Err(err("cve", "не соответствует шаблону")); }
        }
        {
            let v = &self.program;
if v.chars().count() < 1 { return Err(err("program", "короче 1 символов")); }
if v.chars().count() > 256 { return Err(err("program", "длиннее 256 символов")); }
if !check_safe_text(v) { return Err(err("program", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.version {
if v.chars().count() > 64 { return Err(err("version", "длиннее 64 символов")); }
if !check_safe_text(v) { return Err(err("version", "не соответствует шаблону")); }
        }
        {
            let v = &self.as_of;
if v.chars().count() > 40 { return Err(err("as_of", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("as_of", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn cve(&self) -> &str {
        &self.cve
    }

    pub fn program(&self) -> &str {
        &self.program
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    pub fn source(&self) -> ThreatSourceId {
        self.source
    }

    pub fn as_of(&self) -> &str {
        &self.as_of
    }

    pub fn confidence(&self) -> Confidence {
        self.confidence
    }

    pub fn known_exploited(&self) -> bool {
        self.known_exploited
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_vulnerability_match(s: &str) -> Result<VulnerabilityMatch, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Результат сопоставления списка программ с открытыми источниками. Пустой items не значит «уязвимостей нет».
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "VulnerabilityCheckRaw")]
pub struct VulnerabilityCheck {
    sources: Vec<ThreatSource>,
    items: Vec<VulnerabilityMatch>,
    omitted: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VulnerabilityCheckRaw {
    sources: Vec<ThreatSource>,
    items: Vec<VulnerabilityMatch>,
    omitted: u32,
}

impl TryFrom<VulnerabilityCheckRaw> for VulnerabilityCheck {
    type Error = Error;

    fn try_from(r: VulnerabilityCheckRaw) -> Result<Self, Error> {
        let v = Self {
            sources: r.sources,
            items: r.items,
            omitted: r.omitted,
        };
        v.validate()?;
        Ok(v)
    }
}

impl VulnerabilityCheck {
    #[allow(clippy::too_many_arguments)]
    pub fn new(sources: Vec<ThreatSource>, items: Vec<VulnerabilityMatch>, omitted: u32) -> Result<Self, Error> {
        let v = Self { sources, items, omitted };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.sources;
if v.len() > 2 { return Err(err("sources", "больше 2 элементов")); }
        }
        {
            let v = &self.items;
if v.len() > 200 { return Err(err("items", "больше 200 элементов")); }
        }
        Ok(())
    }

    pub fn sources(&self) -> &[ThreatSource] {
        &self.sources
    }

    pub fn items(&self) -> &[VulnerabilityMatch] {
        &self.items
    }

    pub fn omitted(&self) -> u32 {
        self.omitted
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_vulnerability_check(s: &str) -> Result<VulnerabilityCheck, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Защита Defender в реальном времени для сводки отчёта. on — включена. off — выключена: выключены защита в реальном времени, антивирус или его служба, либо Defender пассивен или отсутствует, а сторонний антивирус не подтверждён. unknown — состояние не удалось прочитать (ошибка, превышение времени, поле не вернулось); это не «выключено» и не «включено». not_applicable — Defender пассивен или отсутствует, основной антивирус — сторонний, подтверждённый Центром безопасности Windows (полностью или частично).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RealtimeState {
    #[serde(rename = "on")]
    On,
    #[serde(rename = "off")]
    Off,
    #[serde(rename = "unknown")]
    Unknown,
    #[serde(rename = "not_applicable")]
    NotApplicable,
}

/// Сводка состояния Microsoft Defender для показа (T-0137): защита в реальном времени и возраст антивирусных баз. Строится службой из того же чтения, что и события Defender (DI-001); версий, путей и имён в ней нет. signature_age_days — возраст баз в днях (AntivirusSignatureAge); нет поля — возраст неизвестен или не применим (realtime not_applicable).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "DefenderSummaryRaw")]
pub struct DefenderSummary {
    realtime: RealtimeState,
    #[serde(skip_serializing_if = "Option::is_none")]
    signature_age_days: Option<u32>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DefenderSummaryRaw {
    realtime: RealtimeState,
    #[serde(default)]
    signature_age_days: Option<u32>,
}

impl TryFrom<DefenderSummaryRaw> for DefenderSummary {
    type Error = Error;

    fn try_from(r: DefenderSummaryRaw) -> Result<Self, Error> {
        let v = Self {
            realtime: r.realtime,
            signature_age_days: r.signature_age_days,
        };
        v.validate()?;
        Ok(v)
    }
}

impl DefenderSummary {
    #[allow(clippy::too_many_arguments)]
    pub fn new(realtime: RealtimeState, signature_age_days: Option<u32>) -> Result<Self, Error> {
        let v = Self { realtime, signature_age_days };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(v) = &self.signature_age_days {
if *v > 36500 { return Err(err("signature_age_days", "больше 36500")); }
        }
        Ok(())
    }

    pub fn realtime(&self) -> RealtimeState {
        self.realtime
    }

    pub fn signature_age_days(&self) -> Option<u32> {
        self.signature_age_days
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_defender_summary(s: &str) -> Result<DefenderSummary, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Локальный отчёт о состоянии защиты. score — состояние защиты Windows на этом компьютере (100 — нечего улучшать среди проверенного); каждое снижение баллов есть в findings. Компонент, которого нет в checked_components, не проверен — это не «защищён».
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ScanReportRaw")]
pub struct ScanReport {
    schema_version: SchemaVersion,
    report_id: String,
    generated_at: String,
    score: u32,
    status: ReportStatus,
    events: Vec<SecurityEvent>,
    checked_components: Vec<Component>,
    incomplete_components: Vec<Component>,
    incomplete_reasons: Vec<IncompleteGap>,
    findings: Vec<ReportFinding>,
    infection_assessment: InfectionAssessment,
    #[serde(skip_serializing_if = "Option::is_none")]
    vulnerabilities: Option<VulnerabilityCheck>,
    #[serde(skip_serializing_if = "Option::is_none")]
    truncated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    defender_summary: Option<DefenderSummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    other_account_data: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanReportRaw {
    schema_version: SchemaVersion,
    report_id: String,
    generated_at: String,
    score: u32,
    status: ReportStatus,
    events: Vec<SecurityEvent>,
    checked_components: Vec<Component>,
    incomplete_components: Vec<Component>,
    incomplete_reasons: Vec<IncompleteGap>,
    findings: Vec<ReportFinding>,
    infection_assessment: InfectionAssessment,
    #[serde(default)]
    vulnerabilities: Option<VulnerabilityCheck>,
    #[serde(default)]
    truncated: Option<bool>,
    #[serde(default)]
    defender_summary: Option<DefenderSummary>,
    #[serde(default)]
    other_account_data: Option<bool>,
}

impl TryFrom<ScanReportRaw> for ScanReport {
    type Error = Error;

    fn try_from(r: ScanReportRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            report_id: r.report_id,
            generated_at: r.generated_at,
            score: r.score,
            status: r.status,
            events: r.events,
            checked_components: r.checked_components,
            incomplete_components: r.incomplete_components,
            incomplete_reasons: r.incomplete_reasons,
            findings: r.findings,
            infection_assessment: r.infection_assessment,
            vulnerabilities: r.vulnerabilities,
            truncated: r.truncated,
            defender_summary: r.defender_summary,
            other_account_data: r.other_account_data,
        };
        v.validate()?;
        Ok(v)
    }
}

impl ScanReport {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, report_id: String, generated_at: String, score: u32, status: ReportStatus, events: Vec<SecurityEvent>, checked_components: Vec<Component>, incomplete_components: Vec<Component>, incomplete_reasons: Vec<IncompleteGap>, findings: Vec<ReportFinding>, infection_assessment: InfectionAssessment, vulnerabilities: Option<VulnerabilityCheck>, truncated: Option<bool>, defender_summary: Option<DefenderSummary>, other_account_data: Option<bool>) -> Result<Self, Error> {
        let v = Self { schema_version, report_id, generated_at, score, status, events, checked_components, incomplete_components, incomplete_reasons, findings, infection_assessment, vulnerabilities, truncated, defender_summary, other_account_data };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.report_id;
if !check_uuid(v) { return Err(err("report_id", "не соответствует шаблону")); }
        }
        {
            let v = &self.generated_at;
if v.chars().count() > 40 { return Err(err("generated_at", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("generated_at", "не соответствует шаблону")); }
        }
        {
            let v = &self.score;
if *v > 100 { return Err(err("score", "больше 100")); }
        }
        {
            let v = &self.events;
if v.len() > 1000 { return Err(err("events", "больше 1000 элементов")); }
        }
        {
            let v = &self.checked_components;
if v.len() > 8 { return Err(err("checked_components", "больше 8 элементов")); }
        }
        {
            let v = &self.incomplete_components;
if v.len() > 8 { return Err(err("incomplete_components", "больше 8 элементов")); }
        }
        {
            let v = &self.incomplete_reasons;
if v.len() > 24 { return Err(err("incomplete_reasons", "больше 24 элементов")); }
        }
        {
            let v = &self.findings;
if v.len() > 1000 { return Err(err("findings", "больше 1000 элементов")); }
        }
        for c in &self.incomplete_components {
            if !self.incomplete_reasons.iter().any(|g| g.component() == *c) { return Err(err("incomplete_reasons", "у неполного компонента нет причины")); }
        }
        for g in &self.incomplete_reasons {
            if !self.incomplete_components.contains(&g.component()) { return Err(err("incomplete_reasons", "причина относится к компоненту, которого нет в incomplete_components")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn report_id(&self) -> &str {
        &self.report_id
    }

    pub fn generated_at(&self) -> &str {
        &self.generated_at
    }

    pub fn score(&self) -> u32 {
        self.score
    }

    pub fn status(&self) -> ReportStatus {
        self.status
    }

    pub fn events(&self) -> &[SecurityEvent] {
        &self.events
    }

    pub fn checked_components(&self) -> &[Component] {
        &self.checked_components
    }

    pub fn incomplete_components(&self) -> &[Component] {
        &self.incomplete_components
    }

    pub fn incomplete_reasons(&self) -> &[IncompleteGap] {
        &self.incomplete_reasons
    }

    pub fn findings(&self) -> &[ReportFinding] {
        &self.findings
    }

    pub fn infection_assessment(&self) -> InfectionAssessment {
        self.infection_assessment
    }

    pub fn vulnerabilities(&self) -> Option<&VulnerabilityCheck> {
        self.vulnerabilities.as_ref()
    }

    pub fn truncated(&self) -> Option<bool> {
        self.truncated
    }

    pub fn defender_summary(&self) -> Option<&DefenderSummary> {
        self.defender_summary.as_ref()
    }

    pub fn other_account_data(&self) -> Option<bool> {
        self.other_account_data
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_scan_report(s: &str) -> Result<ScanReport, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Ответ модели — недоверенный ввод. Только объяснение и выбор действия из перечня; параметров и команд в нём нет. Идентификатор действия и ссылку на событие служба проверяет сама (перечень, наблюдённое состояние).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ModelAdviceRaw")]
pub struct ModelAdvice {
    schema_version: SchemaVersion,
    event_id: String,
    explanation: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    action_id: Option<ActionId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelAdviceRaw {
    schema_version: SchemaVersion,
    event_id: String,
    explanation: String,
    #[serde(default)]
    action_id: Option<ActionId>,
}

impl TryFrom<ModelAdviceRaw> for ModelAdvice {
    type Error = Error;

    fn try_from(r: ModelAdviceRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            event_id: r.event_id,
            explanation: r.explanation,
            action_id: r.action_id,
        };
        v.validate()?;
        Ok(v)
    }
}

impl ModelAdvice {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, event_id: String, explanation: String, action_id: Option<ActionId>) -> Result<Self, Error> {
        let v = Self { schema_version, event_id, explanation, action_id };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.event_id;
if !check_uuid(v) { return Err(err("event_id", "не соответствует шаблону")); }
        }
        {
            let v = &self.explanation;
if v.chars().count() < 1 { return Err(err("explanation", "короче 1 символов")); }
if v.chars().count() > 2000 { return Err(err("explanation", "длиннее 2000 символов")); }
if !check_safe_text(v) { return Err(err("explanation", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    pub fn explanation(&self) -> &str {
        &self.explanation
    }

    pub fn action_id(&self) -> Option<ActionId> {
        self.action_id
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_model_advice(s: &str) -> Result<ModelAdvice, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Находка для ИИ-отчёта (T-0032): только закрытые перечни, наши метки и ссылка на событие. Имён, издателей, путей и другого текста из системы здесь нет — в запрос к модели они не попадают.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ModelFindingRaw")]
pub struct ModelFinding {
    event_id: String,
    rule_id: String,
    kind: EventKind,
    component: Component,
    severity: Severity,
    #[serde(skip_serializing_if = "Option::is_none")]
    subject_label: Option<SubjectLabel>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ModelFindingRaw {
    event_id: String,
    rule_id: String,
    kind: EventKind,
    component: Component,
    severity: Severity,
    #[serde(default)]
    subject_label: Option<SubjectLabel>,
}

impl TryFrom<ModelFindingRaw> for ModelFinding {
    type Error = Error;

    fn try_from(r: ModelFindingRaw) -> Result<Self, Error> {
        let v = Self {
            event_id: r.event_id,
            rule_id: r.rule_id,
            kind: r.kind,
            component: r.component,
            severity: r.severity,
            subject_label: r.subject_label,
        };
        v.validate()?;
        Ok(v)
    }
}

impl ModelFinding {
    #[allow(clippy::too_many_arguments)]
    pub fn new(event_id: String, rule_id: String, kind: EventKind, component: Component, severity: Severity, subject_label: Option<SubjectLabel>) -> Result<Self, Error> {
        let v = Self { event_id, rule_id, kind, component, severity, subject_label };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.event_id;
if !check_uuid(v) { return Err(err("event_id", "не соответствует шаблону")); }
        }
        {
            let v = &self.rule_id;
if !check_rule_id(v) { return Err(err("rule_id", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn event_id(&self) -> &str {
        &self.event_id
    }

    pub fn rule_id(&self) -> &str {
        &self.rule_id
    }

    pub fn kind(&self) -> EventKind {
        self.kind
    }

    pub fn component(&self) -> Component {
        self.component
    }

    pub fn severity(&self) -> Severity {
        self.severity
    }

    pub fn subject_label(&self) -> Option<SubjectLabel> {
        self.subject_label
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_model_finding(s: &str) -> Result<ModelFinding, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Запрос ИИ-отчёта (T-0032, POST /v1/report): нормализованные находки, не события. Облако сверх схемы требует компонент из каталога данных (on_consent) и уникальные event_id.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ReportRequestRaw")]
pub struct ReportRequest {
    schema_version: SchemaVersion,
    findings: Vec<ModelFinding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReportRequestRaw {
    schema_version: SchemaVersion,
    findings: Vec<ModelFinding>,
}

impl TryFrom<ReportRequestRaw> for ReportRequest {
    type Error = Error;

    fn try_from(r: ReportRequestRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            findings: r.findings,
        };
        v.validate()?;
        Ok(v)
    }
}

impl ReportRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, findings: Vec<ModelFinding>) -> Result<Self, Error> {
        let v = Self { schema_version, findings };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.findings;
if v.is_empty() { return Err(err("findings", "меньше 1 элементов")); }
if v.len() > 50 { return Err(err("findings", "больше 50 элементов")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn findings(&self) -> &[ModelFinding] {
        &self.findings
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_report_request(s: &str) -> Result<ReportRequest, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// ИИ-отчёт — недоверенный ввод для службы и UI: только текст и выбор действия из перечня. Порядок advice — приоритет, посчитанный облаком по серьёзности находок, а не моделью. Совет ссылается только на event_id из запроса.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "AiReportRaw")]
pub struct AiReport {
    schema_version: SchemaVersion,
    summary: String,
    advice: Vec<ModelAdvice>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AiReportRaw {
    schema_version: SchemaVersion,
    summary: String,
    advice: Vec<ModelAdvice>,
}

impl TryFrom<AiReportRaw> for AiReport {
    type Error = Error;

    fn try_from(r: AiReportRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            summary: r.summary,
            advice: r.advice,
        };
        v.validate()?;
        Ok(v)
    }
}

impl AiReport {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, summary: String, advice: Vec<ModelAdvice>) -> Result<Self, Error> {
        let v = Self { schema_version, summary, advice };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.summary;
if v.chars().count() < 1 { return Err(err("summary", "короче 1 символов")); }
if v.chars().count() > 1000 { return Err(err("summary", "длиннее 1000 символов")); }
if !check_safe_text(v) { return Err(err("summary", "не соответствует шаблону")); }
        }
        {
            let v = &self.advice;
if v.len() > 50 { return Err(err("advice", "больше 50 элементов")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn summary(&self) -> &str {
        &self.summary
    }

    pub fn advice(&self) -> &[ModelAdvice] {
        &self.advice
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_ai_report(s: &str) -> Result<AiReport, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Закрытый перечень команд IPC от десктопа к службе. Новая команда — новое значение здесь и пересмотр модели угроз (граница Г2). Параметров у команд нет (кроме номера страницы offset у export_history): объекты команд — ссылки на наблюдённое службой, а не строки от клиента. cancel_scan просит остановить идущую проверку (между этапами); службе её можно отклонить — см. ReportState. action_log — последние записи журнала действий (журнал пишет помощник исправлений guardian-fix.exe, служба только читает). history — история находок за срок хранения, которую служба строит по своим отчётам. Удаление истории и согласие на загрузку не команды IPC: их делает помощник guardian-fix.exe после окна UAC. update_status — состояние обновлений программы, только чтение: разрешить или запретить проверку обновлений по IPC нельзя, это делает помощник guardian-fix.exe после окна UAC. Команды установки обновления нет: её запускает только пользователь через окно UAC. Исправлений служба не выполняет: она работает без прав администратора и только читает систему. export_history — страница отчётов истории для выгрузки на экране «Приватность» (T-0044); forget_device — удалить учётные данные облака с этого устройства (только локально, без сети); threat_data — дано ли согласие на загрузку данных об уязвимостях (только чтение); notifications — какие уведомления выключены у учётной записи клиента (только чтение); set_notifications — выключить или включить их (T-0196), единственная команда, которая меняет настройку: объект — поле notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcCommand {
    #[serde(rename = "service_status")]
    ServiceStatus,
    #[serde(rename = "latest_report")]
    LatestReport,
    #[serde(rename = "rescan")]
    Rescan,
    #[serde(rename = "cancel_scan")]
    CancelScan,
    #[serde(rename = "action_log")]
    ActionLog,
    #[serde(rename = "history")]
    History,
    #[serde(rename = "export_history")]
    ExportHistory,
    #[serde(rename = "forget_device")]
    ForgetDevice,
    #[serde(rename = "threat_data")]
    ThreatData,
    #[serde(rename = "update_status")]
    UpdateStatus,
    #[serde(rename = "notifications")]
    Notifications,
    #[serde(rename = "set_notifications")]
    SetNotifications,
}

/// Отказ службы: только фиксированный код, без входных данных. not_saved — запись в журнал или настройка не сохранились, ничего не изменено; too_often — слишком частое выключение уведомлений, ничего не изменено (оба — только у set_notifications).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum IpcError {
    #[serde(rename = "bad_request")]
    BadRequest,
    #[serde(rename = "bad_token")]
    BadToken,
    #[serde(rename = "stale_snapshot")]
    StaleSnapshot,
    #[serde(rename = "not_saved")]
    NotSaved,
    #[serde(rename = "too_often")]
    TooOften,
}

/// Категория уведомлений, которую можно выключить (T-0196).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotificationCategory {
    #[serde(rename = "defender")]
    Defender,
    #[serde(rename = "firewall")]
    Firewall,
    #[serde(rename = "smartscreen")]
    Smartscreen,
    #[serde(rename = "windows_update")]
    WindowsUpdate,
    #[serde(rename = "autostart")]
    Autostart,
    #[serde(rename = "programs")]
    Programs,
}

/// Что включить или выключить: одна категория (NotificationCategory) или все сразу (all).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum NotificationChoice {
    #[serde(rename = "all")]
    All,
    #[serde(rename = "defender")]
    Defender,
    #[serde(rename = "firewall")]
    Firewall,
    #[serde(rename = "smartscreen")]
    Smartscreen,
    #[serde(rename = "windows_update")]
    WindowsUpdate,
    #[serde(rename = "autostart")]
    Autostart,
    #[serde(rename = "programs")]
    Programs,
}

/// Объект set_notifications. Учётной записи здесь нет и быть не может: служба берёт её из токена подключения.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "NotificationChangeRaw")]
pub struct NotificationChange {
    category: NotificationChoice,
    enabled: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationChangeRaw {
    category: NotificationChoice,
    enabled: bool,
}

impl TryFrom<NotificationChangeRaw> for NotificationChange {
    type Error = Error;

    fn try_from(r: NotificationChangeRaw) -> Result<Self, Error> {
        let v = Self {
            category: r.category,
            enabled: r.enabled,
        };
        v.validate()?;
        Ok(v)
    }
}

impl NotificationChange {
    #[allow(clippy::too_many_arguments)]
    pub fn new(category: NotificationChoice, enabled: bool) -> Result<Self, Error> {
        let v = Self { category, enabled };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        Ok(())
    }

    pub fn category(&self) -> NotificationChoice {
        self.category
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_notification_change(s: &str) -> Result<NotificationChange, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Выключенная категория уведомлений; since — время записи об этом в журнале службы.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "NotificationOffRaw")]
pub struct NotificationOff {
    category: NotificationCategory,
    since: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotificationOffRaw {
    category: NotificationCategory,
    since: String,
}

impl TryFrom<NotificationOffRaw> for NotificationOff {
    type Error = Error;

    fn try_from(r: NotificationOffRaw) -> Result<Self, Error> {
        let v = Self {
            category: r.category,
            since: r.since,
        };
        v.validate()?;
        Ok(v)
    }
}

impl NotificationOff {
    #[allow(clippy::too_many_arguments)]
    pub fn new(category: NotificationCategory, since: String) -> Result<Self, Error> {
        let v = Self { category, since };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.since;
if v.chars().count() > 40 { return Err(err("since", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("since", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn category(&self) -> NotificationCategory {
        self.category
    }

    pub fn since(&self) -> &str {
        &self.since
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_notification_off(s: &str) -> Result<NotificationOff, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Ответ на forget_device: forgotten — учётные данные облака удалены с устройства; none — их не было (устройство в облаке не регистрировалось); failed — удалить не удалось.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum CloudDevice {
    #[serde(rename = "forgotten")]
    Forgotten,
    #[serde(rename = "none")]
    None,
    #[serde(rename = "failed")]
    Failed,
}

/// Действие в журнале: действия из ActionId, clear_history (удаление истории по запросу пользователя), threat_data_on и threat_data_off (согласие на загрузку данных об уязвимостях и его отзыв), update_checks_on и update_checks_off (согласие на проверку обновлений программы и его отзыв) — пишет помощник; notifications_on и notifications_off (уведомления включены или выключены, T-0196) — пишет служба. Кроме первых, они не входят в ActionId: правило движка и ответ модели не могут их рекомендовать — это решения пользователя.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum RecordedAction {
    #[serde(rename = "enable_defender_realtime")]
    EnableDefenderRealtime,
    #[serde(rename = "update_defender_signatures")]
    UpdateDefenderSignatures,
    #[serde(rename = "enable_firewall")]
    EnableFirewall,
    #[serde(rename = "clear_history")]
    ClearHistory,
    #[serde(rename = "threat_data_on")]
    ThreatDataOn,
    #[serde(rename = "threat_data_off")]
    ThreatDataOff,
    #[serde(rename = "update_checks_on")]
    UpdateChecksOn,
    #[serde(rename = "update_checks_off")]
    UpdateChecksOff,
    #[serde(rename = "notifications_on")]
    NotificationsOn,
    #[serde(rename = "notifications_off")]
    NotificationsOff,
}

/// Одна находка в истории: она же во всех отчётах, где повторялась. finding и event — из последнего отчёта с ней. gone_at — время отчёта, в котором она последний раз пропала при полностью проверенном компоненте и неурезанном отчёте; меньше last_seen — после этого появилась снова.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "HistoryItemRaw")]
pub struct HistoryItem {
    finding: ReportFinding,
    #[serde(skip_serializing_if = "Option::is_none")]
    event: Option<SecurityEvent>,
    first_seen: String,
    last_seen: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    gone_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryItemRaw {
    finding: ReportFinding,
    #[serde(default)]
    event: Option<SecurityEvent>,
    first_seen: String,
    last_seen: String,
    #[serde(default)]
    gone_at: Option<String>,
}

impl TryFrom<HistoryItemRaw> for HistoryItem {
    type Error = Error;

    fn try_from(r: HistoryItemRaw) -> Result<Self, Error> {
        let v = Self {
            finding: r.finding,
            event: r.event,
            first_seen: r.first_seen,
            last_seen: r.last_seen,
            gone_at: r.gone_at,
        };
        v.validate()?;
        Ok(v)
    }
}

impl HistoryItem {
    #[allow(clippy::too_many_arguments)]
    pub fn new(finding: ReportFinding, event: Option<SecurityEvent>, first_seen: String, last_seen: String, gone_at: Option<String>) -> Result<Self, Error> {
        let v = Self { finding, event, first_seen, last_seen, gone_at };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.first_seen;
if v.chars().count() > 40 { return Err(err("first_seen", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("first_seen", "не соответствует шаблону")); }
        }
        {
            let v = &self.last_seen;
if v.chars().count() > 40 { return Err(err("last_seen", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("last_seen", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.gone_at {
if v.chars().count() > 40 { return Err(err("gone_at", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("gone_at", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn finding(&self) -> &ReportFinding {
        &self.finding
    }

    pub fn event(&self) -> Option<&SecurityEvent> {
        self.event.as_ref()
    }

    pub fn first_seen(&self) -> &str {
        &self.first_seen
    }

    pub fn last_seen(&self) -> &str {
        &self.last_seen
    }

    pub fn gone_at(&self) -> Option<&str> {
        self.gone_at.as_deref()
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_history_item(s: &str) -> Result<HistoryItem, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// История находок за срок хранения, новые впереди. unread — время файлов отчётов, которые прочитать не удалось (они не пропадают молча). truncated — показано не всё.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "HistoryRaw")]
pub struct History {
    items: Vec<HistoryItem>,
    unread: Vec<String>,
    truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    other_account_data: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HistoryRaw {
    items: Vec<HistoryItem>,
    unread: Vec<String>,
    truncated: bool,
    #[serde(default)]
    other_account_data: Option<bool>,
}

impl TryFrom<HistoryRaw> for History {
    type Error = Error;

    fn try_from(r: HistoryRaw) -> Result<Self, Error> {
        let v = Self {
            items: r.items,
            unread: r.unread,
            truncated: r.truncated,
            other_account_data: r.other_account_data,
        };
        v.validate()?;
        Ok(v)
    }
}

impl History {
    #[allow(clippy::too_many_arguments)]
    pub fn new(items: Vec<HistoryItem>, unread: Vec<String>, truncated: bool, other_account_data: Option<bool>) -> Result<Self, Error> {
        let v = Self { items, unread, truncated, other_account_data };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.items;
if v.len() > 500 { return Err(err("items", "больше 500 элементов")); }
        }
        {
            let v = &self.unread;
if v.len() > 100 { return Err(err("unread", "больше 100 элементов")); }
        }
        Ok(())
    }

    pub fn items(&self) -> &[HistoryItem] {
        &self.items
    }

    pub fn unread(&self) -> &[String] {
        &self.unread
    }

    pub fn truncated(&self) -> bool {
        self.truncated
    }

    pub fn other_account_data(&self) -> Option<bool> {
        self.other_account_data
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_history(s: &str) -> Result<History, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Объект действия — то, что помощник исправлений сам прочитал в системе перед действием (профиль брандмауэра, история проверок, загрузка данных об уязвимостях или проверка обновлений программы), а не строка от вызывающего. notify_* — какие уведомления включены или выключены (NotificationChoice); чьи — в записи не сказано.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionTarget {
    #[serde(rename = "firewall_domain")]
    FirewallDomain,
    #[serde(rename = "firewall_private")]
    FirewallPrivate,
    #[serde(rename = "firewall_public")]
    FirewallPublic,
    #[serde(rename = "history")]
    History,
    #[serde(rename = "threat_data")]
    ThreatData,
    #[serde(rename = "updates")]
    Updates,
    #[serde(rename = "notify_all")]
    NotifyAll,
    #[serde(rename = "notify_defender")]
    NotifyDefender,
    #[serde(rename = "notify_firewall")]
    NotifyFirewall,
    #[serde(rename = "notify_smartscreen")]
    NotifySmartscreen,
    #[serde(rename = "notify_windows_update")]
    NotifyWindowsUpdate,
    #[serde(rename = "notify_autostart")]
    NotifyAutostart,
    #[serde(rename = "notify_programs")]
    NotifyPrograms,
}

/// Итог действия помощника исправлений (guardian-fix.exe; у каждого — свой код выхода процесса, см. крейт ipc, модуль fix). done — изменено, результат проверен тем же чтением, что у проверки. already_done — уже в нужном состоянии, ничего не менялось. not_applicable — по свежему чтению системы действие не нужно (нет выключенного профиля, для которого правила рекомендуют это действие, или работает сторонний брандмауэр). managed_by_policy — настройкой управляет групповая политика, её не меняем. not_effective — изменение сделано, но не подействовало (проверка показала прежнее состояние); прежнее значение возвращено. rolled_back — сбой или превышение времени при изменении или проверке; прежнее значение возвращено. no_permission — нет прав, ничего не изменено. too_often — прошлое действие было меньше минуты назад, ничего не делали. failed — не удалось, и вернуть прежнее значение тоже не удалось или результат неизвестен.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionOutcome {
    #[serde(rename = "done")]
    Done,
    #[serde(rename = "already_done")]
    AlreadyDone,
    #[serde(rename = "not_applicable")]
    NotApplicable,
    #[serde(rename = "managed_by_policy")]
    ManagedByPolicy,
    #[serde(rename = "not_effective")]
    NotEffective,
    #[serde(rename = "rolled_back")]
    RolledBack,
    #[serde(rename = "no_permission")]
    NoPermission,
    #[serde(rename = "too_often")]
    TooOften,
    #[serde(rename = "failed")]
    Failed,
}

/// Запись журнала действий (DI-012): какое действие из перечня, над каким объектом, когда и чем кончилось. Пишет помощник исправлений, об уведомлениях — служба (у пользователя записи в каталог журналов нет); команды удалить или изменить запись нет. Без путей, имён, учётной записи и текста модели.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "ActionRecordRaw")]
pub struct ActionRecord {
    action_id: RecordedAction,
    target: ActionTarget,
    at: String,
    outcome: ActionOutcome,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionRecordRaw {
    action_id: RecordedAction,
    target: ActionTarget,
    at: String,
    outcome: ActionOutcome,
}

impl TryFrom<ActionRecordRaw> for ActionRecord {
    type Error = Error;

    fn try_from(r: ActionRecordRaw) -> Result<Self, Error> {
        let v = Self {
            action_id: r.action_id,
            target: r.target,
            at: r.at,
            outcome: r.outcome,
        };
        v.validate()?;
        Ok(v)
    }
}

impl ActionRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn new(action_id: RecordedAction, target: ActionTarget, at: String, outcome: ActionOutcome) -> Result<Self, Error> {
        let v = Self { action_id, target, at, outcome };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.at;
if v.chars().count() > 40 { return Err(err("at", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("at", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn action_id(&self) -> RecordedAction {
        self.action_id
    }

    pub fn target(&self) -> ActionTarget {
        self.target
    }

    pub fn at(&self) -> &str {
        &self.at
    }

    pub fn outcome(&self) -> ActionOutcome {
        self.outcome
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_action_record(s: &str) -> Result<ActionRecord, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Разрешил ли пользователь проверку обновлений. off — не разрешал или отозвал разрешение: запросов нет.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateChecks {
    #[serde(rename = "on")]
    On,
    #[serde(rename = "off")]
    Off,
}

/// Что известно о новой версии. unconfirmed — не удаётся подтвердить, что версия последняя (проверки выключены, ещё не было удачной, манифест истёк или пакет не скачан). up_to_date — действующий манифест не предлагает версии новее. available — новая версия скачана и совпала с подписанным манифестом; ставится только по решению пользователя.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UpdateResult {
    #[serde(rename = "unconfirmed")]
    Unconfirmed,
    #[serde(rename = "up_to_date")]
    UpToDate,
    #[serde(rename = "available")]
    Available,
}

/// Состояние обновлений программы у службы. version — только при available. confirmed_at — время последней удачной проверки.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "UpdateStatusRaw")]
pub struct UpdateStatus {
    checks: UpdateChecks,
    result: UpdateResult,
    #[serde(skip_serializing_if = "Option::is_none")]
    version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    confirmed_at: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct UpdateStatusRaw {
    checks: UpdateChecks,
    result: UpdateResult,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    confirmed_at: Option<String>,
}

impl TryFrom<UpdateStatusRaw> for UpdateStatus {
    type Error = Error;

    fn try_from(r: UpdateStatusRaw) -> Result<Self, Error> {
        let v = Self {
            checks: r.checks,
            result: r.result,
            version: r.version,
            confirmed_at: r.confirmed_at,
        };
        v.validate()?;
        Ok(v)
    }
}

impl UpdateStatus {
    #[allow(clippy::too_many_arguments)]
    pub fn new(checks: UpdateChecks, result: UpdateResult, version: Option<String>, confirmed_at: Option<String>) -> Result<Self, Error> {
        let v = Self { checks, result, version, confirmed_at };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        if let Some(v) = &self.version {
if v.chars().count() < 5 { return Err(err("version", "короче 5 символов")); }
if v.chars().count() > 13 { return Err(err("version", "длиннее 13 символов")); }
if !check_safe_text(v) { return Err(err("version", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.confirmed_at {
if v.chars().count() > 40 { return Err(err("confirmed_at", "длиннее 40 символов")); }
if !check_timestamp(v) { return Err(err("confirmed_at", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn checks(&self) -> UpdateChecks {
        self.checks
    }

    pub fn result(&self) -> UpdateResult {
        self.result
    }

    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    pub fn confirmed_at(&self) -> Option<&str> {
        self.confirmed_at.as_deref()
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_update_status(s: &str) -> Result<UpdateStatus, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceState {
    #[serde(rename = "running")]
    Running,
}

/// Ответ на latest_report, rescan и cancel_scan. no_report — отчёта ещё нет и проверка не идёт (это не «всё в порядке»). report — последняя проверка завершена, отчёт приложен. scan_started — rescan принят, проверка запущена. scan_running — проверка идёт (rescan не дублирует её; у latest_report — прогресс в scan_progress, а прежний полный отчёт, если он есть, приложен); для cancel_scan — отмена отклонена. too_often — rescan слишком скоро после прошлой проверки (минимальный интервал у службы). scan_canceled — последняя проверка отменена и не заменила прежний отчёт (он приложен, если есть); для cancel_scan — отмена принята. scan_failed — последняя проверка не удалась (прежний отчёт приложен, если есть). not_running — cancel_scan: отменять нечего.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReportState {
    #[serde(rename = "no_report")]
    NoReport,
    #[serde(rename = "report")]
    Report,
    #[serde(rename = "scan_started")]
    ScanStarted,
    #[serde(rename = "scan_running")]
    ScanRunning,
    #[serde(rename = "too_often")]
    TooOften,
    #[serde(rename = "scan_canceled")]
    ScanCanceled,
    #[serde(rename = "scan_failed")]
    ScanFailed,
    #[serde(rename = "not_running")]
    NotRunning,
}

/// Первое сообщение службы в соединении: одноразовый токен и идентификатор текущего снимка состояния.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "IpcHelloRaw")]
pub struct IpcHello {
    schema_version: SchemaVersion,
    token: String,
    snapshot_id: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IpcHelloRaw {
    schema_version: SchemaVersion,
    token: String,
    snapshot_id: String,
}

impl TryFrom<IpcHelloRaw> for IpcHello {
    type Error = Error;

    fn try_from(r: IpcHelloRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            token: r.token,
            snapshot_id: r.snapshot_id,
        };
        v.validate()?;
        Ok(v)
    }
}

impl IpcHello {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, token: String, snapshot_id: String) -> Result<Self, Error> {
        let v = Self { schema_version, token, snapshot_id };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.token;
if !check_ipc_token(v) { return Err(err("token", "не соответствует шаблону")); }
        }
        {
            let v = &self.snapshot_id;
if !check_uuid(v) { return Err(err("snapshot_id", "не соответствует шаблону")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_ipc_hello(s: &str) -> Result<IpcHello, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Команда десктопа. Действительна один раз: только с токеном и снимком из IpcHello этого же соединения.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "IpcRequestRaw")]
pub struct IpcRequest {
    schema_version: SchemaVersion,
    token: String,
    snapshot_id: String,
    command: IpcCommand,
    #[serde(skip_serializing_if = "Option::is_none")]
    offset: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notifications: Option<NotificationChange>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IpcRequestRaw {
    schema_version: SchemaVersion,
    token: String,
    snapshot_id: String,
    command: IpcCommand,
    #[serde(default)]
    offset: Option<u32>,
    #[serde(default)]
    notifications: Option<NotificationChange>,
}

impl TryFrom<IpcRequestRaw> for IpcRequest {
    type Error = Error;

    fn try_from(r: IpcRequestRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            token: r.token,
            snapshot_id: r.snapshot_id,
            command: r.command,
            offset: r.offset,
            notifications: r.notifications,
        };
        v.validate()?;
        Ok(v)
    }
}

impl IpcRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, token: String, snapshot_id: String, command: IpcCommand, offset: Option<u32>, notifications: Option<NotificationChange>) -> Result<Self, Error> {
        let v = Self { schema_version, token, snapshot_id, command, offset, notifications };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.token;
if !check_ipc_token(v) { return Err(err("token", "не соответствует шаблону")); }
        }
        {
            let v = &self.snapshot_id;
if !check_uuid(v) { return Err(err("snapshot_id", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.offset {
if *v > 5000 { return Err(err("offset", "больше 5000")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn token(&self) -> &str {
        &self.token
    }

    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }

    pub fn command(&self) -> IpcCommand {
        self.command
    }

    pub fn offset(&self) -> Option<u32> {
        self.offset
    }

    pub fn notifications(&self) -> Option<&NotificationChange> {
        self.notifications.as_ref()
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_ipc_request(s: &str) -> Result<IpcRequest, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}

/// Ответ службы: результат команды (service_state, report_state, action_log, history, export_reports, cloud_device, threat_data, update_status или notifications_off) либо код отказа (error).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "IpcResponseRaw")]
pub struct IpcResponse {
    schema_version: SchemaVersion,
    snapshot_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    service_state: Option<ServiceState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report_state: Option<ReportState>,
    #[serde(skip_serializing_if = "Option::is_none")]
    report: Option<ScanReport>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scan_progress: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<IpcError>,
    #[serde(skip_serializing_if = "Option::is_none")]
    history: Option<History>,
    #[serde(skip_serializing_if = "Option::is_none")]
    action_log: Option<Vec<ActionRecord>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_reports: Option<Vec<ScanReport>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_total: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    export_next: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    cloud_device: Option<CloudDevice>,
    #[serde(skip_serializing_if = "Option::is_none")]
    threat_data: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    update_status: Option<UpdateStatus>,
    #[serde(skip_serializing_if = "Option::is_none")]
    notifications_off: Option<Vec<NotificationOff>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct IpcResponseRaw {
    schema_version: SchemaVersion,
    snapshot_id: String,
    #[serde(default)]
    service_state: Option<ServiceState>,
    #[serde(default)]
    report_state: Option<ReportState>,
    #[serde(default)]
    report: Option<ScanReport>,
    #[serde(default)]
    scan_progress: Option<u32>,
    #[serde(default)]
    error: Option<IpcError>,
    #[serde(default)]
    history: Option<History>,
    #[serde(default)]
    action_log: Option<Vec<ActionRecord>>,
    #[serde(default)]
    export_reports: Option<Vec<ScanReport>>,
    #[serde(default)]
    export_total: Option<u32>,
    #[serde(default)]
    export_next: Option<u32>,
    #[serde(default)]
    cloud_device: Option<CloudDevice>,
    #[serde(default)]
    threat_data: Option<bool>,
    #[serde(default)]
    update_status: Option<UpdateStatus>,
    #[serde(default)]
    notifications_off: Option<Vec<NotificationOff>>,
}

impl TryFrom<IpcResponseRaw> for IpcResponse {
    type Error = Error;

    fn try_from(r: IpcResponseRaw) -> Result<Self, Error> {
        let v = Self {
            schema_version: r.schema_version,
            snapshot_id: r.snapshot_id,
            service_state: r.service_state,
            report_state: r.report_state,
            report: r.report,
            scan_progress: r.scan_progress,
            error: r.error,
            history: r.history,
            action_log: r.action_log,
            export_reports: r.export_reports,
            export_total: r.export_total,
            export_next: r.export_next,
            cloud_device: r.cloud_device,
            threat_data: r.threat_data,
            update_status: r.update_status,
            notifications_off: r.notifications_off,
        };
        v.validate()?;
        Ok(v)
    }
}

impl IpcResponse {
    #[allow(clippy::too_many_arguments)]
    pub fn new(schema_version: SchemaVersion, snapshot_id: String, service_state: Option<ServiceState>, report_state: Option<ReportState>, report: Option<ScanReport>, scan_progress: Option<u32>, error: Option<IpcError>, history: Option<History>, action_log: Option<Vec<ActionRecord>>, export_reports: Option<Vec<ScanReport>>, export_total: Option<u32>, export_next: Option<u32>, cloud_device: Option<CloudDevice>, threat_data: Option<bool>, update_status: Option<UpdateStatus>, notifications_off: Option<Vec<NotificationOff>>) -> Result<Self, Error> {
        let v = Self { schema_version, snapshot_id, service_state, report_state, report, scan_progress, error, history, action_log, export_reports, export_total, export_next, cloud_device, threat_data, update_status, notifications_off };
        v.validate()?;
        Ok(v)
    }

    /// Проверка ограничений схемы (длины, диапазоны, шаблоны); вложенные типы проверены при их создании.
    pub fn validate(&self) -> Result<(), Error> {
        {
            let v = &self.snapshot_id;
if !check_uuid(v) { return Err(err("snapshot_id", "не соответствует шаблону")); }
        }
        if let Some(v) = &self.scan_progress {
if *v > 100 { return Err(err("scan_progress", "больше 100")); }
        }
        if let Some(v) = &self.action_log {
if v.len() > 20 { return Err(err("action_log", "больше 20 элементов")); }
        }
        if let Some(v) = &self.export_reports {
if v.len() > 5000 { return Err(err("export_reports", "больше 5000 элементов")); }
        }
        if let Some(v) = &self.export_total {
if *v > 5000 { return Err(err("export_total", "больше 5000")); }
        }
        if let Some(v) = &self.export_next {
if *v < 1 { return Err(err("export_next", "меньше 1")); }
if *v > 5000 { return Err(err("export_next", "больше 5000")); }
        }
        if let Some(v) = &self.notifications_off {
if v.len() > 6 { return Err(err("notifications_off", "больше 6 элементов")); }
        }
        Ok(())
    }

    pub fn schema_version(&self) -> SchemaVersion {
        self.schema_version
    }

    pub fn snapshot_id(&self) -> &str {
        &self.snapshot_id
    }

    pub fn service_state(&self) -> Option<ServiceState> {
        self.service_state
    }

    pub fn report_state(&self) -> Option<ReportState> {
        self.report_state
    }

    pub fn report(&self) -> Option<&ScanReport> {
        self.report.as_ref()
    }

    pub fn scan_progress(&self) -> Option<u32> {
        self.scan_progress
    }

    pub fn error(&self) -> Option<IpcError> {
        self.error
    }

    pub fn history(&self) -> Option<&History> {
        self.history.as_ref()
    }

    pub fn action_log(&self) -> Option<&[ActionRecord]> {
        self.action_log.as_deref()
    }

    pub fn export_reports(&self) -> Option<&[ScanReport]> {
        self.export_reports.as_deref()
    }

    pub fn export_total(&self) -> Option<u32> {
        self.export_total
    }

    pub fn export_next(&self) -> Option<u32> {
        self.export_next
    }

    pub fn cloud_device(&self) -> Option<CloudDevice> {
        self.cloud_device
    }

    pub fn threat_data(&self) -> Option<bool> {
        self.threat_data
    }

    pub fn update_status(&self) -> Option<&UpdateStatus> {
        self.update_status.as_ref()
    }

    pub fn notifications_off(&self) -> Option<&[NotificationOff]> {
        self.notifications_off.as_deref()
    }
}

/// Разбор документа с проверкой: serde (структура, неизвестные поля) + validate().
pub fn parse_ipc_response(s: &str) -> Result<IpcResponse, Error> {
    if s.len() > MAX_DOCUMENT_BYTES {
        return Err(err("document", "слишком большой"));
    }
    serde_json::from_str(s).map_err(|e| err("json", &format!("{:?} at {}:{}", e.classify(), e.line(), e.column())))
}
