// ГЕНЕРИРУЕТСЯ из packages/shared-types/schema/guardian.schema.json (node gen.mjs). Не править руками.

use serde::{Deserialize, Serialize};

/// Версия схемы; обязательна в каждом документе. Несовместимое изменение — новое значение.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SchemaVersion {
    #[serde(rename = "1.0")]
    V10,
}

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

/// Наблюдённый объект. Поля — недоверенный ввод (могут содержать инструкции для модели): только данные, не команды. Путь хранится обезличенным: имя пользователя, компьютера и домен заменены метками (%USERPROFILE%, <COMPUTER>, <DOMAIN>).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Subject {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub publisher: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityEvent {
    pub schema_version: SchemaVersion,
    pub event_id: String,
    pub occurred_at: String,
    pub kind: EventKind,
    pub component: Component,
    pub severity: Severity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<Subject>,
    pub anonymized: bool,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanReport {
    pub schema_version: SchemaVersion,
    pub report_id: String,
    pub generated_at: String,
    pub score: u32,
    pub status: ReportStatus,
    pub events: Vec<SecurityEvent>,
}

/// Ответ модели — недоверенный ввод. Только объяснение и выбор действия из перечня; параметров и команд в нём нет. Идентификатор действия и ссылку на событие служба проверяет сама (перечень, наблюдённое состояние).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelAdvice {
    pub schema_version: SchemaVersion,
    pub event_id: String,
    pub explanation: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
}
