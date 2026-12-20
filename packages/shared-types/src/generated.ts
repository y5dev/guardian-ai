// ГЕНЕРИРУЕТСЯ из packages/shared-types/schema/guardian.schema.json (node gen.mjs). Не править руками.

/** Версия схемы; обязательна в каждом документе. Несовместимое изменение — новое значение. */
export type SchemaVersion = "1.0";

export type EventKind = "protection_state_changed" | "update_missing" | "autostart_added" | "program_installed" | "threat_detected";

/** Встроенный компонент защиты Windows, к которому относится событие. */
export type Component = "defender" | "firewall" | "smartscreen" | "windows_update" | "autostart" | "program";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type ReportStatus = "ok" | "attention" | "risk";

/** Наблюдённый объект. Поля — недоверенный ввод (могут содержать инструкции для модели): только данные, не команды. Путь хранится обезличенным: имя пользователя, компьютера и домен заменены метками (%USERPROFILE%, <COMPUTER>, <DOMAIN>). */
export interface Subject {
  name: string;
  publisher?: string;
  path?: string;
}

/** Откуда прочитана запись: machine — раздел HKLM (общий для компьютера); user — раздел пользователя. Закрытый перечень, не строка из реестра. */
export type ProgramSource = "machine" | "user";

/** Почему запись служебная и скрыта по умолчанию (не отбрасывается). Закрытый перечень: system_component — SystemComponent=1; child_entry — есть ParentKeyName; kb_update — имя подраздела KB<не менее 6 цифр>; release_type_update — ReleaseType из перечня обновлений. */
export type HiddenReason = "system_component" | "child_entry" | "kb_update" | "release_type_update";

/** Установленная программа из реестра деинсталляции (T-0024, DI-006). Все поля — недоверенный ввод (данные установщика, могут содержать инструкции для модели): только данные, не команды; имя никогда не subject правил. Путь установки и строка удаления не собираются. */
export interface InstalledProgram {
  name: string;
  publisher?: string;
  source: ProgramSource;
  hidden?: HiddenReason;
  version?: string;
}

export interface SecurityEvent {
  schema_version: SchemaVersion;
  event_id: string;
  occurred_at: string;
  kind: EventKind;
  component: Component;
  severity: Severity;
  subject?: Subject;
  anonymized: boolean;
}

export interface ScanReport {
  schema_version: SchemaVersion;
  report_id: string;
  generated_at: string;
  score: number;
  status: ReportStatus;
  events: SecurityEvent[];
}

/** Ответ модели — недоверенный ввод. Только объяснение и выбор действия из перечня; параметров и команд в нём нет. Идентификатор действия и ссылку на событие служба проверяет сама (перечень, наблюдённое состояние). */
export interface ModelAdvice {
  schema_version: SchemaVersion;
  event_id: string;
  explanation: string;
  action_id?: string;
}

/** Закрытый перечень команд IPC от десктопа к службе. Новая команда — новое значение здесь и пересмотр модели угроз (граница Г2). Параметров у команд нет: объекты команд — ссылки на наблюдённое службой, а не строки от клиента. */
export type IpcCommand = "service_status";

/** Отказ службы: только фиксированный код, без входных данных. */
export type IpcError = "bad_request" | "bad_token" | "stale_snapshot";

export type ServiceState = "running";

/** Первое сообщение службы в соединении: одноразовый токен и идентификатор текущего снимка состояния. */
export interface IpcHello {
  schema_version: SchemaVersion;
  token: string;
  snapshot_id: string;
}

/** Команда десктопа. Действительна один раз: только с токеном и снимком из IpcHello этого же соединения. */
export interface IpcRequest {
  schema_version: SchemaVersion;
  token: string;
  snapshot_id: string;
  command: IpcCommand;
}

/** Ответ службы: результат команды (service_state) либо код отказа (error). */
export interface IpcResponse {
  schema_version: SchemaVersion;
  snapshot_id: string;
  service_state?: ServiceState;
  error?: IpcError;
}
