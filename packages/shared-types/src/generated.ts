// ГЕНЕРИРУЕТСЯ из packages/shared-types/schema/guardian.schema.json (node gen.mjs). Не править руками.

/** Версия схемы; обязательна в каждом документе. Несовместимое изменение — новое значение. 2.0: перечисление ActionId вместо шаблона строки и kind check_failed. */
export type SchemaVersion = "2.0";

/** check_failed — проверка компонента не удалась (состояние получить не вышло): это не «исправно» и не «нет событий», потребитель обязан считать компонент непроверенным. unusual_connection — сетевое соединение процесса с необычным признаком (T-0026): повод обратить внимание, а не доказательство заражения; адреса в событие не входят. */
export type EventKind = "protection_state_changed" | "update_missing" | "autostart_added" | "program_installed" | "threat_detected" | "check_failed" | "unusual_connection";

/** Встроенный компонент защиты Windows, к которому относится событие. */
export type Component = "defender" | "firewall" | "smartscreen" | "windows_update" | "autostart" | "program" | "process" | "network";

/** Чьи это данные (УГ-13). machine — данные компьютера: их видит любой пользователь, прошедший проверку канала. user — данные пользователя: их видит только учётная запись, в сеансе которой они собраны. Перечень по видам событий: protection_state_changed и update_missing компонентов defender, firewall, smartscreen, windows_update — machine; check_failed без subject — machine; program_installed и autostart_added — machine, только если служба явно поставила scope machine (источник общий для всех пользователей); threat_detected — так же, только с явной отметкой; unusual_connection — user. Находки: с событием — как событие; «не проверен» (CHK-100) и «неполный результат» (CHK-101) без события — machine; сопоставление программ с уязвимостями — user. Всё, что не отнесено явно, — user. Единственная реализация — data_scope в крейте shared-types. */
export type DataScope = "machine" | "user";

export type Severity = "info" | "low" | "medium" | "high" | "critical";

export type ReportStatus = "ok" | "attention" | "risk";

/** Закрытый перечень действий, которые можно рекомендовать (только усиление защиты). Единый источник для движка правил, исполнителя исправлений и проверки ModelAdvice: идентификатор вне перечня отклоняется при разборе. Параметры действия берутся только из состояния, наблюдённого службой. */
export type ActionId = "enable_defender_realtime" | "update_defender_signatures" | "enable_firewall";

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
  scope?: DataScope;
}

/** Пакет событий службы для облака (T-0031, POST /v1/events/batch). Облако сверх схемы требует anonymized: true, компонент из каталога данных с leaves_device on_consent и уникальные event_id; нарушение отклоняет весь пакет. Повтор пакета отклоняется по одноразовому значению запроса (ADR 0004). */
export interface EventBatch {
  schema_version: SchemaVersion;
  events: SecurityEvent[];
}

/** Метки subject.name, которые ставят только наши сборщики (SUBJECT_* в shared-types); имя из данных системы сюда не попадает. updates_servers_blocked служба больше не ставит (T-0195), значение — для чтения прежних отчётов. */
export type SubjectLabel = "defender_passive" | "defender_absent" | "defender_tamper_off" | "updates_disabled" | "reboot_pending" | "os_unsupported" | "os_esu_2027" | "os_esu_2028" | "os_esu_unknown" | "updates_redirected" | "updates_access_disabled" | "update_service_disabled" | "updates_paused" | "updates_internet_blocked" | "updates_server_missing" | "updates_servers_blocked" | "updates_blocked_hosts" | "updates_blocked_firewall" | "third_party_av_active" | "third_party_firewall_active" | "fw_profile_inactive" | "fw_public_inactive" | "listens_all_interfaces" | "unsigned_unusual_outbound" | "third_party_av_unverified" | "third_party_firewall_unverified" | "smartscreen_off_policy" | "smartscreen_off_machine" | "smartscreen_edge_off_policy";

/** Оценка вероятности заражения — отдельно от score (состояния защиты компьютера) и на него не влияет. not_assessed — проверка на заражение не выполнялась (это не «чисто»); indicators_found — есть событие threat_detected. */
export type InfectionAssessment = "not_assessed" | "indicators_found";

/** Находка движка правил и вычет баллов за неё (Security Score v0). Текста из событий (имена, пути, издатели) здесь нет: только id правила, ссылка на событие и наша метка subject. */
export interface ReportFinding {
  rule_id: string;
  severity: Severity;
  component?: Component;
  event_id?: string;
  subject_label?: SubjectLabel;
  points: number;
}

/** Почему результат по компоненту неполный (закрытый перечень; новую причину добавляет только агент). user_profile_unread — профиль пользователя не читается (HKCU, папки пользователя), служба работает под своей учётной записью; source_unread — раздел или источник системы не прочитан (нет доступа, сбой чтения, не видны пути процессов); limit_reached — урезано по пределу (слишком много записей); baseline_reset — база мониторинга пропала и начата заново, прежние изменения неизвестны. */
export type IncompleteReason = "user_profile_unread" | "source_unread" | "limit_reached" | "baseline_reset";

/** Одна причина неполноты компонента. У компонента их может быть несколько (например, профиль и раздел HKLM): тогда в отчёте несколько записей. */
export interface IncompleteGap {
  component: Component;
  reason: IncompleteReason;
}

/** Открытый источник сведений об уязвимостях (docs/THREAT_SOURCES.md). */
export type ThreatSourceId = "cisa_kev" | "nvd";

/** fresh — все файлы действуют и использованы; partial — часть файлов устарела или не разобрана и не использована; expired — старше срока, не использовались; unavailable — файла нет или он не разобран. */
export type ThreatSourceState = "fresh" | "partial" | "expired" | "unavailable";

/** Достоверность совпадения: high — версия в уязвимом диапазоне NVD и издатель подтверждён; medium — версия в диапазоне, но издатель не подтверждён или есть доп. условия; low — только совпадение названия, версия не проверялась. */
export type Confidence = "low" | "medium" | "high";

export interface ThreatSource {
  source: ThreatSourceId;
  state: ThreatSourceState;
  as_of?: string;
}

/** Установленная программа, совпавшая с записью об уязвимости. Это не доказательство, что компьютер уязвим: см. confidence. */
export interface VulnerabilityMatch {
  cve: string;
  program: string;
  version?: string;
  source: ThreatSourceId;
  as_of: string;
  confidence: Confidence;
  known_exploited: boolean;
}

/** Результат сопоставления списка программ с открытыми источниками. Пустой items не значит «уязвимостей нет». */
export interface VulnerabilityCheck {
  sources: ThreatSource[];
  items: VulnerabilityMatch[];
  omitted: number;
}

/** Защита Defender в реальном времени для сводки отчёта. on — включена. off — выключена: выключены защита в реальном времени, антивирус или его служба, либо Defender пассивен или отсутствует, а сторонний антивирус не подтверждён. unknown — состояние не удалось прочитать (ошибка, превышение времени, поле не вернулось); это не «выключено» и не «включено». not_applicable — Defender пассивен или отсутствует, основной антивирус — сторонний, подтверждённый Центром безопасности Windows (полностью или частично). */
export type RealtimeState = "on" | "off" | "unknown" | "not_applicable";

/** Сводка состояния Microsoft Defender для показа (T-0137): защита в реальном времени и возраст антивирусных баз. Строится службой из того же чтения, что и события Defender (DI-001); версий, путей и имён в ней нет. signature_age_days — возраст баз в днях (AntivirusSignatureAge); нет поля — возраст неизвестен или не применим (realtime not_applicable). */
export interface DefenderSummary {
  realtime: RealtimeState;
  signature_age_days?: number;
}

/** Локальный отчёт о состоянии защиты. score — состояние защиты Windows на этом компьютере (100 — нечего улучшать среди проверенного); каждое снижение баллов есть в findings. Компонент, которого нет в checked_components, не проверен — это не «защищён». */
export interface ScanReport {
  schema_version: SchemaVersion;
  report_id: string;
  generated_at: string;
  score: number;
  status: ReportStatus;
  events: SecurityEvent[];
  checked_components: Component[];
  incomplete_components: Component[];
  incomplete_reasons: IncompleteGap[];
  findings: ReportFinding[];
  infection_assessment: InfectionAssessment;
  vulnerabilities?: VulnerabilityCheck;
  truncated?: boolean;
  defender_summary?: DefenderSummary;
  other_account_data?: boolean;
}

/** Ответ модели — недоверенный ввод. Только объяснение и выбор действия из перечня; параметров и команд в нём нет. Идентификатор действия и ссылку на событие служба проверяет сама (перечень, наблюдённое состояние). */
export interface ModelAdvice {
  schema_version: SchemaVersion;
  event_id: string;
  explanation: string;
  action_id?: ActionId;
}

/** Находка для ИИ-отчёта (T-0032): только закрытые перечни, наши метки и ссылка на событие. Имён, издателей, путей и другого текста из системы здесь нет — в запрос к модели они не попадают. */
export interface ModelFinding {
  event_id: string;
  rule_id: string;
  kind: EventKind;
  component: Component;
  severity: Severity;
  subject_label?: SubjectLabel;
}

/** Запрос ИИ-отчёта (T-0032, POST /v1/report): нормализованные находки, не события. Облако сверх схемы требует компонент из каталога данных (on_consent) и уникальные event_id. */
export interface ReportRequest {
  schema_version: SchemaVersion;
  findings: ModelFinding[];
}

/** ИИ-отчёт — недоверенный ввод для службы и UI: только текст и выбор действия из перечня. Порядок advice — приоритет, посчитанный облаком по серьёзности находок, а не моделью. Совет ссылается только на event_id из запроса. */
export interface AiReport {
  schema_version: SchemaVersion;
  summary: string;
  advice: ModelAdvice[];
}

/** Закрытый перечень команд IPC от десктопа к службе. Новая команда — новое значение здесь и пересмотр модели угроз (граница Г2). Параметров у команд нет (кроме номера страницы offset у export_history): объекты команд — ссылки на наблюдённое службой, а не строки от клиента. cancel_scan просит остановить идущую проверку (между этапами); службе её можно отклонить — см. ReportState. action_log — последние записи журнала действий (журнал пишет помощник исправлений guardian-fix.exe, служба только читает). history — история находок за срок хранения, которую служба строит по своим отчётам. Удаление истории и согласие на загрузку не команды IPC: их делает помощник guardian-fix.exe после окна UAC. update_status — состояние обновлений программы, только чтение: разрешить или запретить проверку обновлений по IPC нельзя, это делает помощник guardian-fix.exe после окна UAC. Команды установки обновления нет: её запускает только пользователь через окно UAC. Исправлений служба не выполняет: она работает без прав администратора и только читает систему. export_history — страница отчётов истории для выгрузки на экране «Приватность» (T-0044); forget_device — удалить учётные данные облака с этого устройства (только локально, без сети); threat_data — дано ли согласие на загрузку данных об уязвимостях (только чтение); notifications — какие уведомления выключены у учётной записи клиента (только чтение); set_notifications — выключить или включить их (T-0196), единственная команда, которая меняет настройку: объект — поле notifications. */
export type IpcCommand = "service_status" | "latest_report" | "rescan" | "cancel_scan" | "action_log" | "history" | "export_history" | "forget_device" | "threat_data" | "update_status" | "notifications" | "set_notifications";

/** Отказ службы: только фиксированный код, без входных данных. not_saved — запись в журнал или настройка не сохранились, ничего не изменено; too_often — слишком частое выключение уведомлений, ничего не изменено (оба — только у set_notifications). */
export type IpcError = "bad_request" | "bad_token" | "stale_snapshot" | "not_saved" | "too_often";

/** Категория уведомлений, которую можно выключить (T-0196). */
export type NotificationCategory = "defender" | "firewall" | "smartscreen" | "windows_update" | "autostart" | "programs";

/** Что включить или выключить: одна категория (NotificationCategory) или все сразу (all). */
export type NotificationChoice = "all" | "defender" | "firewall" | "smartscreen" | "windows_update" | "autostart" | "programs";

/** Объект set_notifications. Учётной записи здесь нет и быть не может: служба берёт её из токена подключения. */
export interface NotificationChange {
  category: NotificationChoice;
  enabled: boolean;
}

/** Выключенная категория уведомлений; since — время записи об этом в журнале службы. */
export interface NotificationOff {
  category: NotificationCategory;
  since: string;
}

/** Ответ на forget_device: forgotten — учётные данные облака удалены с устройства; none — их не было (устройство в облаке не регистрировалось); failed — удалить не удалось. */
export type CloudDevice = "forgotten" | "none" | "failed";

/** Действие в журнале: действия из ActionId, clear_history (удаление истории по запросу пользователя), threat_data_on и threat_data_off (согласие на загрузку данных об уязвимостях и его отзыв), update_checks_on и update_checks_off (согласие на проверку обновлений программы и его отзыв) — пишет помощник; notifications_on и notifications_off (уведомления включены или выключены, T-0196) — пишет служба. Кроме первых, они не входят в ActionId: правило движка и ответ модели не могут их рекомендовать — это решения пользователя. */
export type RecordedAction = "enable_defender_realtime" | "update_defender_signatures" | "enable_firewall" | "clear_history" | "threat_data_on" | "threat_data_off" | "update_checks_on" | "update_checks_off" | "notifications_on" | "notifications_off";

/** Одна находка в истории: она же во всех отчётах, где повторялась. finding и event — из последнего отчёта с ней. gone_at — время отчёта, в котором она последний раз пропала при полностью проверенном компоненте и неурезанном отчёте; меньше last_seen — после этого появилась снова. */
export interface HistoryItem {
  finding: ReportFinding;
  event?: SecurityEvent;
  first_seen: string;
  last_seen: string;
  gone_at?: string;
}

/** История находок за срок хранения, новые впереди. unread — время файлов отчётов, которые прочитать не удалось (они не пропадают молча). truncated — показано не всё. */
export interface History {
  items: HistoryItem[];
  unread: string[];
  truncated: boolean;
  other_account_data?: boolean;
}

/** Объект действия — то, что помощник исправлений сам прочитал в системе перед действием (профиль брандмауэра, история проверок, загрузка данных об уязвимостях или проверка обновлений программы), а не строка от вызывающего. notify_* — какие уведомления включены или выключены (NotificationChoice); чьи — в записи не сказано. */
export type ActionTarget = "firewall_domain" | "firewall_private" | "firewall_public" | "history" | "threat_data" | "updates" | "notify_all" | "notify_defender" | "notify_firewall" | "notify_smartscreen" | "notify_windows_update" | "notify_autostart" | "notify_programs";

/** Итог действия помощника исправлений (guardian-fix.exe; у каждого — свой код выхода процесса, см. крейт ipc, модуль fix). done — изменено, результат проверен тем же чтением, что у проверки. already_done — уже в нужном состоянии, ничего не менялось. not_applicable — по свежему чтению системы действие не нужно (нет выключенного профиля, для которого правила рекомендуют это действие, или работает сторонний брандмауэр). managed_by_policy — настройкой управляет групповая политика, её не меняем. not_effective — изменение сделано, но не подействовало (проверка показала прежнее состояние); прежнее значение возвращено. rolled_back — сбой или превышение времени при изменении или проверке; прежнее значение возвращено. no_permission — нет прав, ничего не изменено. too_often — прошлое действие было меньше минуты назад, ничего не делали. failed — не удалось, и вернуть прежнее значение тоже не удалось или результат неизвестен. */
export type ActionOutcome = "done" | "already_done" | "not_applicable" | "managed_by_policy" | "not_effective" | "rolled_back" | "no_permission" | "too_often" | "failed";

/** Запись журнала действий (DI-012): какое действие из перечня, над каким объектом, когда и чем кончилось. Пишет помощник исправлений, об уведомлениях — служба (у пользователя записи в каталог журналов нет); команды удалить или изменить запись нет. Без путей, имён, учётной записи и текста модели. */
export interface ActionRecord {
  action_id: RecordedAction;
  target: ActionTarget;
  at: string;
  outcome: ActionOutcome;
}

/** Разрешил ли пользователь проверку обновлений. off — не разрешал или отозвал разрешение: запросов нет. */
export type UpdateChecks = "on" | "off";

/** Что известно о новой версии. unconfirmed — не удаётся подтвердить, что версия последняя (проверки выключены, ещё не было удачной, манифест истёк или пакет не скачан). up_to_date — действующий манифест не предлагает версии новее. available — новая версия скачана и совпала с подписанным манифестом; ставится только по решению пользователя. */
export type UpdateResult = "unconfirmed" | "up_to_date" | "available";

/** Состояние обновлений программы у службы. version — только при available. confirmed_at — время последней удачной проверки. */
export interface UpdateStatus {
  checks: UpdateChecks;
  result: UpdateResult;
  version?: string;
  confirmed_at?: string;
}

export type ServiceState = "running";

/** Ответ на latest_report, rescan и cancel_scan. no_report — отчёта ещё нет и проверка не идёт (это не «всё в порядке»). report — последняя проверка завершена, отчёт приложен. scan_started — rescan принят, проверка запущена. scan_running — проверка идёт (rescan не дублирует её; у latest_report — прогресс в scan_progress, а прежний полный отчёт, если он есть, приложен); для cancel_scan — отмена отклонена. too_often — rescan слишком скоро после прошлой проверки (минимальный интервал у службы). scan_canceled — последняя проверка отменена и не заменила прежний отчёт (он приложен, если есть); для cancel_scan — отмена принята. scan_failed — последняя проверка не удалась (прежний отчёт приложен, если есть). not_running — cancel_scan: отменять нечего. */
export type ReportState = "no_report" | "report" | "scan_started" | "scan_running" | "too_often" | "scan_canceled" | "scan_failed" | "not_running";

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
  offset?: number;
  notifications?: NotificationChange;
}

/** Ответ службы: результат команды (service_state, report_state, action_log, history, export_reports, cloud_device, threat_data, update_status или notifications_off) либо код отказа (error). */
export interface IpcResponse {
  schema_version: SchemaVersion;
  snapshot_id: string;
  service_state?: ServiceState;
  report_state?: ReportState;
  report?: ScanReport;
  scan_progress?: number;
  error?: IpcError;
  history?: History;
  action_log?: ActionRecord[];
  export_reports?: ScanReport[];
  export_total?: number;
  export_next?: number;
  cloud_device?: CloudDevice;
  threat_data?: boolean;
  update_status?: UpdateStatus;
  notifications_off?: NotificationOff[];
}
