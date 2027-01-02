import type {
  ActionOutcome,
  ActionTarget,
  Component,
  RecordedAction,
  ReportFinding,
  ReportStatus,
  ScanReport,
  Severity,
  SubjectLabel,
} from "../../../packages/shared-types/src/generated";
import { eventOf, isMarked, normalKey } from "./normal";
import type { ServiceView } from "./service";
import ru from "../../../packages/rules-engine/explanations/ru.json";
import rules from "../../../packages/rules-engine/rules/v0.json";

// Модель экрана по ScanReport. Тексты — только наши (ru.json, метки); данные из системы (имена) — обезличены,
// очищены и ограничены по длине, выводятся текстом JSX.

export const TOP = 5;
const MAX_TEXT = 60;

/** Показываемые компоненты. Без отметки «проверен» компонент — «не проверено», а не «в порядке». */
export const SHOWN: [Component, string][] = [
  ["defender", "Защитник Windows (Defender)"],
  ["firewall", "Брандмауэр"],
  ["smartscreen", "SmartScreen"],
  ["windows_update", "Обновления Windows"],
  ["autostart", "Автозагрузка"],
  ["program", "Установленные программы"],
  ["process", "Запущенные процессы"],
  ["network", "Сетевые соединения"],
];

/** По этим компонентам только получен список, правил анализа нет — «проверено» было бы неправдой (как в CLI). */
const LIST_ONLY: Component[] = ["program", "process"];

export type ComponentState = "checked" | "list_only" | "incomplete" | "list_incomplete" | "not_checked";

const STATE_TEXT: Record<ComponentState, string> = {
  checked: "проверено",
  list_only: "список получен, анализ пока не выполняется",
  incomplete: "проверено не полностью",
  list_incomplete: "список получен не полностью",
  not_checked: "не проверено",
};

/** Под службой пути программ пользователей недоступны: сеть почти всегда «не полностью» — говорим это прямо. */
const NETWORK_NOTE =
  "служба не видит, какая программа какому пользователю принадлежит, поэтому необычные соединения неподписанных программ она может не заметить; «чисто» здесь не значит «безопасно»";

/** Служба читает только параметры компьютера: «включён» про SmartScreen было бы неправдой. */
const SMARTSCREEN_NOTE =
  "проверены только настройки для всего компьютера; ваши личные настройки SmartScreen, в том числе в Edge и Microsoft Store, и настройки, заданные через управление устройством (MDM), Guardian не проверяет";

export function componentState(r: ScanReport, c: Component): ComponentState {
  if (r.checked_components.includes(c)) return LIST_ONLY.includes(c) ? "list_only" : "checked";
  if (r.incomplete_components.includes(c)) return LIST_ONLY.includes(c) ? "list_incomplete" : "incomplete";
  return "not_checked";
}

export const SEVERITY_TEXT: Record<Severity, string> = {
  info: "к сведению",
  low: "низкая",
  medium: "средняя",
  high: "высокая",
  critical: "критическая",
};
const RANK: Record<Severity, number> = { info: 0, low: 1, medium: 2, high: 3, critical: 4 };
/** Уровни от серьёзного к лёгкому — порядок легенды и сегментов кольца. */
export const SEVERITIES: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Число находок по важности — по всему отчёту, а не по топ-5; отметки «это нормально» не учитываются, как и в оценке. */
export function countSeverity(findings: readonly ReportFinding[]): Record<Severity, number> {
  const c: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) if (Object.hasOwn(c, f.severity)) c[f.severity]++;
  return c;
}

const LABEL_TEXT: Record<SubjectLabel, string> = {
  defender_passive: "Defender в пассивном режиме",
  defender_absent: "Defender не найден",
  defender_tamper_off: "защита от подделки выключена",
  updates_disabled: "обновления выключены",
  reboot_pending: "нужна перезагрузка",
  os_unsupported: "версия Windows не поддерживается",
  os_esu_2027: "расширенные обновления (ESU) до 12 октября 2027 года",
  os_esu_2028: "расширенные обновления (ESU) до 10 октября 2028 года",
  os_esu_unknown: "есть ли расширенные обновления (ESU), проверить не удалось",
  updates_redirected: "обновления идут не от Microsoft",
  updates_access_disabled: "доступ к Windows Update закрыт политикой",
  update_service_disabled: "служба обновлений отключена",
  updates_paused: "обновления приостановлены",
  updates_internet_blocked: "связь с интернет-адресами Windows Update запрещена политикой",
  updates_server_missing: "сервер обновлений в политике не указан",
  updates_servers_blocked: "доступ к серверам обновлений закрыт (hosts или брандмауэр)",
  updates_blocked_hosts: "доступ к серверам обновлений закрыт файлом hosts",
  updates_blocked_firewall: "доступ к серверам обновлений закрыт правилом брандмауэра",
  third_party_av_active: "работает сторонний антивирус",
  third_party_firewall_active: "работает сторонний брандмауэр",
  fw_profile_inactive: "ослаблен неиспользуемый профиль брандмауэра",
  fw_public_inactive: "ослаблен публичный профиль брандмауэра (сейчас не используется)",
  third_party_av_unverified: "сторонний антивирус подтверждён частично: защищённый процесс (PPL) подтвердить не удалось",
  third_party_firewall_unverified: "сторонний брандмауэр подтверждён частично: защищённый процесс (PPL) подтвердить не удалось",
  smartscreen_off_policy: "выключен групповой политикой",
  smartscreen_off_machine: "выключен для всего компьютера",
  smartscreen_edge_off_policy: "выключен политикой в Microsoft Edge",
  listens_all_interfaces: "принимает подключения из сети",
  unsigned_unusual_outbound: "программа без подтверждённой подписи с необычным исходящим соединением",
};

const CHK_NOT_CHECKED = "CHK-100";
const CHK_INCOMPLETE = "CHK-101";
const FALLBACK = {
  what: "Найдена проблема, для которой нет описания.",
  why: "Подробности недоступны в этой версии программы.",
  todo: "Откройте «Безопасность Windows» и проверьте состояние вручную.",
};

type Text = { what: string; why: string; todo: string };
const TEXTS = ru as Record<string, Text | undefined>;

/** Недоверенный текст как данные: без управляющих и форматирующих символов, с лимитом длины. */
export function safeText(s: unknown, max = MAX_TEXT): string {
  if (typeof s !== "string") return "";
  const bad = /[\p{Cc}\p{Cf}\u2028\u2029]/u;
  const chars = Array.from(s, (c) => (bad.test(c) ? "?" : c));
  return chars.length > max ? chars.slice(0, max).join("") + "…" : chars.join("");
}

/** Исправления, которые десктоп умеет запустить (команда Tauri без параметров на каждое). */
export type FixId = "enable_firewall";

/**
 * Что показать до исправления. Тексты — наши, из описания действия, а не из ответа модели (УГ-03). Объект действия
 * помощник определяет сам свежим чтением системы, поэтому здесь он описан, а не передаётся.
 */
export const FIX_TEXT: Record<FixId, { button: string; change: string; rights: string; undo: string; confirm: string }> = {
  enable_firewall: {
    button: "Исправить: включить брандмауэр…",
    change:
      "Guardian включит брандмауэр Windows для публичных сетей, если он выключен (это и нашла проверка). Перед включением помощник Guardian заново проверит состояние, после — убедится, что брандмауэр включился; если нет — вернёт как было. Правила брандмауэра, другие профили, программы и файлы не меняются. Если на компьютере работает другой брандмауэр, Guardian ничего не включит.",
    rights:
      "Менять брандмауэр могут только администраторы. Поэтому Windows покажет своё окно «Разрешить этому приложению вносить изменения на вашем устройстве?» для «Guardian AI» — это окно Windows, а не Guardian. Если нажмёте «Нет» или у вас нет пароля администратора, ничего не изменится.",
    undo: "Вернуть как было можно в «Безопасность Windows» → «Брандмауэр и защита сети» (нужны права администратора). Из Guardian выключить брандмауэр нельзя: это ослабило бы защиту.",
    confirm: "Продолжить: Windows спросит разрешение",
  },
};

/** Итог исправления для человека. `unknown` — итог неизвестен: это не «готово». */
export const FIX_RESULT: Record<ActionOutcome | "cancelled" | "not_started" | "unknown", string> = {
  done: "Готово: брандмауэр включён, результат проверен. Запустите проверку ещё раз, чтобы обновить отчёт.",
  already_done: "Брандмауэр уже включён — ничего не менялось. Запустите проверку ещё раз, чтобы обновить отчёт.",
  not_applicable:
    "Исправлять нечего: по свежей проверке выключенного публичного профиля нет или работает другой брандмауэр. Ничего не изменено.",
  managed_by_policy:
    "Брандмауэром управляет политика организации (групповая политика) — Guardian её не меняет. Обратитесь к администратору.",
  not_effective:
    "Включение не подействовало (настройку перекрывает политика или другая программа) — прежнее значение возвращено.",
  rolled_back:
    "Во время включения произошёл сбой или Windows не ответила вовремя — прежнее значение возвращено. Можно попробовать ещё раз через минуту или включить брандмауэр самостоятельно в «Безопасность Windows».",
  no_permission:
    "Не хватило прав администратора. Ничего не изменено: включите брандмауэр сами в «Безопасность Windows» → «Брандмауэр и защита сети».",
  too_often: "Исправление можно запускать не чаще раза в минуту. Ничего не изменено — попробуйте чуть позже.",
  failed:
    "Не удалось выполнить исправление, и неизвестно, вернулось ли прежнее значение. Проверьте брандмауэр в «Безопасность Windows» → «Брандмауэр и защита сети» и запустите проверку ещё раз.",
  cancelled: "Вы отказали в окне Windows — ничего не изменено.",
  not_started:
    "Помощник Guardian не запустился (возможно, установка повреждена). Ничего не изменено: включите брандмауэр сами в «Безопасность Windows».",
  unknown: "Неизвестно, выполнено ли исправление. Посмотрите журнал действий или запустите проверку ещё раз.",
};

/** Итог удаления истории (коды помощника и ядра). */
export const CLEAR_RESULT: Record<ActionOutcome | "cancelled" | "not_started" | "unknown", string> = {
  done: "История удалена. Новые проверки начнут её заново (сохранение — не чаще раза в час).",
  already_done: "Удалять было нечего.",
  not_applicable: "Удалять было нечего: сохранённых отчётов нет.",
  managed_by_policy: "Удаление запрещено политикой. Ничего не изменено.",
  not_effective: "Историю удалить не удалось.",
  rolled_back: "Историю удалить не удалось.",
  no_permission: "Не хватило прав администратора. Ничего не удалено.",
  too_often: "Не чаще раза в минуту после другого действия помощника. Ничего не удалено — попробуйте чуть позже.",
  failed: "Удалить удалось не всё или не удалось совсем. Обновите список и попробуйте ещё раз.",
  cancelled: "Вы отказали в окне Windows — история не удалена.",
  not_started: "Помощник Guardian не запустился (возможно, установка повреждена). История не удалена.",
  unknown: "Неизвестно, удалена ли история. Обновите список.",
};

/** Итог согласия на загрузку данных об уязвимостях; успех — `done` и `already_done` — зависит от того, что просили. */
export const consentResult = (on: boolean, r: ActionOutcome | "cancelled" | "not_started" | "unknown"): string => {
  switch (r) {
    case "done":
    case "already_done":
      return on
        ? "Загрузка разрешена. Первые данные появятся через несколько минут и войдут в следующую проверку."
        : "Загрузка запрещена: новых запросов не будет, загруженные данные удаляются в течение минуты.";
    case "cancelled":
      return "Вы отказали в окне Windows — ничего не изменено.";
    case "not_started":
      return "Помощник Guardian не запустился (возможно, установка повреждена). Ничего не изменено.";
    case "no_permission":
      return "Не хватило прав администратора. Ничего не изменено.";
    case "too_often":
      return `${on ? "Не чаще раза в минуту." : "Слишком часто."} Ничего не изменено — попробуйте чуть позже.`;
    default:
      return "Неизвестно, изменилась ли настройка. Откройте настройки ещё раз и проверьте.";
  }
};

/** Журнал действий: только наши тексты по кодам из перечней схемы. */
export const ACTION_NAME: Record<RecordedAction, string> = {
  enable_defender_realtime: "включить защиту Defender в реальном времени",
  update_defender_signatures: "обновить базы Defender",
  enable_firewall: "включить брандмауэр",
  clear_history: "удалить историю проверок",
  threat_data_on: "разрешить загрузку данных об уязвимостях",
  threat_data_off: "запретить загрузку данных об уязвимостях",
  update_checks_on: "разрешить проверку обновлений программы",
  update_checks_off: "запретить проверку обновлений программы",
  notifications_on: "включить уведомления",
  notifications_off: "выключить уведомления",
};
export const TARGET_TEXT: Record<ActionTarget, string> = {
  firewall_domain: "доменный профиль",
  firewall_private: "частный профиль",
  firewall_public: "публичный профиль",
  history: "сохранённые отчёты",
  threat_data: "сайты CISA и NVD",
  updates: "обновления Guardian AI",
  notify_all: "все категории",
  notify_defender: "защита Defender",
  notify_firewall: "брандмауэр",
  notify_smartscreen: "SmartScreen",
  notify_windows_update: "обновления Windows",
  notify_autostart: "автозагрузка",
  notify_programs: "новые программы",
};
export const OUTCOME_SHORT: Record<ActionOutcome, string> = {
  done: "выполнено, результат проверен",
  already_done: "уже было включено",
  not_applicable: "не понадобилось",
  managed_by_policy: "управляется политикой, не менялось",
  not_effective: "не подействовало, возвращено как было",
  rolled_back: "сбой при изменении, возвращено как было",
  no_permission: "нет прав, не менялось",
  too_often: "слишком часто, не менялось",
  failed: "сбой, прежнее значение могло не вернуться",
};

/** Действие, которое правило движка рекомендует (rules/v0.json — тот же источник, что у службы). */
const RULE_ACTION = new Map<string, string | undefined>(
  (rules as { id: string; action?: string }[]).map((r) => [r.id, r.action]),
);
const isFix = (a: unknown): a is FixId => typeof a === "string" && a in FIX_TEXT;

export type Problem = {
  key: string;
  ruleId: string;
  severity: string;
  /** Та же важность кодом — для значка и цвета карточки. */
  level: Severity;
  title: string;
  why: string;
  todo: string;
  label?: string;
  object?: string;
  /** Исправление, которое можно запустить (с подтверждением в программе и в окне Windows). */
  fix?: FixId;
  /** Ключ отметки «это нормально»; `null` — отметить нельзя. */
  normalKey: string | null;
};

/** Инцидент: главный признак и остальные признаки того же объекта (обезличенный путь). */
export type Incident = Problem & { related: Problem[] };

export function compName(c?: Component): string {
  return SHOWN.find(([x]) => x === c)?.[1] ?? "компонент";
}

/** Причина «профиль пользователя не читается» (T-0080). Текст знает только о ней: про другие причины неполноты он молчит. */
const PROFILE_GAP: Text = {
  what: "",
  why: "Автозагрузка и программы вашего профиля пока не проверяются: это ограничение версии.",
  todo: "Автозагрузка и программы вашего профиля пока не проверяются: это ограничение версии. При желании посмотрите автозагрузку в «Диспетчере задач» и список программ в «Параметрах» сами.",
};

/** То же для SmartScreen: личные настройки не читаются (#120). */
const SMARTSCREEN_GAP: Text = {
  what: "",
  why: "Ваши личные настройки SmartScreen пока не проверяются: это ограничение версии.",
  todo: "Ваши личные настройки SmartScreen пока не проверяются: это ограничение версии. При желании посмотрите их сами: «Безопасность Windows» → «Управление приложениями и браузером».",
};

/** База мониторинга пропала и начата заново (T-0148). Это не ограничение версии: текст о профиле сюда не годится. */
const RESET_GAP = "Список изменений начат заново: прежние изменения неизвестны.";
const RESET_TODO = "Посмотрите автозагрузку в «Диспетчере задач» и список программ в «Параметрах»: нет ли незнакомого.";

const THIRD_PARTY_FW = ["third_party_firewall_active", "third_party_firewall_unverified"];
const thirdPartyFirewall = (r: ScanReport) =>
  r.events.some((e) => e.component === "firewall" && THIRD_PARTY_FW.includes(e.subject?.name ?? ""));

export function describeItem(r: ScanReport, f: ReportFinding, i: number): Problem {
  const base = TEXTS[f.rule_id] ?? FALLBACK;
  const all = f.rule_id === CHK_INCOMPLETE ? r.incomplete_reasons.filter((g) => g.component === f.component).map((g) => g.reason) : [];
  const reset = all.includes("baseline_reset");
  const reasons = all.filter((x) => x !== "baseline_reset");
  const profile = reasons.includes("user_profile_unread");
  // Есть и другая причина (раздел не прочитан, упёрлись в предел): общий текст остаётся, профиль — лишь добавка к нему.
  const other = reasons.some((x) => x !== "user_profile_unread");
  const own = f.component === "smartscreen" ? SMARTSCREEN_GAP : PROFILE_GAP;
  const gap = !profile
    ? base
    : other
      ? { what: base.what, why: `${own.why} ${base.why}`, todo: `${own.why} ${base.todo}` }
      : { ...own, what: base.what };
  const t = !reset
    ? gap
    : reasons.length
      ? { what: gap.what, why: `${RESET_GAP} ${gap.why}`, todo: `${RESET_GAP} ${gap.todo}` }
      : { what: gap.what, why: RESET_GAP, todo: `${RESET_GAP} ${RESET_TODO}` };
  let title = t.what;
  if (f.rule_id === CHK_NOT_CHECKED) title = `Не проверено: ${compName(f.component)}`;
  if (f.rule_id === CHK_INCOMPLETE) title = `Проверено не полностью: ${compName(f.component)}`;
  const label = f.subject_label ? LABEL_TEXT[f.subject_label] : undefined;
  // Имя объекта — данные из системы; нашу метку (subject.name) за объект не выдаём.
  const name = f.subject_label ? undefined : eventOf(r, f)?.subject?.name;
  const object = name ? safeText(name) : undefined;
  const action = RULE_ACTION.get(f.rule_id);
  return {
    key: `${i}-${safeText(f.rule_id, 20)}`,
    ruleId: safeText(f.rule_id, 20),
    severity: SEVERITY_TEXT[f.severity] ?? "неизвестна",
    level: f.severity,
    title,
    why: t.why,
    todo: t.todo,
    label,
    object,
    // При стороннем брандмауэре (подтверждённом, в том числе частично) Windows-брандмауэр не включаем.
    fix: isFix(action) && !unsupportedOs(r) && !(action === "enable_firewall" && thirdPartyFirewall(r)) ? action : undefined,
    normalKey: normalKey(r, f),
  };
}

/** Время отчёта для человека, по местным часам: сегодня/вчера + время, иначе дата. Саму строку не цитируем. */
export function formatReportTime(raw: string, now = new Date()): string {
  const d = new Date(/^\d{4}-\d{2}-\d{2}T/.test(raw) ? raw : NaN);
  if (Number.isNaN(d.getTime())) return "неизвестной даты";
  const two = (n: number) => String(n).padStart(2, "0");
  const time = `${two(d.getHours())}:${two(d.getMinutes())}`;
  const sameDay = (x: Date) => d.toDateString() === x.toDateString();
  if (sameDay(now)) return `сегодня, ${time}`;
  if (sameDay(new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1))) return `вчера, ${time}`;
  return `${two(d.getDate())}.${two(d.getMonth() + 1)}.${d.getFullYear()}`;
}

/** Отчёт старше двух часов ничего не говорит о защите сейчас (T-0196); ровно два часа — ещё не устарел. */
export const OUTDATED_MS = 2 * 60 * 60 * 1000;

/** Отчёт устарел: старше двух часов, из будущего (часы переводили) или с непонятным временем. */
export function isOutdated(r: Pick<ScanReport, "generated_at">, now = Date.now()): boolean {
  const age = now - Date.parse(r.generated_at);
  return !(age >= 0 && age <= OUTDATED_MS);
}

/** Дата и время для «выключены с …», по местным часам. Строку не по форме не цитируем. */
export function formatSince(raw: string): string {
  const d = new Date(raw);
  if (Number.isNaN(d.getTime())) return "неизвестной даты";
  const two = (n: number) => String(n).padStart(2, "0");
  return `${two(d.getDate())}.${two(d.getMonth() + 1)}.${d.getFullYear()}, ${two(d.getHours())}:${two(d.getMinutes())}`;
}

export type Verdict = "ok" | "attention" | "risk";

export type DashboardView = {
  score: number;
  /** `unknown` — отчёт устарел: прежний вердикт о защите сейчас ничего не говорит. */
  verdict: Verdict | "unknown";
  verdictText: string;
  outdated: boolean;
  infected: boolean;
  diagnosticOnly: boolean;
  infectionText: string;
  /** Не всё проверено: «в порядке» про итог утверждать нельзя. */
  partial: boolean;
  components: { id: Component; name: string; state: ComponentState; text: string; note?: string }[];
  problems: Incident[];
  more: number;
  /** Сколько признаков скрыто отметками «это нормально». */
  hidden: number;
  generatedAt: string;
  /** Служба урезала отчёт по размеру: показано не всё. */
  truncated: boolean;
  /** Часть данных относится к другой учётной записи и не показана (УГ-13). */
  otherAccount: boolean;
  /** Следующий шаг: совет (текст «что сделать» из ru.json); программа сама ничего не меняет. */
  next: { text: string; from?: string };
};

const VERDICT_TEXT: Record<Verdict, string> = {
  ok: "Среди проверенного проблем не найдено.",
  attention: "Требует внимания.",
  risk: "Защита компьютера под риском.",
};

const NEXT_PARTIAL =
  "Часть данных службе недоступна (например, программы и автозагрузка вашей учётной записи, пути программ других пользователей), и повторная проверка этого не изменит. Посмотрите состояние сами: откройте «Безопасность Windows» (защита от вирусов, брандмауэр, обновления) и автозагрузку в «Диспетчере задач».";
const NEXT_TRUNCATED =
  "Показано не всё: отчёт урезан по размеру, часть событий или находок не видна. Откройте «Безопасность Windows» и посмотрите состояние там.";
/** Служба скрыла данные другой учётной записи: что именно и сколько, она не сообщает. */
export const OTHER_ACCOUNT =
  "Проверено не всё: часть данных относится к другой учётной записи этого компьютера и не показана. Итог посчитан только по показанному.";
const NEXT_OTHER_ACCOUNT = `${OTHER_ACCOUNT} Запустите проверку ещё раз из своей учётной записи.`;
const NEXT_STALE =
  "Это прежний отчёт: новой полной проверки нет, и по нему нельзя сказать, что всё в порядке. Запустите проверку ещё раз.";
const NEXT_WAIT = "Это прежний отчёт, а новая проверка ещё идёт. Дождитесь конца проверки: по прежнему отчёту нельзя сказать, что всё в порядке.";
const NEXT_VULNERABLE =
  "Обновите программы из раздела «Уязвимые программы» в отчёте: сначала те, уязвимости которых уже используют в атаках.";
const NEXT_POSSIBLE =
  "Загляните в раздел «Возможные совпадения» в отчёте: это не подтверждённые уязвимости, но такие программы стоит обновить.";
const NEXT_CLEAN =
  "В проверенном срочных действий не найдено. Не анализировались: программы, процессы и автозагрузка из профиля пользователя. Отсутствие находок не доказывает, что всё в порядке, а любой признак — лишь повод обратить внимание. Проверяйте компьютер время от времени; программа ничего не меняет сама: советует, а исправления из короткого списка выполняет только после вашего подтверждения в окне Windows.";
const NOT_COMPARED = "Установленные программы со списками уязвимостей не сравнивались.";

/**
 * Windows без поддержки — режим диагностики: предупреждаем и не предлагаем изменений. WU-004 — на случай урезанного
 * отчёта, где событие выпало, а находка осталась.
 */
const unsupportedOs = (r: ScanReport): boolean =>
  r.events.some((e) => e.component === "windows_update" && e.subject?.name === "os_unsupported") || r.findings.some((f) => f.rule_id === "WU-004");

export type Tile = {
  id: "realtime" | "bases" | "service";
  label: string;
  value: string;
  tone: "ok" | "warn" | "unknown";
};

const REALTIME_LABEL = "Защита в реальном времени";

/** `not_applicable` служба ставит и при частично подтверждённом антивирусе: «в порядке» — только с DEF-006 без DEF-007. */
function realtimeTile(state: string, has: (rule: string) => boolean): Tile {
  const t = (value: string, tone: Tile["tone"]): Tile => ({ id: "realtime", label: REALTIME_LABEL, value, tone });
  if (state === "on") return t("вкл", "ok");
  if (state === "off") return t("выкл", "warn");
  if (state !== "not_applicable") return t("неизвестно", "unknown");
  if (has("DEF-007")) return t("другой антивирус, подтверждён частично", "unknown");
  return has("DEF-006") ? t("работает другой антивирус", "ok") : t("другой антивирус, не подтверждён", "unknown");
}

/**
 * Плашки блока итога (T-0138). Без сводки (старый отчёт) плашек Defender нет; прежний отчёт (`stale`) и урезанный (для
 * баз: DEF-003 мог выпасть) зелёным не показываем, а устаревший (`outdated`) не говорит «вкл» вовсе. `note` — находка DEF-007 рядом: в топ проблем она может не попасть.
 */
export function buildTiles(r: ScanReport | null, stale: boolean, service: ServiceView, outdated = false): { tiles: Tile[]; note?: string } {
  const tiles: Tile[] = [];
  let note: string | undefined;
  const d = r?.defender_summary;
  if (r && d) {
    const has = (rule: string) => r.findings.some((f) => f.rule_id === rule);
    tiles.push(realtimeTile(d.realtime, has));
    const age = d.signature_age_days;
    // Возраста нет при стороннем антивирусе — плашку баз не показываем.
    if (age !== undefined || d.realtime !== "not_applicable") {
      const old = has("DEF-003");
      const days = age === 0 ? "обновлены меньше суток назад" : `обновлены ${age} дн. назад`;
      tiles.push({
        id: "bases",
        label: "Базы Defender",
        value: age === undefined ? (old ? "устарели" : "неизвестно") : old ? `${days} — устарели` : days,
        tone: old ? "warn" : age === undefined || r.truncated === true ? "unknown" : "ok",
      });
    }
    if (d.realtime === "not_applicable" && has("DEF-007")) note = `DEF-007: ${TEXTS["DEF-007"]?.what ?? FALLBACK.what}`;
  }
  const running = service.text === "работает" && !service.alarm;
  const checking = service.text === "проверка…";
  tiles.push({
    id: "service",
    label: "Служба Guardian",
    value: running ? "работает" : checking ? "проверка…" : "недоступна",
    tone: running ? "ok" : checking ? "unknown" : "warn",
  });
  const old = (t: Tile): Tile =>
    t.tone === "ok" && t.id !== "service" ? { ...t, tone: "unknown", value: outdated ? "неизвестно" : t.value } : t;
  return { tiles: stale || outdated ? tiles.map(old) : tiles, note };
}

/**
 * `stale` — это прежний отчёт (новая проверка отменена, упала или идёт): «срочных действий нет» по нему не говорим.
 * `outdated` — отчёт устарел (`isOutdated`): вердикт — «неизвестно», каким бы ни был прежний.
 * `limit` — сколько инцидентов показать: на главной TOP, на экране «Отчёт» — все (`Infinity`).
 */
export function buildView(
  r: ScanReport,
  stale = false,
  running = false,
  normal: ReadonlySet<string> = new Set(),
  limit = TOP,
  outdated = false,
): DashboardView {
  const infected = r.infection_assessment === "indicators_found";
  const components = SHOWN.map(([id, name]) => {
    const state = componentState(r, id);
    const note =
      id === "network" && state !== "checked" ? NETWORK_NOTE : id === "smartscreen" && state === "incomplete" ? SMARTSCREEN_NOTE : undefined;
    return { id, name, state, text: STATE_TEXT[state], note };
  });
  const otherAccount = r.other_account_data === true;
  const partial = otherAccount || components.some((c) => c.state !== "checked");
  const gaps = components.some((c) => ["not_checked", "incomplete", "list_incomplete"].includes(c.state));
  // При признаках заражения итог не лучше «требует внимания», какой бы ни была оценка.
  const st: ReportStatus = r.status;
  const verdict: Verdict = infected && st === "ok" ? "attention" : st;
  const all = r.findings
    .map((f, i) => ({ f, i }))
    .sort((a, b) => RANK[b.f.severity] - RANK[a.f.severity] || b.f.points - a.f.points || a.i - b.i);
  const shown = all.filter(({ f }) => !isMarked(r, f, normal));
  // Та же связь, что в риск-движке: один путь объекта — один инцидент; без пути признак сам по себе.
  const groups = new Map<string | number, typeof shown>();
  for (const x of shown) {
    const object = eventOf(r, x.f)?.subject?.path?.toLowerCase() ?? x.i;
    groups.set(object, [...(groups.get(object) ?? []), x]);
  }
  const incidents = [...groups.values()];
  const problems = incidents.slice(0, limit).map(([head, ...rest]) => ({
    ...describeItem(r, head.f, head.i),
    related: rest.map(({ f, i }) => describeItem(r, f, i)),
  }));
  // «Срочного нет»: под службой список программ всегда неполный, поэтому приписка нужна не только чистому итогу.
  const calm = gaps ? NEXT_PARTIAL : r.truncated === true ? NEXT_TRUNCATED : NEXT_CLEAN;
  const compared = r.vulnerabilities?.sources.some((s) => s.state === "fresh" || s.state === "partial") ?? false;
  const next = infected
    ? { text: "Запустите полную проверку Microsoft Defender («Безопасность Windows» → «Защита от вирусов и угроз»).", from: "признаки заражения" }
    : problems.length > 0
      ? { text: problems[0].todo, from: problems[0].title }
      : {
          text: stale || outdated
            ? running
              ? NEXT_WAIT
              : NEXT_STALE
            : r.vulnerabilities?.items.length
              ? r.vulnerabilities.items.every((m) => m.confidence === "low")
                ? NEXT_POSSIBLE
                : NEXT_VULNERABLE
              : otherAccount
                ? NEXT_OTHER_ACCOUNT
                : compared
                  ? calm
                  : `${calm} ${NOT_COMPARED}`,
        };
  return {
    score: Math.max(0, Math.min(100, Math.round(r.score))),
    verdict: outdated ? "unknown" : verdict,
    verdictText: outdated ? (running ? "Проверяем состояние защиты…" : "Состояние защиты неизвестно") : VERDICT_TEXT[verdict],
    outdated,
    infected,
    diagnosticOnly: unsupportedOs(r),
    infectionText: infected
      ? "Найдены признаки заражения (оценивается отдельно от баллов)."
      : "Проверка на заражение не выполнялась — это не «чисто».",
    partial,
    components,
    problems,
    more: Math.max(0, incidents.length - limit),
    hidden: all.length - shown.length,
    generatedAt: formatReportTime(r.generated_at),
    truncated: r.truncated === true,
    otherAccount,
    next,
  };
}
