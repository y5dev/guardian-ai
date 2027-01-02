import { invoke } from "@tauri-apps/api/core";
import type { ActionRecord, History, ScanReport } from "../../../packages/shared-types/src/generated";
import { ACTION_NAME, FIX_RESULT, OUTCOME_SHORT, TARGET_TEXT } from "./report";

/** Что показать о службе. `alarm` — тревожное состояние (выделяется и объявляется экранным диктором). */
export type ServiceView = { text: string; alarm: boolean };

const UNAVAILABLE: ServiceView = { text: "недоступна — состояние неизвестно", alarm: false };

/** Код из команды `service_status` (фиксированный набор, см. src-tauri/src/lib.rs) → текст для UI. */
export function describeService(code: unknown): ServiceView {
  switch (code) {
    case "running":
      return { text: "работает", alarm: false };
    case "foreign":
      return {
        text:
          "тревога: связь со службой Guardian заблокирована — канал занят посторонней программой или служба " +
          "не распознала вашу учётную запись. Состояние неизвестно. Перезагрузите компьютер; если тревога " +
          "повторится, запустите полную проверку Microsoft Defender.",
        alarm: true,
      };
    default:
      return UNAVAILABLE;
  }
}

// Единственная команда Tauri, доступная UI (см. capabilities и build.rs). Вне Tauri — безопасный ответ.
export async function serviceStatus(): Promise<ServiceView> {
  try {
    return describeService(await invoke<string>("service_status"));
  } catch {
    return UNAVAILABLE;
  }
}

/** Что известно об отчёте. Тексты ошибок без технических подробностей и без цитирования ответа. */
export type ReportLoad =
  | { kind: "loading" }
  | { kind: "none" } // служба ответила: отчёт не строился — «проверка ещё не выполнялась», не «в порядке»
  | { kind: "unavailable" }
  | { kind: "foreign" }
  | { kind: "error" }
  | { kind: "report"; report: ScanReport };

/** Коды состояния проверки от службы (`guardian_ipc::state_code`) плюс `unavailable` и `foreign` от ядра. */
const STATES = [
  "no_report",
  "report",
  "scan_started",
  "scan_running",
  "too_often",
  "scan_canceled",
  "scan_failed",
  "not_running",
  "unavailable",
  "foreign",
] as const;
export type ReplyState = (typeof STATES)[number];

/** Разобранный ответ ядра; всё, что не по форме, — `null` (экран говорит «не удалось получить»). */
export type Reply = { state: ReplyState; progress?: number; report?: ScanReport };

const isObj = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Отчёт уже проверен в Rust по схеме; здесь — лишь защита от неожиданной формы, чтобы экран не упал. */
function looksLikeReport(v: unknown): v is ScanReport {
  return (
    isObj(v) &&
    typeof v.score === "number" &&
    typeof v.generated_at === "string" &&
    ["ok", "attention", "risk"].includes(v.status as string) &&
    Array.isArray(v.events) &&
    Array.isArray(v.findings) &&
    Array.isArray(v.checked_components) &&
    Array.isArray(v.incomplete_components) &&
    Array.isArray(v.incomplete_reasons) &&
    (v.vulnerabilities === undefined ||
      (isObj(v.vulnerabilities) && Array.isArray(v.vulnerabilities.items) && Array.isArray(v.vulnerabilities.sources)))
  );
}

export function parseReply(raw: unknown): Reply | null {
  if (!isObj(raw) || !STATES.includes(raw.state as ReplyState)) return null;
  const reply: Reply = { state: raw.state as ReplyState };
  if (raw.progress !== undefined) {
    if (typeof raw.progress !== "number" || !(raw.progress >= 0 && raw.progress <= 100)) return null;
    reply.progress = Math.round(raw.progress);
  }
  if (raw.report !== undefined) {
    if (!looksLikeReport(raw.report)) return null;
    reply.report = raw.report;
  }
  return reply;
}

/** `refresh` — единственный повторный запрос после `not_running` и `too_often`: как `poll`, но уведомление остаётся. */
export type Action = "poll" | "rescan" | "cancel" | "refresh";

/** Что сказать о последней проверке, помимо отчёта. */
export type Notice = "canceled" | "failed" | "too_often" | "not_cancelable" | "nothing_to_cancel";

/** Всё, что показывает экран проверки. Меняется только через [`step`]. */
export type Screen = {
  load: ReportLoad;
  running: boolean;
  /** 0–100; `null` — служба прогресс не сообщила. */
  progress: number | null;
  /** Отмена принята, идущий этап дорабатывает. */
  canceling: boolean;
  /** Идущую проверку можно отменить. После отменённой проверки следующая не отменяется (правило службы). */
  cancelable: boolean;
  notice: Notice | null;
  /** Чем кончилась последняя проверка, которую мы видели: нужен, чтобы не показывать нерабочую кнопку отмены. */
  lastEnd: "none" | "done" | "canceled" | "failed";
  /** Сколько опросов подряд проверка идёт (≈ секунды): по нему видно, что она тянется необычно долго. */
  ticks: number;
  /** Сколько опросов подряд не удалось (службы нет или ответ не разобран) во время идущей проверки. */
  lost: number;
};

/** Проверка обычно занимает секунды–десятки секунд; дольше этого — предупреждаем (запросы к системе без таймаута). */
export const SLOW_TICKS = 120;

/** Сколько опросов подряд без ответа переживаем, пока проверка шла: служба могла занять канал, а проверка идёт. */
export const MAX_LOST = 10;

export const INITIAL: Screen = {
  load: { kind: "loading" },
  running: false,
  progress: null,
  canceling: false,
  cancelable: true,
  notice: null,
  lastEnd: "none",
  ticks: 0,
  lost: 0,
};

/** Прежний отчёт сохраняется, пока служба не прислала новый: отменённая или упавшая проверка его не заменяет. */
function keep(prev: Screen, r: Reply): ReportLoad {
  if (r.report) return { kind: "report", report: r.report };
  return prev.load.kind === "report" ? prev.load : { kind: "none" };
}

/** После этих ответов экран один раз спрашивает `latest_report`: иначе остаётся старый отчёт без пометки. */
export const needsRefresh = (reply: Reply | null) => reply?.state === "not_running" || reply?.state === "too_often";

/** Новое состояние экрана по ответу ядра на `action`. `null` — ответ не разобран. */
export function step(prev: Screen, reply: Reply | null, action: Action): Screen {
  if (action === "refresh") {
    const r = step(prev, reply, "poll");
    return { ...r, notice: prev.notice ?? r.notice };
  }
  const failed = !reply || reply.state === "unavailable";
  if (failed && prev.running && prev.lost < MAX_LOST) {
    // Проверка в службе могла идти, пока один опрос не удался: состояние неизвестно, но экран не сдаётся —
    // оставляет всё как есть и переспрашивает (число попыток ограничено). `foreign` — тревога, повторов нет.
    return { ...prev, lost: prev.lost + 1 };
  }
  if (!reply) return { ...INITIAL, load: { kind: "error" }, lastEnd: prev.lastEnd };
  const base = { ...prev, notice: null as Notice | null, ticks: 0, lost: 0 };
  switch (reply.state) {
    case "unavailable":
    case "foreign":
      // Службы нет или канал чужой: ни отчёта, ни прогресса — состояние неизвестно.
      return { ...INITIAL, load: { kind: reply.state }, lastEnd: prev.lastEnd };
    case "no_report":
      return { ...base, load: { kind: "none" }, running: false, progress: null, canceling: false };
    case "report":
      return { ...base, load: keep(prev, reply), running: false, progress: null, canceling: false, lastEnd: "done" };
    case "scan_started":
    case "scan_running": {
      // Проверку после отменённой отменить нельзя: если мы это знаем, кнопку не показываем; если служба
      // отказала в отмене — запоминаем.
      const started = !prev.running;
      const cancelable =
        action === "cancel" ? false : started ? prev.lastEnd !== "canceled" : prev.cancelable;
      return {
        ...base,
        load: keep(prev, reply),
        running: true,
        progress: reply.progress ?? prev.progress,
        canceling: started ? false : prev.canceling,
        ticks: started ? 0 : prev.ticks + (action === "poll" ? 1 : 0),
        cancelable,
        notice: action === "cancel" ? "not_cancelable" : null,
      };
    }
    case "too_often":
      return { ...base, load: keep(prev, reply), running: false, progress: null, canceling: false, notice: "too_often" };
    case "scan_canceled":
      if (action === "cancel") {
        // Просьба принята, но идущий этап ещё дорабатывает: «отменяем», не «отменено».
        return { ...base, load: keep(prev, reply), running: true, canceling: true };
      }
      return {
        ...base,
        load: keep(prev, reply),
        running: false,
        progress: null,
        canceling: false,
        notice: "canceled",
        lastEnd: "canceled",
      };
    case "scan_failed":
      return {
        ...base,
        load: keep(prev, reply),
        running: false,
        progress: null,
        canceling: false,
        notice: "failed",
        lastEnd: "failed",
      };
    case "not_running":
      return { ...base, running: false, progress: null, canceling: false, notice: "nothing_to_cancel" };
  }
}

async function ask(cmd: "latest_report" | "rescan" | "cancel_scan"): Promise<Reply | null> {
  try {
    return parseReply(await invoke<unknown>(cmd));
  } catch {
    return null;
  }
}

export const latestReport = () => ask("latest_report");
/** Повторная проверка: просьба службе (она сама ограничивает частоту и не дублирует идущую). */
export const rescan = () => ask("rescan");
/** Отмена идущей проверки. */
export const cancelScan = () => ask("cancel_scan");

/** Итог исправления: код `ActionOutcome` помощника или `cancelled`/`not_started`/`unknown` от ядра. */
export type FixReply = keyof typeof FIX_RESULT;

/** Ответ ядра на `enable_firewall`; незнакомое или не по форме — `unknown` (результат неизвестен, не «готово»). */
export function parseFix(raw: unknown): FixReply {
  const state = (raw as { state?: unknown } | null)?.state;
  return typeof state === "string" && Object.hasOwn(FIX_RESULT, state) && Object.keys(raw as object).length === 1
    ? (state as FixReply)
    : "unknown";
}

/** Исправление «включить брандмауэр»: только после подтверждения в UI; дальше — окно UAC Windows. Параметров нет. */
export async function enableFirewall(): Promise<FixReply> {
  try {
    return parseFix(await invoke<unknown>("enable_firewall"));
  } catch {
    return "unknown";
  }
}

export type LogLoad =
  | { kind: "loading" }
  | { kind: "log"; log: ActionRecord[] }
  | { kind: "unavailable" }
  | { kind: "foreign" };

const TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$/;

function isRecord(r: unknown): r is ActionRecord {
  if (typeof r !== "object" || r === null) return false;
  const x = r as Record<string, unknown>;
  return (
    Object.keys(x).length === 4 &&
    typeof x.action_id === "string" &&
    Object.hasOwn(ACTION_NAME, x.action_id) &&
    typeof x.target === "string" &&
    Object.hasOwn(TARGET_TEXT, x.target) &&
    typeof x.outcome === "string" &&
    Object.hasOwn(OUTCOME_SHORT, x.outcome) &&
    typeof x.at === "string" &&
    x.at.length <= 40 &&
    TIME.test(x.at)
  );
}

/** Ответ ядра на `action_log`. Хоть одна запись не по форме — весь ответ не принят (частично не показываем). */
export function parseLog(raw: unknown): LogLoad {
  const x = raw as { state?: unknown; log?: unknown } | null;
  if (x?.state === "foreign") return { kind: "foreign" };
  if (x?.state === "log" && Array.isArray(x.log) && x.log.length <= 20 && x.log.every(isRecord))
    return { kind: "log", log: x.log };
  return { kind: "unavailable" };
}

export async function actionLog(): Promise<LogLoad> {
  try {
    return parseLog(await invoke<unknown>("action_log"));
  } catch {
    return { kind: "unavailable" };
  }
}

export type HistoryLoad =
  | { kind: "loading" }
  | { kind: "history"; history: History }
  | { kind: "unavailable" }
  | { kind: "foreign" };

/** Ответ уже проверен в Rust по схеме; здесь — защита формы, чтобы экран не упал. Не по форме — не принят целиком. */
export function parseHistory(raw: unknown): HistoryLoad {
  const x = raw as { state?: unknown; history?: unknown } | null;
  if (x?.state === "foreign") return { kind: "foreign" };
  const h = x?.history;
  if (
    x?.state === "history" &&
    isObj(h) &&
    typeof h.truncated === "boolean" &&
    Array.isArray(h.unread) &&
    h.unread.every((t) => typeof t === "string") &&
    (h.earliest_report_at === undefined || typeof h.earliest_report_at === "string") &&
    (h.clock_changed === undefined || typeof h.clock_changed === "boolean") &&
    Array.isArray(h.items) &&
    h.items.every(
      (i) => isObj(i) && isObj(i.finding) && typeof i.first_seen === "string" && typeof i.last_seen === "string",
    )
  )
    return { kind: "history", history: h as unknown as History };
  return { kind: "unavailable" };
}

export async function history(): Promise<HistoryLoad> {
  try {
    return parseHistory(await invoke<unknown>("history"));
  } catch {
    return { kind: "unavailable" };
  }
}

/** Удалить историю: после подтверждения в UI Windows спрашивает разрешение (UAC). Параметров нет. */
export async function clearHistory(): Promise<FixReply> {
  try {
    return parseFix(await invoke<unknown>("clear_history"));
  } catch {
    return "unknown";
  }
}

/** Согласие на загрузку данных об уязвимостях; `null` — служба недоступна, состояние неизвестно. */
export async function threatData(): Promise<boolean | null> {
  try {
    const state = (await invoke<{ state?: unknown } | null>("threat_data"))?.state;
    return state === "on" ? true : state === "off" ? false : null;
  } catch {
    return null;
  }
}

/** Дать или отозвать согласие: Windows спрашивает разрешение (UAC). Параметров у команд нет. */
export async function setThreatData(on: boolean): Promise<FixReply> {
  try {
    return parseFix(await invoke<unknown>(on ? "threat_data_on" : "threat_data_off"));
  } catch {
    return "unknown";
  }
}

/**
 * Один обмен со службой: ответ на `action` и, если нужно, ровно один повторный `latest_report` (без цикла:
 * служба могла успеть закончить или начать проверку). `apply` вызывается только пока экран жив.
 */
export async function exchange(
  ask: () => Promise<Reply | null>,
  action: Action,
  apply: (f: (prev: Screen) => Screen) => void,
  again: () => Promise<Reply | null> = latestReport,
) {
  const reply = await ask();
  apply((prev) => step(prev, reply, action));
  if (needsRefresh(reply)) {
    const next = await again();
    apply((prev) => step(prev, next, "refresh"));
  }
}

/** Итог `forget_device` (T-0044): учётные данные облака удалены, их не было, не удалось; служба недоступна или канал чужой. */
export type ForgetReply = "forgotten" | "none" | "failed" | "unavailable" | "foreign";
const FORGET: readonly ForgetReply[] = ["forgotten", "none", "failed", "unavailable", "foreign"];

export function parseForget(raw: unknown): ForgetReply {
  const s = (raw as { state?: unknown } | null)?.state;
  return FORGET.find((c) => c === s) ?? "unavailable";
}

export async function forgetDevice(): Promise<ForgetReply> {
  try {
    return parseForget(await invoke<unknown>("forget_device"));
  } catch {
    return "unavailable";
  }
}

/** Итог `export_data` (T-0044): файл сохранён (сколько отчётов, файлов истории, неразобранных) или код отказа. */
export type ExportReply =
  | { state: "saved"; reports: number; files: number; unreadable: number }
  | { state: "cancelled" | "unavailable" | "foreign" | "failed" };
const EXPORT_FAIL = ["cancelled", "unavailable", "foreign", "failed"] as const;
const count = (v: unknown): v is number => Number.isInteger(v) && (v as number) >= 0 && (v as number) <= 5000;

export function parseExport(raw: unknown): ExportReply {
  const x = raw as { state?: unknown; reports?: unknown; files?: unknown; unreadable?: unknown } | null;
  if (x?.state === "saved" && count(x.reports) && count(x.files) && count(x.unreadable))
    return { state: "saved", reports: x.reports, files: x.files, unreadable: x.unreadable };
  return { state: EXPORT_FAIL.find((c) => c === x?.state) ?? "failed" };
}

/** Без аргументов: путь файла выбирает пользователь в окне ядра, настройки уведомлений ядро берёт у себя. */
export async function exportData(): Promise<ExportReply> {
  try {
    return parseExport(await invoke<unknown>("export_data"));
  } catch {
    return { state: "failed" };
  }
}

/** Обновления по словам службы: разрешена ли проверка, итог и версия (только при `available`). */
export type Updates = { on: boolean; result: "unconfirmed" | "up_to_date" | "available"; version?: string };

/** Ответ ядра на `update_status`; не по форме или службы нет — `null`: состояние неизвестно. */
export function parseUpdates(raw: unknown): Updates | null {
  const { state, result, version } = (raw ?? {}) as Record<string, unknown>;
  if (state !== "on" && state !== "off") return null;
  if (result !== "unconfirmed" && result !== "up_to_date" && result !== "available") return null;
  const versioned = typeof version === "string" && /^[0-9]{1,5}\.[0-9]{1,5}\.[0-9]{1,5}$/.test(version);
  if (result === "available" ? !versioned : version !== undefined) return null;
  return { on: state === "on", result, ...(versioned && { version }) };
}

export async function updateStatus(): Promise<Updates | null> {
  try {
    return parseUpdates(await invoke<unknown>("update_status"));
  } catch {
    return null;
  }
}

/** Действия с обновлениями: каждое проходит через окно UAC Windows. Параметров у команд нет. */
export async function updateAction(cmd: "update_checks_on" | "update_checks_off" | "update_install"): Promise<FixReply> {
  try {
    return parseFix(await invoke<unknown>(cmd));
  } catch {
    return "unknown";
  }
}
