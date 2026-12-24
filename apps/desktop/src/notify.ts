import { invoke } from "@tauri-apps/api/core";
import { isMarked } from "./normal";
import type { ScanReport } from "../../../packages/shared-types/src/generated";

// Локальные уведомления о значимых изменениях (T-0035). Источник — отчёты службы, которые десктоп уже получает;
// новых запросов к службе нет. Уведомление — по СМЕНЕ состояния между отчётами, а не по каждому отчёту.
// В уведомлении только категория и «откройте Guardian»: имена файлов, пути и программы из отчёта — недоверенные и
// личные — туда не попадают. Тексты задаёт ядро (src-tauri/src/notify.rs) по коду категории; UI присылает только код.

export const CATEGORIES = ["defender", "firewall", "windows_update", "autostart"] as const;
export type Category = (typeof CATEGORIES)[number];
/** Коды уведомлений. `third_party_av` (T-0110) своей настройки не имеет: это про Defender, выключается вместе с ним. */
export type Notice = Category | "third_party_av";

export const CATEGORY_LABEL: Record<Category, string> = {
  defender: "Защита Defender выключена",
  firewall: "Брандмауэр выключен или ослаблен",
  windows_update: "Автоматические обновления Windows выключены",
  autostart: "Появилась новая запись в автозагрузке",
};

type Protection = Exclude<Category, "autostart">;
/** `partial` — только Defender: защиту перехватил сторонний антивирус, подтверждённый лишь частично (DEF-007). */
type Known = "ok" | "off" | "partial";

/** Находки, означающие «выключено»; компонент не проверен — состояние неизвестно, а не «в порядке». */
const OFF_RULES: Record<Protection, { component: "defender" | "firewall" | "windows_update"; rules: string[] }> = {
  defender: { component: "defender", rules: ["DEF-001"] },
  firewall: { component: "firewall", rules: ["FW-001", "FW-002"] },
  windows_update: { component: "windows_update", rules: ["WU-001"] },
};

const MAX_SEEN = 500;

/**
 * Что помним между отчётами. Только в памяти: после перезапуска первый отчёт — снова точка отсчёта. Исключение — `seen`:
 * оно переживает перезапуск ([`loadSeen`]), потому что служба держит запись новой, пока приложению о ней не отдан отчёт.
 */
export type Memory = {
  known: Partial<Record<Protection, Known>>;
  seen: string[];
  /** Какой отчёт (`report_id`) записал состояние защиты или event_id автозапуска — для отката по источнику. */
  src: Record<string, string>;
};

function known(r: ScanReport, p: Protection): Known | undefined {
  const { component, rules } = OFF_RULES[p];
  if (!r.checked_components.includes(component)) return undefined;
  if (r.findings.some((f) => rules.includes(f.rule_id))) return "off";
  return p === "defender" && r.findings.some((f) => f.rule_id === "DEF-007") ? "partial" : "ok";
}

/**
 * Учесть новый отчёт. Возвращает новую память и категории, о которых надо сказать.
 * - Первый отчёт (`mem === null`) — точка отсчёта: о защите не уведомляем. О новых записях автозагрузки — да, если
 *   передан список уже сказанных `told` (T-0149).
 * - «Выключено» сообщаем при переходе в него из «в порядке» или из «неизвестно»; повтор того же состояния — нет.
 * - Частично подтверждённый сторонний антивирус — при переходе в него из «в порядке» или «неизвестно»; после
 *   «выключено» (уже сказали) — нет.
 * - «Неизвестно» не меняет запомненное: «выключено → не удалось проверить → выключено» не повторяется,
 *   а «не удалось проверить» никогда не читается как «снова включено».
 * - Память обновляется и для отключённых пользователем категорий: включив категорию позже, он не получит старое.
 * - Отмеченная «это нормально» (`normal`) запись автозагрузки не объявляется; выключение защиты отметки не глушат.
 */
export function observe(
  mem: Memory | null,
  r: ScanReport,
  enabled: Record<Category, boolean>,
  normal: ReadonlySet<string> = new Set(),
  told?: string[],
): { mem: Memory; fire: Notice[] } {
  const next: Memory = { known: { ...mem?.known }, seen: [...(mem?.seen ?? told ?? [])], src: { ...mem?.src } };
  const fire: Notice[] = [];
  for (const p of Object.keys(OFF_RULES) as Protection[]) {
    const now = known(r, p);
    if (!now) continue;
    if (mem && now === "off" && mem.known[p] !== "off" && enabled[p]) fire.push(p);
    if (mem && now === "partial" && (mem.known[p] ?? "ok") === "ok" && enabled[p]) fire.push("third_party_av");
    if (next.known[p] !== now) next.src[p] = r.report_id; // источник — отчёт, сменивший значение
    next.known[p] = now;
  }
  const fresh = r.events.filter((e) => e.kind === "autostart_added" && !next.seen.includes(e.event_id));
  for (const e of fresh) next.src[e.event_id] = r.report_id;
  next.seen = [...next.seen, ...fresh.map((e) => e.event_id)].slice(-MAX_SEEN);
  for (const k of Object.keys(next.src)) if (!(k in OFF_RULES) && !next.seen.includes(k)) delete next.src[k];
  const unmarked = fresh.some((e) => {
    const own = r.findings.filter((f) => f.event_id === e.event_id);
    return own.length === 0 || !own.every((f) => isMarked(r, f, normal));
  });
  if ((mem || told) && unmarked && enabled.autostart) fire.push("autostart");
  return { mem: next, fire };
}

/**
 * Ядро не показало уведомление (предел частоты, запрет системы): «сказано» не считается. Откатываем только записи,
 * внесённые именно отчётом `r` (по `report_id`), а не по совпадению значений: если позже другой отчёт записал своё
 * (в том числе показанное уведомление), отказ по старому отчёту его не стирает.
 */
export function retract(mem: Memory, c: Notice, r: ScanReport): Memory {
  const src = { ...mem.src };
  if (c === "autostart") {
    const ids = new Set(r.events.filter((e) => e.kind === "autostart_added" && src[e.event_id] === r.report_id).map((e) => e.event_id));
    ids.forEach((id) => delete src[id]);
    return { known: mem.known, seen: mem.seen.filter((id) => !ids.has(id)), src };
  }
  const p = c === "third_party_av" ? "defender" : c;
  if (src[p] !== r.report_id) return mem;
  const known = { ...mem.known };
  delete known[p];
  delete src[p];
  return { known, seen: mem.seen, src };
}

// Настройки: только на этом компьютере (localStorage окна приложения), без облака и без службы.
const KEY = "guardian.notify.v1";
export type NotifySettings = Record<Category, boolean>;
const DEFAULTS: NotifySettings = { defender: true, firewall: true, windows_update: true, autostart: true };

export function loadSettings(storage: Pick<Storage, "getItem"> | undefined = globalThis.localStorage): NotifySettings {
  try {
    const raw: unknown = JSON.parse(storage?.getItem(KEY) ?? "null");
    const o = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
    return Object.fromEntries(CATEGORIES.map((c) => [c, o[c] === false ? false : true])) as NotifySettings;
  } catch {
    return { ...DEFAULTS };
  }
}

export function saveSettings(s: NotifySettings, storage: Pick<Storage, "setItem"> | undefined = globalThis.localStorage) {
  try {
    storage?.setItem(KEY, JSON.stringify(s));
  } catch {
    // Хранилище недоступно: настройка действует до закрытия окна, ничего не ломаем.
  }
}

// О каких записях уже сказано: только случайные event_id из отчётов, тоже на этом компьютере.
const SEEN_KEY = "guardian.notified.v1";

export function loadSeen(storage: Pick<Storage, "getItem"> | undefined = globalThis.localStorage): string[] {
  try {
    const raw: unknown = JSON.parse(storage?.getItem(SEEN_KEY) ?? "null");
    return Array.isArray(raw) ? raw.filter((x): x is string => typeof x === "string").slice(-MAX_SEEN) : [];
  } catch {
    return [];
  }
}

export function saveSeen(seen: string[], storage: Pick<Storage, "setItem"> | undefined = globalThis.localStorage) {
  try {
    storage?.setItem(SEEN_KEY, JSON.stringify(seen));
  } catch {
    // Хранилище недоступно: после перезапуска уведомление может повториться.
  }
}

/** Просьба ядру показать уведомление категории. Вне Tauri или при запрете системы — тихо ничего. */
export async function notify(c: Notice): Promise<boolean> {
  try {
    return await invoke<boolean>("notify_change", { category: c });
  } catch {
    return false;
  }
}
