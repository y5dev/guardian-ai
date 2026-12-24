import { invoke } from "@tauri-apps/api/core";
import type { ScanReport } from "../../../packages/shared-types/src/generated";

// Локальные уведомления о значимых изменениях (T-0035). Источник — отчёты службы, которые десктоп уже получает;
// новых запросов к службе нет. Уведомление — по СМЕНЕ состояния между отчётами, а не по каждому отчёту.
// В уведомлении только категория и «откройте Guardian»: имена файлов, пути и программы из отчёта — недоверенные и
// личные — туда не попадают. Тексты задаёт ядро (src-tauri/src/notify.rs) по коду категории; UI присылает только код.

export const CATEGORIES = ["defender", "firewall", "windows_update", "autostart"] as const;
export type Category = (typeof CATEGORIES)[number];

export const CATEGORY_LABEL: Record<Category, string> = {
  defender: "Защита Defender выключена",
  firewall: "Брандмауэр выключен или ослаблен",
  windows_update: "Автоматические обновления Windows выключены",
  autostart: "Появилась новая запись в автозагрузке",
};

type Protection = Exclude<Category, "autostart">;
type Known = "ok" | "off";

/** Находки, означающие «выключено»; компонент не проверен — состояние неизвестно, а не «в порядке». */
const OFF_RULES: Record<Protection, { component: "defender" | "firewall" | "windows_update"; rules: string[] }> = {
  defender: { component: "defender", rules: ["DEF-001"] },
  firewall: { component: "firewall", rules: ["FW-001", "FW-002"] },
  windows_update: { component: "windows_update", rules: ["WU-001"] },
};

const MAX_SEEN = 500;

/** Что помним между отчётами. Только в памяти: после перезапуска первый отчёт — снова точка отсчёта. */
export type Memory = { known: Partial<Record<Protection, Known>>; seen: string[] };

function known(r: ScanReport, p: Protection): Known | undefined {
  const { component, rules } = OFF_RULES[p];
  if (!r.checked_components.includes(component)) return undefined;
  return r.findings.some((f) => rules.includes(f.rule_id)) ? "off" : "ok";
}

/**
 * Учесть новый отчёт. Возвращает новую память и категории, о которых надо сказать.
 * - Первый отчёт (`mem === null`) — только точка отсчёта, без уведомлений.
 * - «Выключено» сообщаем при переходе в него из «в порядке» или из «неизвестно»; повтор того же состояния — нет.
 * - «Неизвестно» не меняет запомненное: «выключено → не удалось проверить → выключено» не повторяется,
 *   а «не удалось проверить» никогда не читается как «снова включено».
 * - Память обновляется и для отключённых пользователем категорий: включив категорию позже, он не получит старое.
 */
export function observe(mem: Memory | null, r: ScanReport, enabled: Record<Category, boolean>): { mem: Memory; fire: Category[] } {
  const next: Memory = { known: { ...mem?.known }, seen: mem ? [...mem.seen] : [] };
  const fire: Category[] = [];
  for (const p of Object.keys(OFF_RULES) as Protection[]) {
    const now = known(r, p);
    if (!now) continue;
    if (mem && now === "off" && mem.known[p] !== "off" && enabled[p]) fire.push(p);
    next.known[p] = now;
  }
  const fresh = r.events.filter((e) => e.kind === "autostart_added" && !next.seen.includes(e.event_id));
  next.seen = [...next.seen, ...fresh.map((e) => e.event_id)].slice(-MAX_SEEN);
  if (mem && fresh.length > 0 && enabled.autostart) fire.push("autostart");
  return { mem: next, fire };
}

/**
 * Ядро не показало уведомление (предел частоты, запрет системы): «сказано» не считается. Откатываем только то, что
 * внесён именно этим отчётом `r`; `prev` — память до `observe` для него.
 * - autostart: забываем только event_id, новые в этом отчёте (старые уже были сказаны раньше).
 * - защита: забываем состояние, только если оно всё ещё равно значению из этого отчёта; если позже пришёл другой
 *   отчёт и поменял его (в том числе показанное уведомление), отказ по старому отчёту его не стирает.
 */
export function retract(mem: Memory, c: Category, r: ScanReport, prev: Memory | null): Memory {
  if (c === "autostart") {
    const old = new Set(prev?.seen);
    const ids = new Set(r.events.filter((e) => e.kind === "autostart_added" && !old.has(e.event_id)).map((e) => e.event_id));
    return { known: mem.known, seen: mem.seen.filter((id) => !ids.has(id)) };
  }
  if (mem.known[c] !== known(r, c)) return mem;
  const next = { ...mem.known };
  delete next[c];
  return { known: next, seen: mem.seen };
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

/** Просьба ядру показать уведомление категории. Вне Tauri или при запрете системы — тихо ничего. */
export async function notify(c: Category): Promise<boolean> {
  try {
    return await invoke<boolean>("notify_change", { category: c });
  } catch {
    return false;
  }
}
