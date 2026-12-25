// Отметки «это нормально» (T-0038): что пользователь считает обычным для этого компьютера. Хранятся только в
// localStorage окна приложения; служба, оценка и отчёт о них не знают — отметка лишь убирает пункт из списка и
// уведомлений этого пользователя. data-inventory: DI-022
import type { Component, ReportFinding, ScanReport, SecurityEvent } from "../../../packages/shared-types/src/generated";

// COMPONENTS, MARKABLE и unmarkableRule повторены в `markable` (packages/notify/src/lib.rs): менять вместе.
const KEY = "guardian.normal.v1";
const MAX_MARKS = 200;
const COMPONENTS: readonly string[] = [
  "defender",
  "firewall",
  "smartscreen",
  "windows_update",
  "autostart",
  "program",
  "process",
  "network",
] satisfies Component[];
const MARKABLE = ["info", "low", "medium"];
const unmarkableRule = (id: string) => id.startsWith("CHK-") || id.startsWith("FW-");

export type Mark = { key: string; title: string; object?: string };

export const eventOf = (r: ScanReport, f: ReportFinding): SecurityEvent | undefined =>
  f.event_id ? r.events.find((e) => e.event_id === f.event_id) : undefined;

/**
 * Ключ отметки или `null`, если отмечать нельзя: важное (high/critical), непроверенное, угроза, брандмауэр (одна
 * находка `FW-*` значит и «профиль выключен», и «входящие разрешены» — отметка скрыла бы худшее), а также то, про что
 * неизвестно, к чему оно относится. Серьёзность в ключе: ставшее серьёзнее появится снова.
 * Запись автозапуска и программа отмечаются по `event_id`: служба держит его, пока запись новая, а смена команды или
 * повторное появление дают новый — имя и путь (общий интерпретатор) для этого мало.
 * Компонент в ключе нужен, чтобы [`expire`] знал, чей отчёт должен подтвердить, что находка пропала.
 * ponytail: соединение (NET-002) отмечается по метке и пути; подмену файла по тому же пути отметка не заметит —
 * добавить в ключ хеш или подпись, когда они появятся в событии.
 */
export function normalKey(r: ScanReport, f: ReportFinding): string | null {
  if (!MARKABLE.includes(f.severity) || unmarkableRule(f.rule_id)) return null;
  const e = eventOf(r, f);
  if (f.event_id && !e) return null;
  const component = f.component ?? e?.component;
  if (!component) return null;
  if (e?.kind === "check_failed" || e?.kind === "threat_detected") return null;
  const path = e?.subject?.path?.toLowerCase() ?? "";
  // Без пути все такие соединения неразличимы: одна отметка скрыла бы любую программу.
  if (e?.kind === "unusual_connection" && !path) return null;
  const once = e?.kind === "autostart_added" || e?.kind === "program_installed" ? e.event_id : "";
  return JSON.stringify([component, f.rule_id, f.severity, e?.subject?.name ?? "", path, once]);
}

/** Отмечена ли находка. Неотмечаемая (`null`) не совпадает ни с чем, что бы ни лежало в хранилище. */
export function isMarked(r: ScanReport, f: ReportFinding, normal: ReadonlySet<string>): boolean {
  const key = normalKey(r, f);
  return key !== null && normal.has(key);
}

/** Части ключа, который мог вернуть [`normalKey`], иначе `null`. */
function parseKey(key: string): string[] | null {
  try {
    const p: unknown = JSON.parse(key);
    if (!Array.isArray(p) || p.length !== 6 || !p.every((x) => typeof x === "string")) return null;
    const [component, rule, severity] = p as string[];
    return COMPONENTS.includes(component) && !unmarkableRule(rule) && MARKABLE.includes(severity) ? p : null;
  } catch {
    return null;
  }
}

/**
 * Отметка живёт, пока находка есть: пропала из неурезанного отчёта, где её компонент проверен полностью, — снимается,
 * и повторное ослабление снова видно. Неполная проверка ничего не доказывает — отметка остаётся.
 * ponytail: пропажу и возврат, пока окно закрыто, не заметить — для этого нужна история службы.
 */
export function expire(marks: Mark[], r: ScanReport): Mark[] {
  const present = new Set(r.findings.map((f) => normalKey(r, f)));
  return marks.filter((m) => {
    const component = parseKey(m.key)?.[0] as Component;
    return present.has(m.key) || r.truncated === true || !r.checked_components.includes(component);
  });
}

/** Отметки с учётом нового отчёта; снятые убираются и из хранилища. */
export function syncNormal(r: ScanReport): Mark[] {
  const marks = loadNormal();
  const live = expire(marks, r);
  if (live.length !== marks.length) saveNormal(live);
  return live;
}

export function loadNormal(storage: Pick<Storage, "getItem"> | undefined = globalThis.localStorage): Mark[] {
  try {
    const raw: unknown = JSON.parse(storage?.getItem(KEY) ?? "null");
    if (!Array.isArray(raw)) return [];
    return (raw as (Partial<Mark> | null)[])
      .flatMap((m) =>
        typeof m?.key === "string" && parseKey(m.key) && typeof m.title === "string"
          ? [{ key: m.key, title: m.title, ...(typeof m.object === "string" ? { object: m.object } : {}) }]
          : [],
      )
      .slice(-MAX_MARKS);
  } catch {
    return [];
  }
}

export function saveNormal(marks: Mark[], storage: Pick<Storage, "setItem"> | undefined = globalThis.localStorage) {
  try {
    storage?.setItem(KEY, JSON.stringify(marks.slice(-MAX_MARKS)));
  } catch {
    // Хранилище недоступно: отметки действуют до закрытия окна.
  }
}
