// Отметки «это нормально» (T-0038): что пользователь считает обычным для этого компьютера. Хранятся только в
// localStorage окна приложения; служба, оценка и отчёт о них не знают — отметка лишь убирает пункт из списка и
// уведомлений этого пользователя. data-inventory: DI-022
import type { ReportFinding, ScanReport, SecurityEvent } from "../../../packages/shared-types/src/generated";

const KEY = "guardian.normal.v1";
const MAX_MARKS = 200;

export type Mark = { key: string; title: string; object?: string };

export const eventOf = (r: ScanReport, f: ReportFinding): SecurityEvent | undefined =>
  f.event_id ? r.events.find((e) => e.event_id === f.event_id) : undefined;

/**
 * Ключ отметки или `null`, если отмечать нельзя: важное (high/critical), непроверенное, угроза, брандмауэр (одна
 * находка `FW-*` значит и «профиль выключен», и «входящие разрешены» — отметка скрыла бы худшее), а также то, про что
 * неизвестно, к чему оно относится. Серьёзность в ключе: ставшее серьёзнее появится снова.
 * Запись автозапуска и программа отмечаются по `event_id`: служба держит его, пока запись новая, а смена команды или
 * повторное появление дают новый — имя и путь (общий интерпретатор) для этого мало.
 * ponytail: соединение отмечается по метке и пути; подмену файла по тому же пути отметка не заметит (для этого нужен
 * хеш или подпись в событии).
 */
export function normalKey(r: ScanReport, f: ReportFinding): string | null {
  if (f.severity === "high" || f.severity === "critical") return null;
  if (f.rule_id.startsWith("CHK-") || f.rule_id.startsWith("FW-")) return null;
  const e = eventOf(r, f);
  if (f.event_id && !e) return null;
  if (e?.kind === "check_failed" || e?.kind === "threat_detected") return null;
  const path = e?.subject?.path?.toLowerCase() ?? "";
  // Без пути все такие соединения неразличимы: одна отметка скрыла бы любую программу.
  if (e?.kind === "unusual_connection" && !path) return null;
  const once = e?.kind === "autostart_added" || e?.kind === "program_installed" ? e.event_id : "";
  return JSON.stringify([f.rule_id, f.severity, e?.subject?.name ?? "", path, once]);
}

export function loadNormal(storage: Pick<Storage, "getItem"> | undefined = globalThis.localStorage): Mark[] {
  try {
    const raw: unknown = JSON.parse(storage?.getItem(KEY) ?? "null");
    if (!Array.isArray(raw)) return [];
    return (raw as (Partial<Mark> | null)[])
      .flatMap((m) =>
        typeof m?.key === "string" && typeof m.title === "string"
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
