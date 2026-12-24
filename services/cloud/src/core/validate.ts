// Проверка входа общей схемой. Валидатор собран заранее (scripts/build-validators.mjs), компиляции во время выполнения нет.
import { validateEventBatch, validateSecurityEvent } from "../generated/validators.js";
import type { EventBatch, SecurityEvent } from "../../../../packages/shared-types/src/generated.js";

interface AjvError { instancePath: string; keyword: string }
export type Validator = ((v: unknown) => boolean) & { errors?: AjvError[] | null };

export type Checked<T> = { ok: true; value: T } | { ok: false; path: string; rule: string };

/** Только путь и правило — значения из входа в ответ и журналы не попадают. */
export function schemaCheck<T>(check: Validator, input: unknown): Checked<T> {
  if (check(input)) return { ok: true, value: input as T };
  const e = check.errors?.[0];
  return { ok: false, path: e?.instancePath ?? "", rule: e?.keyword ?? "schema" };
}

export const checkSecurityEvent = (input: unknown) => schemaCheck<SecurityEvent>(validateSecurityEvent as Validator, input);

/**
 * Компоненты, события которых каталог данных разрешает отправлять в облако (docs/data-inventory.json, leaves_device
 * on_consent). process (DI-016) и network (DI-020) — never. Сверка с каталогом — test/events.test.ts.
 */
export const CLOUD_COMPONENTS: ReadonlySet<string> = new Set(["defender", "firewall", "smartscreen", "windows_update", "autostart", "program"]);

/**
 * Пакет: схема, затем то, чего схема не выражает. Нарушение отклоняет весь пакет — облако не «дочищает» за службу.
 * Дубли event_id ищутся в памяти этого запроса, хранилище не читается и не пишется.
 */
export function checkEventBatch(input: unknown): Checked<EventBatch> {
  const r = schemaCheck<EventBatch>(validateEventBatch as Validator, input);
  if (!r.ok) return r;
  const seen = new Set<string>();
  for (const [i, e] of r.value.events.entries()) {
    const bad = (field: string, rule: string) => ({ ok: false as const, path: `/events/${i}/${field}`, rule });
    if (e.anonymized !== true) return bad("anonymized", "anonymized");
    if (!CLOUD_COMPONENTS.has(e.component)) return bad("component", "data_inventory");
    if (seen.has(e.event_id)) return bad("event_id", "duplicate");
    seen.add(e.event_id);
  }
  return r;
}
