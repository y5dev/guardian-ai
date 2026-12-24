// Проверка входа общей схемой. Валидатор собран заранее (scripts/build-validators.mjs), компиляции во время выполнения нет.
import { validateSecurityEvent } from "../generated/validators.js";
import type { SecurityEvent } from "../../../../packages/shared-types/src/generated.js";

interface AjvError { instancePath: string; keyword: string }
const check = validateSecurityEvent as ((v: unknown) => boolean) & { errors?: AjvError[] | null };

export type Checked = { ok: true; value: SecurityEvent } | { ok: false; path: string; rule: string };

/** Только путь и правило — значения из входа в ответ и журналы не попадают. */
export function checkSecurityEvent(input: unknown): Checked {
  if (check(input)) return { ok: true, value: input as SecurityEvent };
  const e = check.errors?.[0];
  return { ok: false, path: e?.instancePath ?? "", rule: e?.keyword ?? "schema" };
}
