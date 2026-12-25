// История находок (T-0039): фильтры, поиск и группировка в инциденты. Данные — из службы (команда `history`);
// тексты — наши (ru.json), имена из системы — обезличены и выводятся через safeText. data-inventory: DI-011
import type { Component, HistoryItem, ScanReport, Severity } from "../../../packages/shared-types/src/generated";
import { describeItem, type Problem } from "./report";

export type HistoryRow = Problem & {
  component?: Component;
  level: Severity;
  firstSeen: string;
  lastSeen: string;
  /** Пропала после последнего раза, когда её видели. */
  goneAt?: string;
  path?: string;
};

/** Отчёт из одной находки: тексты и ключ отметки строятся теми же функциями, что и на Dashboard. */
export function itemReport(i: HistoryItem): ScanReport {
  return {
    schema_version: "2.0",
    report_id: "00000000-0000-4000-8000-000000000000",
    generated_at: i.last_seen,
    score: 0,
    status: "ok",
    events: i.event ? [i.event] : [],
    checked_components: [],
    incomplete_components: [],
    incomplete_reasons: [],
    findings: [i.finding],
    infection_assessment: "not_assessed",
  };
}

export function toRow(i: HistoryItem, n: number): HistoryRow {
  return {
    ...describeItem(itemReport(i), i.finding, n),
    component: i.finding.component ?? i.event?.component,
    level: i.finding.severity,
    firstSeen: i.first_seen,
    lastSeen: i.last_seen,
    goneAt: i.gone_at !== undefined && i.gone_at >= i.last_seen ? i.gone_at : undefined,
    path: i.event?.subject?.path,
  };
}

export type Filter = {
  text: string;
  component: Component | "";
  level: Severity | "";
  state: "" | "present" | "gone";
  /** Дней назад; 0 — весь срок хранения. */
  days: number;
};
export const NO_FILTER: Filter = { text: "", component: "", level: "", state: "", days: 0 };

export function matches(r: HistoryRow, f: Filter, now = Date.now()): boolean {
  const text = f.text.trim().toLocaleLowerCase();
  return (
    (!f.component || r.component === f.component) &&
    (!f.level || r.level === f.level) &&
    (!f.state || (f.state === "gone") === (r.goneAt !== undefined)) &&
    (!f.days || Date.parse(r.lastSeen) >= now - f.days * 86_400_000) &&
    (!text ||
      [r.title, r.why, r.object, r.label, r.path, r.ruleId].some((s) => s?.toLocaleLowerCase().includes(text)))
  );
}

/** Инциденты — та же связь, что на Dashboard: общий путь объекта; без пути пункт сам по себе. Порядок сохраняется. */
export function incidents(rows: HistoryRow[]): HistoryRow[][] {
  const groups = new Map<string, HistoryRow[]>();
  for (const r of rows) {
    const key = r.path?.toLowerCase() ?? r.key;
    groups.set(key, [...(groups.get(key) ?? []), r]);
  }
  return [...groups.values()];
}
