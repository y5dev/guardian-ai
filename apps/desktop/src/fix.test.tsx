import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ScanReport } from "../../../packages/shared-types/src/generated";
import { ActionLog, Dashboard, Fix } from "./pages";
import { buildView, FIX_RESULT } from "./report";
import { parseFix, parseLog } from "./service";

const svc = { text: "работает", alarm: false };
const EV = "11111111-1111-4111-8111-000000000001";
const report = (rule: string): ScanReport => ({
  schema_version: "2.0",
  report_id: "22222222-2222-4222-8222-222222222222",
  generated_at: "2026-12-24T10:00:00Z",
  score: 80,
  status: "risk",
  events: [
    {
      schema_version: "2.0",
      event_id: EV,
      occurred_at: "2026-12-24T10:00:00Z",
      kind: "protection_state_changed",
      component: "firewall",
      severity: "high",
      subject: { name: "Public" },
      anonymized: true,
    },
  ],
  checked_components: ["firewall"],
  incomplete_components: [],
  incomplete_reasons: [],
  findings: [{ rule_id: rule, severity: "high", component: "firewall", event_id: EV, points: 20 }],
  infection_assessment: "not_assessed",
});
const dash = (r: ScanReport) => renderToStaticMarkup(<Dashboard service={svc} load={{ kind: "report", report: r }} />);

describe("исправление из закрытого перечня — только с подтверждением", () => {
  it("кнопка — только у находки, для правила которой движок рекомендует действие", () => {
    expect(buildView(report("FW-001")).problems[0].fix).toBe("enable_firewall");
    expect(dash(report("FW-001"))).toContain("Исправить: включить брандмауэр");
    expect(buildView(report("FW-002")).problems[0].fix).toBeUndefined();
    expect(dash(report("FW-002"))).not.toContain("Исправить:");
    // Без подтверждения ничего не выполняется: на экране только кнопка, итога нет.
    expect(dash(report("FW-001"))).not.toContain("Готово");
  });

  it("экран подтверждения говорит, что изменится и как вернуть, и даёт отказаться", () => {
    const h = renderToStaticMarkup(<Fix fix="enable_firewall" initial="confirm" />);
    expect(h).toContain("Что изменится:");
    expect(h).toContain("Как вернуть:");
    expect(h).toContain("Подтверждаю: включить");
    expect(h).toContain("Не менять");
    expect(h).not.toContain("Готово");
  });

  it("итог: неизвестный результат — не «готово», отказы честно говорят, что ничего не изменено", () => {
    expect(renderToStaticMarkup(<Fix fix="enable_firewall" initial="done" />)).toContain("Готово");
    expect(FIX_RESULT.unavailable).toContain("неизвестно");
    expect(FIX_RESULT.unavailable).not.toContain("Готово");
    for (const k of ["no_permission", "failed", "not_applicable", "not_supported"] as const)
      expect(FIX_RESULT[k]).toContain("Ничего не изменено");
  });

  it("ответ ядра: только известный код без лишних полей, иначе «неизвестно»", () => {
    expect(parseFix({ state: "done" })).toBe("done");
    expect(parseFix({ state: "foreign" })).toBe("foreign");
    for (const c of [null, undefined, "done", { state: "DONE" }, { state: "done", extra: 1 }, { state: "__proto__" }, {}])
      expect(parseFix(c)).toBe("unavailable");
  });
});

describe("журнал действий", () => {
  const rec = { action_id: "enable_firewall", target: "firewall_public", at: "2026-12-24T10:00:00Z", outcome: "done" };

  it("разбор: записи только из перечней схемы; лишнее поле или чужой код — ответ не принят целиком", () => {
    expect(parseLog({ state: "log", log: [rec] })).toEqual({ kind: "log", log: [rec] });
    expect(parseLog({ state: "foreign" })).toEqual({ kind: "foreign" });
    for (const bad of [
      { ...rec, path: "C:\\Users\\x" },
      { ...rec, target: "C:\\Windows" },
      { ...rec, outcome: "hacked" },
      { ...rec, at: "вчера" },
    ])
      expect(parseLog({ state: "log", log: [rec, bad] })).toEqual({ kind: "unavailable" });
    expect(parseLog({ state: "log", log: Array(21).fill(rec) })).toEqual({ kind: "unavailable" });
    expect(parseLog(null)).toEqual({ kind: "unavailable" });
  });

  it("показывает записи нашими словами; пустой журнал и недоступная служба — разные сообщения", () => {
    const h = renderToStaticMarkup(<ActionLog load={{ kind: "log", log: [rec] as never }} />);
    expect(h).toContain("включить брандмауэр (публичный профиль): выполнено, результат проверен");
    expect(renderToStaticMarkup(<ActionLog load={{ kind: "log", log: [] }} />)).toContain("Изменений не было");
    expect(renderToStaticMarkup(<ActionLog load={{ kind: "unavailable" }} />)).toContain("не удалось");
  });
});
