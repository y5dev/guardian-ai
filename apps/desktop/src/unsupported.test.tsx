import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { ScanReport } from "../../../packages/shared-types/src/generated";
import { report } from "./fixtures";
import { Dashboard } from "./pages";
import { buildView } from "./report";

const event = (n: number, component: "firewall" | "windows_update", name: string) => ({
  schema_version: "2.0" as const,
  event_id: `11111111-1111-4111-8111-00000000000${n}`,
  occurred_at: "2026-12-25T10:00:00Z",
  kind: "protection_state_changed" as const,
  component,
  severity: "high" as const,
  subject: { name },
  anonymized: true as const,
});
const firewall = { rule_id: "FW-001", severity: "high" as const, points: 20, event_id: event(1, "firewall", "Public").event_id };
const old = (o: Partial<ScanReport> = {}) =>
  report({
    score: 60,
    status: "risk",
    events: [event(1, "firewall", "Public"), event(2, "windows_update", "os_unsupported")],
    findings: [firewall],
    ...o,
  });
const dash = (r: ScanReport) =>
  renderToStaticMarkup(<Dashboard service={{ text: "работает", alarm: false }} load={{ kind: "report", report: r }} />);

describe("неподдерживаемая Windows — режим диагностики", () => {
  it("предупреждение есть, исправлений нет", () => {
    const h = dash(old());
    expect(h).toContain("режиме диагностики");
    expect(h).not.toContain("ESU");
    expect(h).not.toContain("Исправить:");
    expect(buildView(old()).problems[0].fix).toBeUndefined();
  });

  it("достаточно одной находки WU-004 (событие выпало из урезанного отчёта)", () => {
    const r = old({
      events: [event(1, "firewall", "Public")],
      findings: [firewall, { rule_id: "WU-004", severity: "high", points: 20 }],
    });
    expect(dash(r)).toContain("режиме диагностики");
    expect(dash(r)).not.toContain("Исправить:");
  });

  it("чужое имя «os_unsupported» (программа, автозагрузка) режим не включает", () => {
    const fake = { ...event(2, "windows_update", "os_unsupported"), component: "program" as const };
    const r = old({ events: [event(1, "firewall", "Public"), fake] });
    expect(dash(r)).not.toContain("режиме диагностики");
    expect(dash(r)).toContain("Исправить:");
  });

  it("ESU подтверждены или не определились — не режим диагностики", () => {
    for (const name of [
      "os_esu_2027",
      "os_esu_2028",
      "os_esu_ltsc_2028",
      "os_esu_ltsc_2029",
      "os_esu_ltsb_2027",
      "os_esu_ltsb_2028",
      "os_esu_ltsb_2029",
      "os_esu_ltsc_2030",
      "os_esu_unknown",
    ]) {
      const h = dash(old({ events: [event(1, "firewall", "Public"), event(2, "windows_update", name)] }));
      expect(h).not.toContain("режиме диагностики");
      expect(h).toContain("Исправить:");
    }
  });

  it("на поддерживаемой Windows — без предупреждения, исправление на месте", () => {
    const h = dash(old({ events: [event(1, "firewall", "Public")] }));
    expect(h).not.toContain("режиме диагностики");
    expect(h).toContain("Исправить:");
  });
});
