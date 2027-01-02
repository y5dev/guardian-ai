import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import type { HistoryItem, SecurityEvent } from "../../../packages/shared-types/src/generated";
import { historyOf } from "./fixtures";
import { incidents, itemReport, matches, NO_FILTER, toRow } from "./history";
import { expireByHistory, loadNormal, normalKey } from "./normal";
import { HistoryPage } from "./pages";
import { parseHistory } from "./service";

const rows = historyOf().items.map(toRow);
const ids = (f: Partial<typeof NO_FILTER>) =>
  rows.filter((r) => matches(r, { ...NO_FILTER, ...f }, Date.parse("2026-12-20T12:00:00Z"))).map((r) => r.ruleId);

describe("поиск и фильтры", () => {
  it("по тексту, компоненту, важности, состоянию и периоду", () => {
    expect(ids({})).toEqual(["FW-001", "DEF-001", "WU-001"]);
    expect(ids({ text: " def-001 " })).toEqual(["DEF-001"]);
    expect(ids({ component: "firewall" })).toEqual(["FW-001"]);
    expect(ids({ level: "medium" })).toEqual(["WU-001"]);
    expect(ids({ state: "gone" })).toEqual(["DEF-001"]);
    expect(ids({ state: "present" })).toEqual(["FW-001", "WU-001"]);
    expect(ids({ days: 1 })).toEqual(["FW-001", "WU-001"]);
  });

  it("находки с одним путём объекта — один инцидент", () => {
    const [a, b, c] = rows;
    const got = incidents([{ ...a, path: "C:\\X.exe" }, b, { ...c, path: "c:\\x.exe" }]);
    expect(got.map((g) => g.map((r) => r.ruleId))).toEqual([["FW-001", "WU-001"], ["DEF-001"]]);
  });
});

const event: SecurityEvent = {
  schema_version: "2.0",
  event_id: "11111111-1111-4111-8111-111111111111",
  occurred_at: "2026-12-20T10:00:00Z",
  kind: "autostart_added",
  component: "autostart",
  severity: "medium",
  subject: { name: "updater", path: "D:\\x.exe" },
  anonymized: true,
};
const item: HistoryItem = {
  finding: { rule_id: "AUT-002", severity: "medium", component: "autostart", event_id: event.event_id, points: 5 },
  event,
  first_seen: "2026-12-10T10:00:00Z",
  last_seen: "2026-12-20T10:00:00Z",
  gone_at: "2026-12-15T10:00:00Z",
};

describe("отметки «это нормально» по истории", () => {
  const keyOf = (i: HistoryItem) => normalKey(itemReport(i), i.finding);
  const key = keyOf(item)!;
  const left = (at?: string) => expireByHistory([{ key, title: "t", at }], [item], keyOf).length;

  it("пропадала после отметки — снимается, даже если вернулась", () => {
    expect(left("2026-12-12T00:00:00.000Z")).toBe(0);
    expect(left("2026-12-16T00:00:00.000Z")).toBe(1);
    expect(left(undefined)).toBe(1);
  });

  it("время отметки переживает хранилище", () => {
    const stored = JSON.stringify([{ key, title: "t", at: "2026-12-12T00:00:00.000Z" }]);
    expect(loadNormal({ getItem: () => stored })[0].at).toBe("2026-12-12T00:00:00.000Z");
  });
});

describe("угроза Defender", () => {
  const threat = (state: "active" | "resolved", rule: string, level: "high" | "info", subject = true): HistoryItem => ({
    ...item,
    finding: { rule_id: rule, severity: level, component: "defender", event_id: event.event_id, points: 0 },
    event: {
      ...event,
      kind: "threat_detected",
      component: "defender",
      severity: "high",
      subject: subject ? { name: "Trojan:Win32/Test", path: "D:\\x.exe" } : undefined,
      threat: { state, category: "trojan" },
    },
  });

  it("видны состояние, категория и уровень — и у устранённой, и у угрозы без владельца", () => {
    const open = toRow(threat("active", "THR-001", "high"), 0);
    expect(open).toMatchObject({ level: "high", label: "троян, уровень угрозы: высокая", object: "Trojan:Win32/Test", normalKey: null });
    expect(open.title).toContain("не подтвердил, что она устранена");
    const done = toRow(threat("resolved", "THR-003", "info"), 0);
    expect(done).toMatchObject({ level: "info", label: "троян, уровень угрозы: высокая" });
    expect(toRow(threat("active", "THR-001", "high", false), 0)).toMatchObject({ object: undefined, path: undefined, label: open.label });
  });
});

describe("экран истории", () => {
  it("непрочитанный файл показан, а не пропадает", () => {
    const h = renderToStaticMarkup(<HistoryPage load={{ kind: "history", history: historyOf() }} />);
    expect(h).toContain("не прочитан");
    expect(h).toContain("2026-12-01T06:00:00Z");
    expect(h).toContain("Удалить историю…");
  });

  it("о данных другой учётной записи сказано, только когда они скрыты", () => {
    const page = (other?: true) =>
      renderToStaticMarkup(
        <HistoryPage load={{ kind: "history", history: { ...historyOf(), other_account_data: other } }} />,
      );
    expect(page(true)).toContain("относится к другой учётной записи");
    expect(page()).not.toContain("другой учётной записи");
  });

  it("ответ не по форме не принимается", () => {
    const history = historyOf();
    expect(parseHistory({ state: "history", history }).kind).toBe("history");
    expect(parseHistory({ state: "foreign" }).kind).toBe("foreign");
    for (const bad of [null, { state: "history" }, { state: "history", history: { ...history, items: [{}] } }])
      expect(parseHistory(bad).kind).toBe("unavailable");
  });
});
