// @vitest-environment jsdom
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { ReportFinding, Severity } from "../../../packages/shared-types/src/generated";
import { report } from "./fixtures";
import { loadNormal, NORMAL_CHANGED, saveNormal } from "./normal";
import { IDLE, Report } from "./pages";
import { buildView } from "./report";
import type { ReportLoad } from "./service";

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
beforeEach(() => localStorage.clear());

const svc = { text: "работает", alarm: false };
// 12 находок вперемешку: порядок экрана — важность, затем баллы, затем порядок в отчёте.
const LEVELS: [Severity, number][] = [
  ["low", 2], ["high", 20], ["info", 0], ["medium", 5], ["high", 30], ["critical", 40],
  ["medium", 5], ["low", 3], ["info", 0], ["high", 20], ["medium", 8], ["critical", 40],
];
const findings: ReportFinding[] = LEVELS.map(([severity, points], i) => ({ rule_id: `R-${i + 1}`, severity, points }));
const many = report({ score: 20, status: "risk", findings });
const EXPECTED = ["R-6", "R-12", "R-5", "R-2", "R-10", "R-11", "R-4", "R-7", "R-8", "R-1", "R-3", "R-9"];
const order = (root: ParentNode) => [...root.querySelectorAll(".problems > li")].map((li) => li.textContent!.match(/\((R-\d+)\)/)![1]);

async function open(load: ReportLoad) {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => root.render(<Report service={svc} load={load} onFix={async () => "cancelled"} />));
  return {
    host,
    close: () => {
      act(() => root.unmount());
      host.remove();
    },
  };
}

describe("экран «Отчёт»", () => {
  it("buildView без ограничения TOP отдаёт все находки; по умолчанию — пять", () => {
    expect(buildView(many).problems).toHaveLength(5);
    expect(buildView(many).more).toBe(7);
    const all = buildView(many, false, false, new Set(), Infinity);
    expect(all.problems.map((p) => p.ruleId)).toEqual(EXPECTED);
    expect(all.more).toBe(0);
  });

  it("при 12 находках показывает все 12 по порядку; фильтр по важности оставляет только нужные", async () => {
    const { host, close } = await open({ kind: "report", report: many });
    expect(order(host)).toEqual(EXPECTED);
    expect(host.textContent).toContain("Отчёт от");
    expect(host.querySelector(".verdict-risk")).not.toBeNull();

    const user = userEvent.setup();
    const btn = (label: RegExp) => [...host.querySelectorAll<HTMLButtonElement>("button[aria-pressed]")].find((b) => label.test(b.textContent!))!;
    await act(() => user.click(btn(/^Высокая/)));
    expect(btn(/^Высокая/).getAttribute("aria-pressed")).toBe("true");
    expect(btn(/^Все/).getAttribute("aria-pressed")).toBe("false");
    expect(order(host)).toEqual(["R-5", "R-2", "R-10"]);

    await act(() => user.click(btn(/^Все/)));
    expect(order(host)).toEqual(EXPECTED);
    close();
  });

  it("кнопка исправления ведёт через то же подтверждение, что на главном", async () => {
    const { host, close } = await open({
      kind: "report",
      report: report({ score: 80, status: "risk", findings: [{ rule_id: "FW-001", severity: "high", points: 20, component: "firewall" }] }),
    });
    const fix = [...host.querySelectorAll("button")].find((b) => b.textContent!.startsWith("Исправить: включить брандмауэр"))!;
    expect(host.querySelector('[aria-label="Подтверждение исправления"]')).toBeNull();
    await act(() => userEvent.setup().click(fix));
    const group = host.querySelector('[aria-label="Подтверждение исправления"]')!;
    expect(group.textContent).toContain("Что изменится:");
    expect(group.textContent).toContain("Не менять");
    close();
  });

  it("«это нормально»: отметка со временем; снятую App по истории (NORMAL_CHANGED) экран обратно не записывает", async () => {
    const { host, close } = await open({
      kind: "report",
      report: report({ score: 95, status: "attention", findings: [{ rule_id: "WU-001", severity: "medium", points: 5, component: "windows_update" }] }),
    });
    const btn = () => [...host.querySelectorAll("button")].find((b) => b.textContent === "Это нормально");
    await act(() => userEvent.setup().click(btn()!));
    expect(order(host)).toEqual([]);
    expect(loadNormal()).toHaveLength(1);
    expect(loadNormal()[0].at).toMatch(/^\d{4}-\d{2}-\d{2}T/);

    // App снимает отметку по истории службы и сообщает экранам.
    await act(async () => {
      saveNormal([]);
      window.dispatchEvent(new Event(NORMAL_CHANGED));
    });
    expect(btn()).toBeDefined();
    expect(loadNormal()).toEqual([]);
    close();
  });

  it("без отчёта — те же тексты, что на главном", () => {
    const view = (load: ReportLoad, scan = IDLE) => renderToStaticMarkup(<Report service={svc} load={load} scan={scan} />);
    expect(view({ kind: "loading" })).toContain("Загрузка отчёта…");
    expect(view({ kind: "none" })).toContain("Проверка ещё не выполнялась");
    expect(view({ kind: "unavailable" })).toContain("Служба недоступна");
    expect(view({ kind: "foreign" })).toContain("связь со службой заблокирована");
    expect(view({ kind: "report", report: many }, { ...IDLE, lastEnd: "canceled" })).toContain("Ниже прежний отчёт от");
  });
});
