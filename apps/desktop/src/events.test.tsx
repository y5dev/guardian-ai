// @vitest-environment jsdom
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { report } from "./fixtures";
import { Dashboard } from "./pages";
import { formatReportTime } from "./report";
import type { LogLoad } from "./service";

const svc = { text: "работает", alarm: false };
const rec = (day: number, outcome = "done") => ({
  action_id: "enable_firewall",
  target: "firewall_public",
  at: `2026-12-${String(day).padStart(2, "0")}T10:15:00Z`,
  outcome,
});
// Служба отдаёт журнал от старых записей к новым.
const LOG = { kind: "log", log: [1, 2, 3, 4, 5, 6].map((d) => rec(d)) } as LogLoad;
const card = (h: string) => h.slice(h.indexOf('id="events-h"'), h.indexOf('id="comp-h"') > 0 ? h.indexOf('id="comp-h"') : undefined);
const html = (log: LogLoad, load = { kind: "report", report: report() } as const) =>
  card(renderToStaticMarkup(<Dashboard service={svc} load={load} log={log} />));

describe("Последние события (T-0133)", () => {
  it("первая строка — последняя проверка: вердикт и время отчёта", () => {
    const h = html(LOG);
    expect(h).toContain("Проверка компьютера");
    expect(h).toContain("Среди проверенного проблем не найдено.");
    expect(h).toContain(`<time dateTime="2026-12-20T10:05:00Z">${formatReportTime("2026-12-20T10:05:00Z")}</time>`);
  });

  it("не больше 4 записей журнала, самые новые первыми; время — formatReportTime", () => {
    const h = html(LOG);
    const times = [...h.matchAll(/<time dateTime="([^"]+)">([^<]+)<\/time>/g)].slice(1);
    expect(times.map((m) => m[1])).toEqual([6, 5, 4, 3].map((d) => rec(d).at));
    for (const m of times) expect(m[2]).toBe(formatReportTime(m[1]));
    expect(h.match(/включить брандмауэр<span class="row-note">публичный профиль: выполнено, результат проверен/g)).toHaveLength(4);
  });

  it("пустой журнал, служба недоступна, чужой канал, загрузка — тексты экрана журнала", () => {
    expect(html({ kind: "log", log: [] })).toContain("Изменений не было.");
    expect(html({ kind: "unavailable" })).toContain("Служба недоступна — журнал получить не удалось.");
    expect(html({ kind: "foreign" })).toContain(
      "Связь со службой заблокирована (см. тревогу на главной) — журнал получить не удалось.",
    );
    expect(html({ kind: "loading" })).toContain("Загрузка журнала…");
  });

  it("без отчёта карточка есть, проверка — не «в порядке»", () => {
    const h = card(renderToStaticMarkup(<Dashboard service={svc} load={{ kind: "none" }} log={LOG} />));
    expect(h).toContain("ещё не выполнялась");
    expect(h).not.toContain("проблем не найдено");
    expect(card(renderToStaticMarkup(<Dashboard service={svc} load={{ kind: "unavailable" }} log={LOG} />))).toContain(
      "результат неизвестен",
    );
  });
});

describe("Последние события: запросы журнала", () => {
  let root: Root;
  beforeAll(() => {
    Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  });
  afterEach(() => {
    act(() => root.unmount());
    document.body.replaceChildren();
    clearMocks();
  });
  const mount = async (el: React.ReactNode) => {
    const host = document.body.appendChild(document.createElement("div"));
    await act(async () => {
      root = createRoot(host);
      root.render(el);
    });
  };

  it("один запрос при открытии; перерисовка не спрашивает снова; после исправления — ещё один", async () => {
    const getLog = vi.fn(async () => LOG);
    const risky = report({ score: 80, status: "attention", findings: [{ rule_id: "FW-001", severity: "high", points: 20, component: "firewall" }] });
    const dash = (svcText: string) => (
      <Dashboard service={{ text: svcText, alarm: false }} load={{ kind: "report", report: risky }} getLog={getLog} onFix={async () => "done"} />
    );
    await mount(dash("работает"));
    expect(getLog).toHaveBeenCalledTimes(1);
    expect(document.querySelector(".events")?.textContent).toContain("включить брандмауэр");
    await act(async () => root.render(dash("работает ")));
    expect(getLog).toHaveBeenCalledTimes(1);
    const user = userEvent.setup();
    await act(() => user.click([...document.querySelectorAll("button")].find((b) => b.textContent?.startsWith("Исправить"))!));
    await act(() => user.click([...document.querySelectorAll("button")].find((b) => b.textContent?.startsWith("Продолжить"))!));
    expect(getLog).toHaveBeenCalledTimes(2);
  });

  it("«Весь журнал» открывает раздел «Журнал действий»", async () => {
    const calls: string[] = [];
    mockIPC((cmd) => {
      calls.push(cmd);
      return cmd === "service_status" ? "running" : cmd === "action_log" ? { state: "log", log: [] } : { state: "no_report" };
    });
    await mount(<App />);
    expect(calls.filter((c) => c === "action_log")).toHaveLength(1);
    expect(document.querySelector(".events")?.textContent).toContain("Изменений не было.");
    const link = [...document.querySelectorAll("button")].find((b) => b.textContent === "Весь журнал")!;
    await act(() => userEvent.setup().click(link));
    expect(document.querySelector("main h1")?.textContent).toBe("Журнал действий");
  });
});
