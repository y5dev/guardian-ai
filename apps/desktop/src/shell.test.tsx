// @vitest-environment jsdom
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import pkg from "../package.json" with { type: "json" };
import { App } from "./App";
import { report } from "./fixtures";

let root: Root;

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
  clearMocks();
});

async function open(service: string, latest: unknown = { state: "no_report" }) {
  mockIPC((cmd) => (cmd === "service_status" ? service : latest));
  const host = document.body.appendChild(document.createElement("div"));
  await act(async () => {
    root = createRoot(host);
    root.render(<App />);
  });
}

const items = () => [...document.querySelectorAll<HTMLButtonElement>("nav button")];
const current = () => items().filter((b) => b.getAttribute("aria-current") === "page").map((b) => b.textContent);
const heading = () => document.querySelector("main h1")?.textContent;
const bar = () => document.querySelector("footer")!;

describe("каркас окна (T-0128)", () => {
  it("боковая панель: логотип, название и пункты с иконками; активен Dashboard", async () => {
    await open("running");
    expect(document.querySelector(".brand")?.textContent).toContain("Guardian AI");
    expect(document.querySelector(".brand svg")).not.toBeNull();
    expect(items().map((b) => b.textContent)).toEqual(["Dashboard", "Отчёт", "История", "Журнал действий", "Приватность", "Настройки"]);
    for (const b of items()) expect(b.querySelector("svg")).not.toBeNull();
    expect(current()).toEqual(["Dashboard"]);
  });

  it("клик переключает экран и aria-current", async () => {
    await open("running");
    const user = userEvent.setup();
    for (const b of [...items()].reverse()) {
      await act(() => user.click(b));
      expect(current()).toEqual([b.textContent]);
      expect(heading()).toBe(b.textContent);
    }
  });

  it("клавиатура: Tab идёт по пунктам, затем в экран; Enter и Space переключают", async () => {
    await open("running");
    const user = userEvent.setup();
    for (const [i, b] of items().entries()) {
      await act(() => user.tab());
      expect(document.activeElement).toBe(b);
      await act(() => user.keyboard(i % 2 ? " " : "{Enter}"));
      expect(current()).toEqual([b.textContent]);
      expect(heading()).toBe(b.textContent);
    }
    await act(() => user.tab());
    expect(document.querySelector("main")!.contains(document.activeElement)).toBe(true);
  });

  it("строка состояния: служба и версия из package.json, без тревоги", async () => {
    await open("running");
    expect(bar().textContent).toContain("Служба: работает");
    expect(bar().textContent).toContain(`Версия: ${pkg.version}`);
    expect(bar().querySelector('[role="alert"]')).toBeNull();
  });

  it("чужой канал — тревога в строке состояния на любом экране", async () => {
    await open("foreign");
    await act(() => userEvent.setup().click(items()[3]));
    const alert = bar().querySelector('[role="alert"]');
    expect(alert?.textContent).toMatch(/^Служба: тревога/);
    expect(alert?.className).toContain("alarm");
  });
});

describe("тревога на главной (T-0129)", () => {
  it("чужой канал объявляется один раз — в строке состояния; на экране текст остаётся", async () => {
    await open("foreign");
    const alerts = [...document.querySelectorAll('[role="alert"]')];
    expect(alerts).toHaveLength(1);
    expect(bar().contains(alerts[0])).toBe(true);
    expect(document.querySelector("main .alarm")?.textContent).toMatch(/^Служба: тревога/);
  });
});

describe("карточка «Проблемы по важности» (T-0132)", () => {
  it("«Все проблемы» открывает раздел «Отчёт»", async () => {
    const findings = [{ rule_id: "FW-001", severity: "high" as const, points: 20, component: "firewall" as const }];
    await open("running", { state: "report", report: report({ score: 80, status: "attention", findings }) });
    await act(async () => new Promise((r) => setTimeout(r, 0)));
    const link = [...document.querySelectorAll("main button")].find((b) => b.textContent === "Все проблемы")!;
    await act(() => userEvent.setup().click(link));
    expect(current()).toEqual(["Отчёт"]);
    expect(heading()).toBe("Отчёт");
  });
});

describe("главные проблемы (T-0131)", () => {
  const findings = (n: number) =>
    Array.from({ length: n }, () => ({ rule_id: "DEF-003", severity: "medium" as const, points: 1 }));
  const more = () => [...document.querySelectorAll<HTMLButtonElement>("main button")].find((b) => b.textContent?.startsWith("…и ещё"));

  it("«…и ещё N» переключает на раздел «Отчёт»", async () => {
    await open("running", { state: "report", report: report({ findings: findings(7) }) });
    expect(more()?.textContent).toContain("…и ещё 2");
    await act(() => userEvent.setup().click(more()!));
    expect(current()).toEqual(["Отчёт"]);
    expect(heading()).toBe("Отчёт");
  });

  it("пять проблем — все на экране, ссылки нет", async () => {
    await open("running", { state: "report", report: report({ findings: findings(5) }) });
    expect(document.querySelectorAll(".problems > li")).toHaveLength(5);
    expect(more()).toBeUndefined();
  });
});
