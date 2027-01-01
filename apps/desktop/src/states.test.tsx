// @vitest-environment jsdom
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { App } from "./App";
import { historyOf, report } from "./fixtures";
import { ActionLog, HistoryPage } from "./pages";

let root: Root;

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
  clearMocks();
});

/** Окно, у которого все ответы службы (кроме её состояния) ждут `release`. */
async function openPending(reply: (cmd: string) => unknown) {
  const waiting: (() => void)[] = [];
  mockIPC((cmd) =>
    cmd === "service_status" ? "running" : new Promise((ok) => waiting.push(() => ok(reply(cmd)))),
  );
  await act(async () => {
    root = createRoot(document.body.appendChild(document.createElement("div")));
    root.render(<App />);
  });
  return async () => {
    await act(async () => {
      while (waiting.length) waiting.shift()!();
      await new Promise((r) => setTimeout(r, 0));
    });
  };
}

const nav = (name: string) => [...document.querySelectorAll<HTMLButtonElement>("nav button")].find((b) => b.textContent === name)!;
const screen = () => document.querySelector("main > section")!;

const ANSWERS = (cmd: string) =>
  cmd === "action_log"
    ? { state: "log", log: [] }
    : cmd === "history"
      ? { state: "history", history: { items: [], unread: [], truncated: false } }
      : { state: "report", report: report() };

describe("загрузка (T-0136)", () => {
  it.each(["Dashboard", "Отчёт", "История", "Журнал действий"])(
    "«%s»: пока ждём службу — aria-busy=true и скелет карточек, после ответа — false и без скелета",
    async (page) => {
      const release = await openPending(ANSWERS);
      await act(() => userEvent.setup().click(nav(page)));
      expect(screen().getAttribute("aria-busy")).toBe("true");
      expect(screen().querySelector(".skeleton")).not.toBeNull();
      await release();
      expect(screen().getAttribute("aria-busy")).toBe("false");
      expect(screen().querySelector(".skeleton")).toBeNull();
    },
  );

  it("скелет скрыт от экранного диктора, загрузку называет текст", () => {
    const h = renderToStaticMarkup(<ActionLog load={{ kind: "loading" }} />);
    expect(h).toMatch(/class="skeleton"[^>]*aria-hidden="true"/);
    expect(h).toContain("Загрузка журнала…");
  });
});

describe("тревога связи (T-0136)", () => {
  it.each(["Dashboard", "Отчёт", "История", "Журнал действий", "Настройки"])(
    "«%s»: ровно одна role=alert — тревога связи; плашка экрана — заметная",
    async (page) => {
      mockIPC((cmd) => (cmd === "service_status" ? "foreign" : { state: "foreign" }));
      await act(async () => {
        root = createRoot(document.body.appendChild(document.createElement("div")));
        root.render(<App />);
      });
      await act(() => userEvent.setup().click(nav(page)));
      await act(async () => new Promise((r) => setTimeout(r, 0)));
      const alerts = [...document.querySelectorAll('[role="alert"]')];
      expect(alerts).toHaveLength(1);
      expect(alerts[0].textContent).toMatch(/тревога/);
      if (page !== "Настройки") expect(screen().querySelector(".plaque.alarm")?.textContent).toMatch(/заблокирована/);
    },
  );
});

describe("единая плашка состояния (T-0136)", () => {
  it("пусто, служба недоступна, ошибка — значок и текст в одной плашке", () => {
    const empty = renderToStaticMarkup(<ActionLog load={{ kind: "log", log: [] }} />);
    const off = renderToStaticMarkup(<ActionLog load={{ kind: "unavailable" }} />);
    for (const h of [empty, off]) expect(h).toMatch(/<div class="plaque[^"]*"[^>]*><svg/);
    expect(off).toContain('role="status"');
  });

  it("история: ничего не найдено — кнопка «Сбросить фильтры» возвращает записи", async () => {
    await act(async () => {
      root = createRoot(document.body.appendChild(document.createElement("div")));
      root.render(
        <HistoryPage load={{ kind: "history", history: historyOf() }} clear={async () => "cancelled"} />,
      );
    });
    const user = userEvent.setup();
    await act(() => user.type(document.querySelector<HTMLInputElement>('input[type="search"]')!, "нет такого"));
    expect(document.body.textContent).toContain("По этим условиям ничего не найдено.");
    const reset = [...document.querySelectorAll("button")].find((b) => b.textContent === "Сбросить фильтры")!;
    await act(() => user.click(reset));
    expect(document.querySelector<HTMLInputElement>('input[type="search"]')!.value).toBe("");
    expect(document.activeElement).toBe(document.querySelector('input[type="search"]'));
    expect(document.body.textContent).not.toContain("По этим условиям ничего не найдено.");
  });
});
