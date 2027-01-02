// @vitest-environment jsdom
// T-0232: фокус не уходит на body, когда нажатая кнопка исчезает вместе с блоком.
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { act, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";
import { historyOf, report as base } from "./fixtures";
import { Dashboard, Fix, HistoryPage, Report, Settings } from "./pages";
import type { FixReply } from "./service";

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });

const svc = { text: "работает", alarm: false };
const EV = "11111111-1111-4111-8111-00000000000";
const report = (n = 1) =>
  base({
    events: Array.from({ length: n }, (_, i) => ({
      schema_version: "2.0",
      event_id: EV + i,
      occurred_at: "2026-12-24T10:00:00Z",
      kind: "autostart_added",
      component: "autostart",
      severity: "info",
      subject: { name: `upd${i}`, path: `C:\\Temp\\${i}.exe` },
      anonymized: true,
    })),
    checked_components: ["autostart"],
    incomplete_components: [],
    incomplete_reasons: [],
    findings: Array.from({ length: n }, (_, i) => ({ rule_id: "AUT-002", severity: "info", event_id: EV + i, points: 0 })),
  });

let cleanup = () => {};
afterEach(() => {
  cleanup();
  clearMocks();
  localStorage.clear();
});

async function open(node: ReactNode) {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => root.render(node));
  cleanup = () => {
    act(() => root.unmount());
    host.remove();
  };
  const button = (text: string) => [...host.querySelectorAll("button")].find((b) => b.textContent!.includes(text))!;
  const user = userEvent.setup();
  const click = (text: string) => act(() => user.click(button(text)));
  const rerender = (next: ReactNode) => act(async () => root.render(next));
  return { host, button, click, rerender };
}

const focused = () => document.activeElement as HTMLElement;

/** Обещание ответа службы, которое тест завершает сам: видно и «ждём», и итог. */
function pending() {
  let resolve!: (r: FixReply) => void;
  const promise = new Promise<FixReply>((r) => (resolve = r));
  return { apply: () => promise, reply: () => act(async () => resolve("done")) };
}

describe("подтверждения: исправление и удаление истории", () => {
  const cases = [
    {
      name: "исправление",
      node: (apply: () => Promise<FixReply>) => <Fix fix="enable_firewall" apply={apply} />,
      open: "Исправить",
      group: "Подтверждение исправления",
      cancel: "Не менять",
      confirm: "Продолжить",
    },
    {
      name: "удаление истории",
      node: (apply: () => Promise<FixReply>) => (
        <HistoryPage load={{ kind: "history", history: historyOf() }} clear={apply} />
      ),
      open: "Удалить историю…",
      group: "Подтверждение удаления истории",
      cancel: "Не удалять",
      confirm: "Удалить историю",
    },
  ];

  for (const c of cases) {
    it(`${c.name}: открытие — блок, отказ — исходная кнопка, действие — итог`, async () => {
      const { apply, reply } = pending();
      const p = await open(c.node(apply));
      expect(focused()).toBe(document.body);

      await p.click(c.open);
      expect(focused().getAttribute("role")).toBe("group");
      expect(focused().getAttribute("aria-label")).toBe(c.group);
      const text = document.getElementById(focused().getAttribute("aria-describedby")!)!;
      expect(text.textContent).toContain("Окно Windows:");
      expect(text.querySelector("button")).toBeNull();

      await p.click(c.cancel);
      expect(focused()).toBe(p.button(c.open));

      await p.click(c.open);
      await p.click(c.confirm);
      expect(focused().getAttribute("role")).toBe("status");
      expect(focused().textContent).toContain("Ждём");
      await reply();
      expect(focused().getAttribute("role")).toBe("status");
      expect(focused().textContent).not.toContain("Ждём");
    });
  }
});

describe("отметка «это нормально»", () => {
  it("главная: после отметки и возврата фокус на оставшийся заголовок списка", async () => {
    const p = await open(<Dashboard service={svc} load={{ kind: "report", report: report(2) }} />);
    await p.click("Это нормально");
    expect(focused().id).toBe("top-h");
    await p.click("Это нормально");
    expect(focused().id).toBe("top-h");
    await p.click("Вернуть в список");
    expect(focused().id).toBe("normal-h");
    await p.click("Вернуть в список"); // последняя отметка: раздел отмеченного исчезает
    expect(focused().id).toBe("top-h");
  });

  it("«Отчёт»: фокус на заголовок списка всех проблем", async () => {
    const p = await open(<Report service={svc} load={{ kind: "report", report: report() }} />);
    await p.click("Это нормально");
    expect(focused().id).toBe("all-h");
  });
});

describe("согласие на загрузку", () => {
  it("после ответа фокус на итоге, а не на body, — и при повторной смене", async () => {
    let on = false;
    mockIPC((cmd) => {
      if (cmd === "notify_prefs") return 0;
      if (cmd === "threat_data") return { state: on ? "on" : "off" };
      on = cmd === "threat_data_on";
      return { state: "done" };
    });
    const p = await open(<Settings />);
    expect(focused()).toBe(document.body);
    for (const text of ["Разрешить", "Запретить"]) {
      await p.click(text);
      expect(focused().getAttribute("role")).toBe("status");
      expect(focused().textContent).not.toContain("Ждём");
    }
  });
});

describe("без действия пользователя фокус не двигается", () => {
  it("новый отчёт и опрос службы — при открытом подтверждении и после итога", async () => {
    const screen = (n: number, running: boolean) => (
      <Dashboard
        service={svc}
        load={{ kind: "report", report: report(n) }}
        scan={{ running, progress: 10, canceling: false, cancelable: true, notice: null, ticks: n, lost: 0, lastEnd: "none" }}
      />
    );
    const p = await open(screen(1, false));
    expect(focused()).toBe(document.body);
    await p.click("Это нормально");
    const rescan = p.button("Проверить ещё раз");
    act(() => rescan.focus());
    await p.rerender(screen(2, false));
    expect(focused()).toBe(rescan);
    const back = p.button("Вернуть в список");
    act(() => back.focus());
    await p.rerender(screen(3, true));
    expect(focused()).toBe(back);
  });
});
