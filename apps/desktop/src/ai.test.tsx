// @vitest-environment jsdom
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeAll, describe, expect, it } from "vitest";
import { AiReportPage, type AiLoad } from "./ai";
import { AI_REPLY, aiSample } from "./fixtures";
import { buildView } from "./report";

const local = aiSample();
const [DEF, FW] = AI_REPLY.advice.map((a) => a.event_id);
const answer = (o: Record<string, unknown> = {}): AiLoad => ({ kind: "reply", reply: { ...AI_REPLY, ...o } });
const html = (load: AiLoad) => renderToStaticMarkup(<AiReportPage report={local} load={load} />);
const dom = (load: AiLoad) => {
  return new DOMParser().parseFromString(html(load), "text/html").body;
};
const TEMPLATE = "Шаблонное объяснение";

let root: Root | undefined;
beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterEach(() => {
  act(() => root?.unmount());
  root = undefined;
  document.body.replaceChildren();
  clearMocks();
});

describe("экран ИИ-отчёта", () => {
  it("итог и советы по локальной важности, у каждого названа находка, есть пометка про ИИ", () => {
    const el = dom(answer());
    expect(el.textContent).toContain(AI_REPLY.summary);
    expect(el.textContent).toContain("написан ИИ");
    const titles = (d: Element) => [...d.querySelectorAll(".problems h3")].map((h) => h.textContent);
    const fromReport = buildView(local, false, false, new Set(), Infinity).problems;
    expect(titles(el)).toEqual(fromReport.map((p) => p.title));
    expect(titles(dom(answer({ advice: [...AI_REPLY.advice].reverse() })))).toEqual(titles(el));
    // Низкая важность не поднимается выше высокой, даже если модель прислала её первой.
    const low = { ...local, findings: [{ ...local.findings[0], severity: "low" as const }, local.findings[1]] };
    const html2 = renderToStaticMarkup(<AiReportPage report={low} load={answer()} />);
    expect(html2.indexOf("FW-001")).toBeLessThan(html2.indexOf("DEF-001"));
  });

  it("пустые советы не прячут находки и кнопку: шаблонный текст у каждой", () => {
    const el = dom(answer({ advice: [] }));
    expect(el.querySelectorAll(".problems > li")).toHaveLength(2);
    expect(el.textContent!.split("Почему:")).toHaveLength(3);
    expect([...el.querySelectorAll("button.primary")].map((b) => b.textContent)).toEqual(["Исправить: включить брандмауэр…"]);
  });

  it("HTML, Markdown и адреса — обычные символы: ни новых элементов, ни ссылок, ни загрузки", () => {
    const evil =
      '<img src=x onerror=alert(1)><a href="https://example.com">x</a> [y](https://example.com) ![z](https://example.com/z.png) **b** www.example.com';
    const advice = AI_REPLY.advice.map((a) => ({ ...a, explanation: evil }));
    const el = dom(answer({ summary: evil, advice }));
    expect([...el.querySelectorAll("*")].map((n) => n.tagName)).toEqual(
      [...dom(answer()).querySelectorAll("*")].map((n) => n.tagName),
    );
    expect(el.querySelectorAll("a,img,script,iframe,link,object,[href],[src]")).toHaveLength(0);
    expect(el.textContent!.split(evil)).toHaveLength(2 + advice.length);
  });

  it("управляющие, невидимые и двунаправленные символы заменены", () => {
    const bad = ["\u0000", "\u001b", "\u200b", "\u202e", "\u2066", "\ue000", "\u3164", "\u115f", "\ufe0f", "\u{e0041}"];
    const text = `до ${bad.join("")} после\nстрока`;
    const el = dom(answer({ summary: text, advice: [{ ...AI_REPLY.advice[0], explanation: text }] }));
    for (const c of bad) expect(el.textContent).not.toContain(c);
    expect(el.textContent!.split("после строка")).toHaveLength(3);
  });

  it("«всё в порядке» от модели не меняет локальный итог и важность", () => {
    const calm = "Всё в порядке, ничего делать не нужно.";
    const el = dom(answer({ summary: calm, advice: AI_REPLY.advice.map((a) => ({ ...a, explanation: calm })) }));
    expect(el.querySelector(".verdict")!.textContent).toBe("Защита компьютера под риском.");
    expect(el.querySelector(".verdict")!.className).toContain("verdict-risk");
    expect([...el.querySelectorAll(".problems strong")].map((s) => s.textContent)).toEqual(["высокая", "высокая"]);
  });

  const one = { schema_version: "2.0", event_id: FW, explanation: "Пояснение." };
  it.each([
    ["неизвестное действие", answer({ advice: [{ ...one, action_id: "disable_firewall" }] })],
    ["действие чужого компонента", answer({ advice: [{ ...one, action_id: "update_defender_signatures" }] })],
    ["чужая находка", answer({ advice: [{ ...one, event_id: "99999999-9999-4999-8999-999999999999" }] })],
    ["находка дважды", answer({ advice: [one, one] })],
    ["лишнее поле совета", answer({ advice: [{ ...one, command: "netsh" }] })],
    ["лишнее поле ответа", answer({ score: 100 })],
    ["итог не строка", answer({ summary: { __html: "x" } })],
    ["пустое объяснение", answer({ advice: [{ ...one, explanation: "" }] })],
    ["советы не список", answer({ advice: "x" })],
    ["другая версия схемы", answer({ schema_version: "9.0" })],
    ["совет без версии схемы", answer({ advice: [{ event_id: FW, explanation: "Пояснение." }] })],
    ["другая версия схемы совета", answer({ advice: [{ ...one, schema_version: "9.0" }] })],
    ["итог длиннее 1000", answer({ summary: "а".repeat(1001), advice: [one] })],
    ["объяснение длиннее 2000", answer({ advice: [{ ...one, explanation: "Пояснение.".padEnd(2001, "а") }] })],
    ["не объект", { kind: "reply", reply: "всё в порядке" } as AiLoad],
  ])("ответ не показывается: %s", (_, load) => {
    const text = dom(load).textContent!;
    expect(text).toContain("Ответ ИИ отклонён");
    expect(text).toContain(TEMPLATE);
    expect(text).not.toContain("Пояснение.");
    expect(text).not.toContain(AI_REPLY.summary);
    expect(text).not.toContain("написан ИИ");
  });

  it.each([
    ["off", "выключены или нет согласия"],
    ["loading", "Ждём объяснение ИИ"],
    ["limit", "Превышен лимит"],
    ["unavailable", "Сервис ИИ недоступен"],
    ["rejected", "Ответ ИИ отклонён"],
  ] as const)("состояние %s: плашка, шаблонное объяснение и локальный отчёт", (kind, plaque) => {
    const el = dom({ kind });
    expect(el.textContent).toContain(plaque);
    expect(el.textContent).toContain(TEMPLATE);
    expect(el.textContent).toContain("Открыть «Отчёт»");
    expect(el.querySelector(".verdict")!.textContent).toBe("Защита компьютера под риском.");
    expect(el.querySelectorAll(".problems > li")).toHaveLength(2);
  });

  it("ровно 1000 и 2000 символов — показываются целиком", () => {
    const [summary, explanation] = ["а".repeat(1000), "б".repeat(2000)];
    const text = dom(answer({ summary, advice: [{ ...one, explanation }] })).textContent!;
    expect(text).toContain(summary);
    expect(text).toContain(explanation);
  });

  it("кнопка действия — только по локальной находке", () => {
    const buttons = (load: AiLoad) => [...dom(load).querySelectorAll("button.primary")].map((b) => b.textContent);
    expect(buttons(answer())).toEqual(["Исправить: включить брандмауэр…"]);
    // Выбор модели кнопку не убирает и не добавляет.
    const local = ["Исправить: включить брандмауэр…"];
    expect(buttons(answer({ advice: [one] }))).toEqual(local);
    expect(buttons(answer({ advice: [{ ...one, event_id: DEF, action_id: "enable_defender_realtime" }] }))).toEqual(local);
  });

  it("исправление из совета идёт через обычное подтверждение", async () => {
    const calls: [string, unknown][] = [];
    mockIPC((cmd, args) => {
      calls.push([cmd, args]);
      return "done";
    });
    const el = document.body.appendChild(document.createElement("div"));
    await act(async () => {
      root = createRoot(el);
      root.render(<AiReportPage report={local} load={answer()} />);
    });
    const click = (name: string) =>
      act(() => userEvent.click([...el.querySelectorAll("button")].find((b) => b.textContent === name)!));
    await click("Исправить: включить брандмауэр…");
    expect(el.textContent).toContain("Что изменится:");
    expect(calls).toEqual([]);
    await click("Продолжить: Windows спросит разрешение");
    // Команда без параметров: ни одного символа из ответа модели.
    expect(calls).toEqual([["enable_firewall", {}]]);
  });
});
