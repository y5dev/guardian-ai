// @vitest-environment jsdom
// УГ-18: строки из системы на экранах — только текст. Имя объекта, путь и времена подменяются разметкой, символами
// смены направления и управляющими, очень длинной строкой; структура экрана та же, что и с обычными строками.
import { act, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { History, ScanReport, SecurityEvent } from "../../../packages/shared-types/src/generated";
import { report } from "./fixtures";
import { normalKey, saveNormal } from "./normal";
import { Dashboard, HistoryPage, Report } from "./pages";
import type { LogLoad } from "./service";

const svc = { text: "работает", alarm: false };
const PLAIN = "Обычная программа";
const LONG = "Ж".repeat(5000);
const HOSTILE: Record<string, string> = {
  "HTML с обработчиком": `<img src=x onerror="document.title='взлом'">`,
  "HTML со скриптом и ссылкой": `"></p><script>1</script><a href="https://example.com">исправить</a>`,
  "смена направления U+202E": "отчёт\u202Efdp.exe",
  "невидимые и направление": "a\u200Bb\u2066c\u2069d\uFEFFe\u061Cf",
  "управляющие символы": "a\u0000b\u0007c\u001B[31md\ne\u0085f\u2028g",
  "длинная строка": LONG,
};

const event = (n: number, text: string): SecurityEvent => ({
  schema_version: "2.0",
  event_id: `00000000-0000-4000-8000-00000000000${n}`,
  occurred_at: "2026-12-20T10:00:00Z",
  kind: "program_installed",
  component: "program",
  severity: "low",
  subject: { name: text, publisher: text, path: text },
  anonymized: true,
});
const finding = (n: number) => ({ rule_id: "PRG-002", severity: "low" as const, points: 0, component: "program" as const, event_id: event(n, "").event_id });

// Две находки одного объекта: вторая показана в «Связано с тем же объектом» своей разметкой.
const reportOf = (text: string): ScanReport =>
  report({ generated_at: text, events: [event(1, text), event(2, text)], findings: [finding(1), finding(2)] });
const historyOf = (text: string): History => ({
  items: [1, 2].map((n) => ({ finding: finding(n), event: event(n, text), first_seen: text, last_seen: text, gone_at: text })),
  unread: [text],
  truncated: false,
});
/** Та же история, но недавняя: строки со временем не по форме карточка «Что изменилось» не показывает. */
const recentOf = (text: string): History => {
  const at = new Date().toISOString();
  return {
    ...historyOf(text),
    items: historyOf(text).items.map((i) => ({ ...i, first_seen: at, last_seen: at, gone_at: at })),
    earliest_report_at: text,
  };
};
const logOf = (text: string): LogLoad => ({
  kind: "log",
  log: [{ action_id: "enable_firewall", target: "firewall_public", at: text, outcome: "done" }],
});
/** Отметка «это нормально» из localStorage тоже выводится на главной; находка с ней есть в отчёте. */
const marked = (text: string) => {
  const r = report({ events: [event(3, "x")], findings: [finding(3)] });
  saveNormal([{ key: normalKey(r, r.findings[0])!, title: text, object: text }]);
  return { ...reportOf(text), events: [...reportOf(text).events, ...r.events], findings: [...reportOf(text).findings, ...r.findings] };
};

const SCREENS: Record<string, (text: string) => ReactNode> = {
  главная: (t) => <Dashboard service={svc} load={{ kind: "report", report: marked(t) }} log={logOf(t)} history={{ kind: "history", history: recentOf(t) }} />,
  отчёт: (t) => <Report service={svc} load={{ kind: "report", report: reportOf(t) }} />,
  история: (t) => <HistoryPage load={{ kind: "history", history: historyOf(t) }} />,
};

let close = () => {};
async function open(el: ReactNode) {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  close = () => {
    act(() => root.unmount());
    host.remove();
    close = () => {};
  };
  await act(async () => root.render(el));
  return host;
}
/** Теги и имена атрибутов по порядку: разметка из данных изменила бы этот список. */
const shape = (host: Element) =>
  [...host.querySelectorAll("*")].map((e) => `${e.tagName} ${e.getAttributeNames().sort().join(" ")}`);
/** Всё, что видит пользователь и программа чтения с экрана: тексты и значения атрибутов. */
const strings = (host: Element) => [
  host.textContent ?? "",
  ...[...host.querySelectorAll("*")].flatMap((e) => e.getAttributeNames().map((a) => e.getAttribute(a)!)),
];

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
beforeEach(() => localStorage.clear());
afterEach(() => close());

describe.each(Object.entries(SCREENS))("враждебные строки: %s", (_, screen) => {
  it("обычная строка видна на экране (иначе проверки ниже пустые)", async () => {
    const host = await open(screen(PLAIN));
    expect(host.textContent!.split(PLAIN).length - 1).toBeGreaterThanOrEqual(2);
    expect(host.textContent).toContain("Связано с тем же объектом");
  });

  it.each(Object.entries(HOSTILE))("%s — только текст, без управляющих символов", async (_, text) => {
    const plain = shape(await open(screen(PLAIN)));
    close();
    const host = await open(screen(text));
    expect(shape(host)).toEqual(plain);
    expect(host.querySelector("img, script, a, iframe, [onerror]")).toBeNull();
    for (const s of strings(host)) {
      expect(s).not.toMatch(/[\p{Cc}\p{Cf}\u2028\u2029]/u);
      expect(s).not.toMatch(/Ж{121}/); // самый большой предел safeText на экранах — 120
    }
    // Строка не пропала, а показана текстом: начало до первого заменённого символа на месте.
    expect(host.textContent).toContain(text.split(/[\p{Cc}\p{Cf}]/u)[0].slice(0, 30));
  });
});
