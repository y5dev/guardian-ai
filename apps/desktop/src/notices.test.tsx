// @vitest-environment jsdom
// T-0196: плашка «Уведомления выключены», итог без «всё в порядке» и устаревший отчёт без зелёного вердикта.
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import userEvent from "@testing-library/user-event";
import { act, type ReactNode } from "react";
import { createRoot, type Root } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { NotificationOff } from "../../../packages/shared-types/src/generated";
import { AiReportPage } from "./ai";
import { App } from "./App";
import { AI_REPLY, aiSample, report } from "./fixtures";
import { CATEGORIES } from "./notify";
import { ActionLog, Dashboard, IDLE, Report } from "./pages";
import { buildTiles, buildView, formatSince, isOutdated, OUTDATED_MS } from "./report";
import { parseLog, parseNotices } from "./service";

const svc = { text: "работает", alarm: false };
const SINCE = "2027-01-02T10:00:00Z";
const LATER = "2027-01-02T11:30:00Z";
const off = (...c: NotificationOff["category"][]): NotificationOff[] => c.map((category) => ({ category, since: SINCE }));

let root: Root | undefined;
beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterEach(() => {
  act(() => root?.unmount());
  root = undefined;
  document.body.replaceChildren();
  clearMocks();
  vi.useRealTimers();
});
async function open(el: ReactNode) {
  const host = document.body.appendChild(document.createElement("div"));
  await act(async () => {
    root = createRoot(host);
    root.render(el);
  });
  return host;
}

describe("уведомления выключены", () => {
  const dash = (o: NotificationOff[], r = report()) =>
    renderToStaticMarkup(<Dashboard service={svc} load={{ kind: "report", report: r }} noticesOff={o} />);

  it("всё выключено — дата и «Включить»; зелёного вердикта и щита нет", () => {
    const h = dash(off(...CATEGORIES));
    expect(h).toContain(`Уведомления выключены с ${formatSince(SINCE)}.`);
    expect(h).toContain(">Включить</button>");
    expect(h).toContain("Но уведомления выключены.");
    expect(h).not.toMatch(/verdict-ok|class="shield tone-ok|class="ring tone-ok/);
  });

  it("выключена часть — плашка называет категории, у каждой своя дата", () => {
    const h = dash([...off("defender"), { category: "programs", since: LATER }]);
    expect(h).toContain(
      `Уведомления выключены: защита Defender — с ${formatSince(SINCE)}; новые программы — с ${formatSince(LATER)}.`,
    );
    expect(h).not.toContain("verdict-ok");
  });

  it("защита и уведомления о ней выключены — проблема на экране видна", () => {
    const h = dash(
      off("firewall"),
      report({ score: 80, status: "risk", findings: [{ rule_id: "FW-001", severity: "high", points: 20, component: "firewall" }] }),
    );
    expect(h).toContain("verdict-risk");
    expect(h).toContain("FW-001");
  });

  it("всё включено — плашки нет, вердикт прежний", () => {
    const h = dash([]);
    expect(h).not.toContain("ведомления выключены");
    expect(h).toContain("verdict-ok");
  });

  it("«Включить» включает всё без подтверждения, и плашка пропадает; отказ виден", async () => {
    let reply: unknown = { state: "not_saved" };
    const calls: unknown[] = [];
    mockIPC((cmd, args) => {
      if (cmd === "action_log") return { state: "log", log: [] };
      calls.push([cmd, args]);
      return cmd === "notifications" ? { state: "ok", off: off(...CATEGORIES) } : reply;
    });
    const host = await open(<Dashboard service={svc} load={{ kind: "report", report: report() }} />);
    const button = () => [...host.querySelectorAll("button")].find((b) => b.textContent === "Включить");
    const user = userEvent.setup();
    await act(() => user.click(button()!));
    expect(host.textContent).toContain("служба не смогла сделать запись в журнале действий");
    reply = { state: "ok", off: [] };
    await act(() => user.click(button()!));
    expect(calls.at(-1)).toEqual(["notifications_on", { category: "all" }]);
    expect(button()).toBeUndefined();
    expect(host.textContent).not.toContain("ведомления выключены");
  });

  it("служба замолчала — плашка остаётся по последнему ответу", async () => {
    let answer: unknown = { state: "ok", off: off("defender") };
    mockIPC((cmd) => (cmd === "action_log" ? { state: "log", log: [] } : answer));
    const view = (id: string) => <Dashboard service={svc} load={{ kind: "report", report: report({ report_id: id }) }} />;
    const host = await open(view("22222222-2222-4222-8222-222222222222"));
    expect(host.textContent).toContain("Уведомления выключены: защита Defender");
    answer = { state: "unavailable" };
    await act(async () => root!.render(view("33333333-3333-4333-8333-333333333333")));
    expect(host.textContent).toContain("Уведомления выключены: защита Defender");
  });

  it("ответ службы не по форме не принимается целиком", () => {
    expect(parseNotices({ state: "ok", off: off("firewall") })).toEqual({ state: "ok", off: off("firewall") });
    for (const bad of [
      null,
      { state: "ok" },
      { state: "ok", off: [{ category: "other", since: SINCE }] },
      { state: "ok", off: [{ category: "firewall", since: "вчера" }] },
      { state: "ok", off: Array(7).fill(off("firewall")[0]) },
      { state: "done" },
    ])
      expect(parseNotices(bad)).toEqual({ state: "unavailable" });
    for (const state of ["cancelled", "too_often", "not_saved", "foreign"]) expect(parseNotices({ state })).toEqual({ state });
  });

  it("журнал действий показывает выключение, включение и то, что история удалена после них", () => {
    const rec = (action_id: string, target: string) => ({ action_id, target, at: SINCE, outcome: "done" });
    const load = parseLog({
      state: "log",
      log: [rec("notifications_off", "notify_all"), rec("clear_history", "history"), rec("notifications_on", "notify_firewall")],
    });
    const h = renderToStaticMarkup(<ActionLog load={load} />);
    for (const t of ["выключить уведомления (все категории)", "удалить историю проверок", "включить уведомления (брандмауэр)"])
      expect(h).toContain(t);
  });
});

describe("устаревший отчёт", () => {
  const now = Date.parse("2027-01-02T12:00:00Z");
  const at = (ms: number) => ({ generated_at: new Date(now + ms).toISOString() });

  it("ровно два часа — ещё нет; старше, из будущего и с непонятным временем — да", () => {
    expect(isOutdated(at(0), now)).toBe(false);
    expect(isOutdated(at(-OUTDATED_MS), now)).toBe(false);
    expect(isOutdated(at(-OUTDATED_MS - 1), now)).toBe(true);
    expect(isOutdated(at(1), now)).toBe(true);
    expect(isOutdated({ generated_at: "x" }, now)).toBe(true);
  });

  const old = report({
    generated_at: "2026-12-20T10:05:00Z",
    defender_summary: { realtime: "on", signature_age_days: 1 },
  });
  const future = report({ generated_at: new Date(Date.now() + 86_400_000).toISOString() });
  const GREEN = /verdict-ok|tone-ok|проблем не найдено|из 100/;

  it.each([["старый", old], ["из будущего", future]])("%s: ни на одном экране нет зелёного вердикта", (_, r) => {
    const load = { kind: "report", report: r } as const;
    const dash = renderToStaticMarkup(<Dashboard service={svc} load={load} noticesOff={[]} log={{ kind: "log", log: [] }} />);
    // Единственное зелёное — плашка работающей службы.
    const withoutService = dash.replace(/<li data-tile="service".*?<\/li>/s, "");
    const page = renderToStaticMarkup(<Report service={svc} load={load} />);
    for (const h of [withoutService, page]) {
      expect(h).toContain("Данные устарели");
      expect(h).toContain("Состояние защиты неизвестно");
      expect(h).toContain("Проверить ещё раз");
      expect(h).not.toMatch(GREEN);
    }
  });

  it("экран ИИ-отчёта прежний вердикт не повторяет", () => {
    const h = renderToStaticMarkup(
      <AiReportPage report={{ ...aiSample(), generated_at: old.generated_at }} load={{ kind: "reply", reply: AI_REPLY }} />,
    );
    expect(h).toContain("Состояние защиты неизвестно");
    expect(h).not.toMatch(/verdict-(ok|attention|risk)/);
  });

  it("плашка Defender не говорит «вкл» по устаревшему отчёту; прежние проблемы остаются видны", () => {
    const { tiles } = buildTiles(old, false, svc, true);
    expect(tiles.filter((t) => t.id !== "service").map((t) => [t.value, t.tone])).toEqual([
      ["неизвестно", "unknown"],
      ["неизвестно", "unknown"],
    ]);
    const v = buildView({ ...old, status: "risk", findings: [{ rule_id: "FW-001", severity: "high", points: 20 }] }, false, false, new Set(), 5, true);
    expect([v.verdict, v.problems.length]).toEqual(["unknown", 1]);
  });

  it("идёт проверка — «проверяем», а не прежний вердикт", () => {
    const h = renderToStaticMarkup(
      <Dashboard service={svc} load={{ kind: "report", report: old }} scan={{ ...IDLE, running: true }} noticesOff={[]} />,
    );
    expect(h).toContain("Проверяем состояние защиты…");
    expect(h).not.toMatch(/verdict-ok|проблем не найдено/);
  });

  it("окно открыто: отчёт устаревает сам; после сна окно сразу спрашивает службу и показывает «проверяем»", async () => {
    vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
    vi.setSystemTime(now);
    const r = report(at(-60_000));
    let latest: unknown = { state: "report", report: r };
    let asked = 0;
    mockIPC((cmd) => {
      if (cmd === "service_status") return "running";
      if (cmd === "latest_report") asked += 1;
      return cmd === "latest_report" ? latest : { state: "unavailable" };
    });
    const flush = () => act(async () => new Promise((ok) => setTimeout(ok, 0)));
    const host = await open(<App />);
    await flush();
    expect(host.textContent).toContain("Среди проверенного проблем не найдено.");
    const before = asked;
    await act(async () => void vi.advanceTimersByTime(60_000));
    expect(asked).toBe(before); // обычный тик: отчёт свежий, службу не беспокоим
    // Сон на девять часов: таймеры стояли, часы ушли вперёд; служба уже начала проверку.
    vi.setSystemTime(now + 9 * 3_600_000);
    latest = { state: "scan_running", progress: 5, report: r };
    await act(async () => void vi.advanceTimersByTime(60_000));
    await flush();
    expect(asked).toBeGreaterThan(before);
    expect(host.querySelector("#hero-h")!.textContent).toBe("Проверяем состояние защиты…");
    expect(host.querySelector(".verdict-ok")).toBeNull();
  });
});
