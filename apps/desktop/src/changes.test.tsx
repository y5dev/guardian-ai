// @vitest-environment jsdom
// T-0233: карточка «Что изменилось за 7 дней» на главной.
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import type { History, HistoryItem } from "../../../packages/shared-types/src/generated";
import { recentChanges, RecentChanges } from "./changes";
import { recentHistoryOf, report } from "./fixtures";
import { Dashboard } from "./pages";
import { parseHistory, type HistoryLoad } from "./service";

const NOW = Date.now();
const ago = (days: number) => new Date(NOW - days * 86_400_000).toISOString();
const item = (rule_id: string, first: number, last = 0, gone?: number): HistoryItem => ({
  finding: { rule_id, severity: "medium", component: "firewall", points: 5 },
  first_seen: ago(first),
  last_seen: ago(last),
  ...(gone === undefined ? {} : { gone_at: ago(gone) }),
});
const hist = (items: HistoryItem[], o: Partial<History> = {}): History => ({
  items,
  unread: [],
  truncated: false,
  earliest_report_at: ago(30),
  ...o,
});
const got = (h: History) => recentChanges(h, NOW).list.map((c) => `${c.row.ruleId} ${c.what}`);
const html = (load: HistoryLoad) => renderToStaticMarkup(<RecentChanges load={load} />);
const show = (h: History) => html({ kind: "history", history: h });
const CALM = "пропавших находок не замечено";
const PARTIAL = "Изменения известны не полностью";

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterEach(() => vi.useRealTimers());

describe("что считается изменением", () => {
  it("появившаяся и пропавшая за 7 дней показаны, новые сверху; более старые — нет", () => {
    const h = recentHistoryOf(NOW);
    expect(got(h)).toEqual(["FW-001 Впервые замечено", "DEF-001 Пропало"]);
    expect(show(h)).not.toMatch(/исправлен|не полностью/i);
  });

  it("найденное первой проверкой — не новое; появившееся после чистой первой проверки — новое", () => {
    const first = hist([item("FW-001", 1, 1), item("DEF-001", 1, 1)], { earliest_report_at: ago(1) });
    expect(got(first)).toEqual([]);
    expect(show(first)).toMatch(/С первой проверки \([^<]+\) новых и пропавших находок не замечено/);
    expect(show(first)).not.toContain("Сравниваем");
    expect(got(hist([item("FW-001", 1)], { earliest_report_at: ago(2) }))).toEqual(["FW-001 Впервые замечено"]);
  });

  it("пропадавшая и вернувшаяся видна; время возврата неизвестно — изменения известны не полностью", () => {
    expect(got(hist([item("FW-001", 30, 0, 2)]))).toEqual(["FW-001 Пропадало, затем замечено снова"]);
    const old = show(hist([item("FW-001", 30, 0, 9)]));
    expect(old).toContain(PARTIAL);
    expect(old).not.toContain(CALM);
  });
});

describe("«не замечено» — только когда это известно", () => {
  it("полная история без изменений", () => {
    const h = show(hist([item("FW-001", 30)]));
    expect(h).toContain(CALM);
    expect(h).not.toContain(PARTIAL);
  });

  it.each([
    ["урезана или строится", { truncated: true }],
    ["есть непрочитанные отчёты", { unread: [ago(1)] }],
    ["скрыты данные другой учётной записи", { other_account_data: true }],
    ["нет точки сравнения", { earliest_report_at: undefined }],
    ["служба видит, что часы переводили", { clock_changed: true }],
    ["первая проверка из будущего", { earliest_report_at: ago(-1) }],
  ])("%s", (_, o) => {
    for (const items of [[], [item("FW-001", 1)]]) {
      const h = show(hist(items, o));
      expect(h).toContain(PARTIAL);
      expect(h).not.toContain(CALM);
    }
  });

  it("часы перевели назад: время из будущего не выдаётся за изменение, и об этом сказано", () => {
    // Последняя: пропала «завтра», но есть в более поздней проверке с верным временем.
    for (const i of [item("FW-001", -1, -1), item("FW-001", 30, -1), item("FW-001", 30, 0, -1)]) {
      expect(got(hist([i]))).toEqual([]);
      expect(show(hist([i]))).toContain(`${PARTIAL}: часы компьютера менялись`);
      expect(show(hist([i]))).not.toContain(CALM);
    }
    // Расхождение в пределах запаса — не перевод часов.
    expect(show(hist([item("FW-001", 30, -1 / 1440)]))).not.toContain(PARTIAL);
  });

  it("история строится — причина в этом, а не в отсутствии проверок", () => {
    const h = show(hist([], { truncated: true, earliest_report_at: undefined }));
    expect(h).toContain(`${PARTIAL}: история ещё готовится.`);
    expect(h).not.toContain("нет сохранённой проверки");
  });

  it("без точки сравнения новым ничего не объявляется, пропавшее видно", () => {
    const o = { earliest_report_at: undefined };
    expect(got(hist([item("FW-001", 1), item("DEF-001", 5, 2, 1)], o))).toEqual(["DEF-001 Пропало"]);
  });

  it("история недоступна, связь заблокирована, загрузка", () => {
    for (const kind of ["unavailable", "foreign"] as const) expect(html({ kind })).toContain("неизвестно");
    for (const kind of ["unavailable", "foreign", "loading"] as const) expect(html({ kind })).not.toContain(CALM);
  });

  it("время первой проверки не строкой — ответ не принят", () => {
    const history = { ...hist([]), earliest_report_at: 1 };
    expect(parseHistory({ state: "history", history }).kind).toBe("unavailable");
  });
});

async function mount(el: React.ReactNode) {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => root.render(el));
  return {
    host,
    render: (next: React.ReactNode) => act(async () => root.render(next)),
    close: () => {
      act(() => root.unmount());
      host.remove();
    },
  };
}

describe("карточка на главной", () => {
  it("не больше пяти, остальное — переход в «Историю»; итог и оценка те же", async () => {
    const onHistory = vi.fn();
    const many = hist(Array.from({ length: 7 }, (_, i) => item(`R${i}`, i / 2 + 1)));
    const page = (h: History) => (
      <Dashboard
        service={{ text: "работает", alarm: false }}
        load={{ kind: "report", report: report() }}
        log={{ kind: "log", log: [] }}
        history={{ kind: "history", history: h }}
        onHistory={onHistory}
      />
    );
    const { host, close } = await mount(page(many));
    expect(host.querySelectorAll(".changes li")).toHaveLength(5);
    const more = [...host.querySelectorAll<HTMLButtonElement>(".changes button")].find((b) => b.textContent!.includes("ещё 2"))!;
    await act(() => userEvent.setup().click(more));
    expect(onHistory).toHaveBeenCalledOnce();
    const rest = (h: Element) => [".hero", ".home-score", ".home-main"].map((s) => h.querySelector(s)!.textContent);
    const before = rest(host);
    close();
    const calm = await mount(page(hist([])));
    expect(rest(calm.host)).toEqual(before);
    calm.close();
  });

  it("история запрашивается при открытии и после новой проверки; урезанная — ещё один раз", async () => {
    vi.useFakeTimers();
    const get = vi.fn(async (): Promise<HistoryLoad> => ({ kind: "history", history: hist([]) }));
    const { render, close } = await mount(<RecentChanges get={get} refresh="a" />);
    await render(<RecentChanges get={get} refresh="a" />);
    expect(get).toHaveBeenCalledTimes(1);
    get.mockResolvedValue({ kind: "history", history: hist([], { truncated: true }) });
    await render(<RecentChanges get={get} refresh="b" />);
    expect(get).toHaveBeenCalledTimes(2);
    await act(() => vi.advanceTimersByTimeAsync(60_000));
    expect(get).toHaveBeenCalledTimes(3);
    close();
  });
});
