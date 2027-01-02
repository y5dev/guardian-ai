// @vitest-environment jsdom
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { beforeAll, beforeEach, describe, expect, it } from "vitest";
import type { ReportFinding, Severity, ThreatSourceState } from "../../../packages/shared-types/src/generated";
import { report, vulnerabilitiesOf } from "./fixtures";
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

  it("уязвимые программы: первые 20, остальные по кнопке, не показанное посчитано; имя программы — текст", async () => {
    const vulnerabilities = vulnerabilitiesOf(25, 3);
    vulnerabilities.items[0].program = "<img src=x onerror=alert(1)>";
    const r = report({ status: "attention", vulnerabilities });
    const { host, close } = await open({ kind: "report", report: r });
    const rows = () => host.querySelectorAll('[aria-labelledby="vuln-h"] li').length;
    expect(host.textContent).toContain("Уязвимые программы: 28");
    expect(host.textContent).toContain("CVE-2026-0001, уже используется в атаках");
    expect(host.textContent).toContain("NVD: часть данных устарела");
    expect(host.querySelector("img")).toBeNull();
    expect(rows()).toBe(20);
    const more = [...host.querySelectorAll("button")].find((b) => b.textContent!.includes("Показать все (25)"))!;
    await act(() => userEvent.setup().click(more));
    expect(rows()).toBe(25);
    close();
    // Совет на главной ведёт к обновлению.
    expect(buildView(r).next.text).toContain("Обновите программы");
    // Скрытые данные другой учётной записи совет не заслоняют: о них говорит отдельная заметка.
    expect(buildView({ ...r, other_account_data: true }).next.text).toContain("Обновите программы");
  });

  // Только раздел уязвимостей: остальной экран к этим проверкам не относится.
  const section = (o: Parameters<typeof report>[0]) => {
    const html = renderToStaticMarkup(<Report service={svc} load={{ kind: "report", report: report(o) }} />);
    return new DOMParser().parseFromString(html, "text/html").querySelector('[aria-labelledby="vuln-h"]')!.textContent!;
  };
  const sources = (kev: ThreatSourceState, nvd: ThreatSourceState) => ({
    ...vulnerabilitiesOf(0),
    sources: [
      { source: "cisa_kev" as const, state: kev, ...(kev === "unavailable" ? {} : { as_of: "2026-11-02T12:00:00Z" }) },
      { source: "nvd" as const, state: nvd, ...(nvd === "unavailable" ? {} : { as_of: "2026-11-03T12:00:00Z" }) },
    ],
  });

  it("без согласия на загрузку (поля нет) раздел говорит, что данных нет, и не показывает «в порядке»", () => {
    const text = section({});
    expect(text).toContain("нет данных");
    expect(text).toContain("Настройки");
    expect(text).not.toMatch(/в порядке|Совпадений не найдено/);
    // Чужие данные служба из отчёта убирает: причина может быть и в этом.
    expect(section({ other_account_data: true })).toContain("другой учётной записи");
  });

  it("нет данных, данные устарели и совпадений нет — три разных состояния; дата данных показана", () => {
    const none = section({ vulnerabilities: sources("unavailable", "unavailable") });
    expect(none).toContain("Уязвимые программы: нет данных");
    const stale = section({ vulnerabilities: sources("expired", "unavailable") });
    expect(stale).toContain("Уязвимые программы: данные устарели");
    expect(stale).toContain("02.11.2026");
    for (const t of [none, stale]) expect(t).not.toContain("Совпадений не найдено");
    const clean = section({ vulnerabilities: sources("fresh", "fresh") });
    expect(clean).toContain("Уязвимые программы: 0");
    expect(clean).toContain("Это не значит, что уязвимостей нет");
    expect(clean).toContain("03.11.2026");
    expect(clean).not.toContain("не всё проверено");
    expect(section({ vulnerabilities: sources("fresh", "unavailable") })).toContain("не всё проверено");
  });

  it("совпадение с достоверностью low не выглядит подтверждённой уязвимостью", () => {
    const vulnerabilities = vulnerabilitiesOf(1);
    vulnerabilities.items[0] = { ...vulnerabilities.items[0], source: "cisa_kev", confidence: "low" };
    const text = section({ vulnerabilities });
    expect(text).toContain("Возможные совпадения: 1");
    expect(text).toContain("Не подтверждено: Example Editor");
    expect(text).not.toContain("Уязвимые программы");
    expect(text).not.toContain("уже используется в атаках");
    const next = buildView(report({ status: "attention", vulnerabilities })).next.text;
    expect(next).toContain("Возможные совпадения");
    expect(next).not.toContain("Обновите программы");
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
