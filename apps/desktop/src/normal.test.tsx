// @vitest-environment jsdom
import { getByRole, getByText, queryByRole } from "@testing-library/dom";
import userEvent from "@testing-library/user-event";
import { act, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";
import type { ReportFinding, ScanReport, SecurityEvent } from "../../../packages/shared-types/src/generated";
import { loadNormal, normalKey, saveNormal } from "./normal";
import { observe } from "./notify";
import { Dashboard } from "./pages";
import { buildView } from "./report";

const svc = { text: "работает", alarm: false };
const id = (n: number) => `11111111-1111-4111-8111-${String(n).padStart(12, "0")}`;
const event = (n: number, o: Partial<SecurityEvent>): SecurityEvent => ({
  schema_version: "2.0",
  event_id: id(n),
  occurred_at: "2026-12-24T10:00:00Z",
  kind: "autostart_added",
  component: "autostart",
  severity: "info",
  anonymized: true,
  ...o,
});
const finding = (rule_id: string, severity: ReportFinding["severity"], n: number): ReportFinding => ({
  rule_id,
  severity,
  event_id: id(n),
  points: 0,
});
const report = (events: SecurityEvent[], findings: ReportFinding[]): ScanReport => ({
  schema_version: "2.0",
  report_id: "22222222-2222-4222-8222-222222222222",
  generated_at: "2026-12-24T10:00:00Z",
  score: 90,
  status: "attention",
  events,
  checked_components: ["defender", "firewall", "windows_update", "autostart"],
  incomplete_components: [],
  incomplete_reasons: [],
  findings,
  infection_assessment: "not_assessed",
});

const auto = (n: number, path: string, name = "upd") => event(n, { subject: { name, path } });
const net = (n: number, path?: string) =>
  event(n, {
    kind: "unusual_connection",
    component: "network",
    severity: "medium",
    subject: { name: "unsigned_unusual_outbound", path },
  });

const linked = report(
  [auto(1, "C:\\Temp\\u.exe"), net(2, "c:\\temp\\U.exe"), auto(3, "C:\\Temp\\other.exe", "other")],
  [finding("AUT-002", "info", 1), finding("NET-002", "medium", 2), finding("AUT-002", "info", 3)],
);

Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
let unmount = () => {};
const render = (node: ReactNode) => {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  act(() => root.render(node));
  unmount = () => {
    act(() => root.unmount());
    host.remove();
  };
  return host;
};

afterEach(() => {
  unmount();
  localStorage.clear();
});

describe("инциденты: признаки одного объекта — одна проблема", () => {
  it("связаны по пути без учёта регистра; главный — самый серьёзный, другой объект отдельно", () => {
    const v = buildView(linked);
    expect(v.problems.map((p) => [p.ruleId, p.related.map((x) => x.ruleId)])).toEqual([
      ["NET-002", ["AUT-002"]],
      ["AUT-002", []],
    ]);
    expect(v.more).toBe(0);
  });

  it("без пути признаки не связываются", () => {
    const r = report([net(1), net(2)], [finding("NET-002", "medium", 1), finding("NET-002", "medium", 2)]);
    expect(buildView(r).problems).toHaveLength(2);
  });
});

describe("«это нормально»", () => {
  const key = (r: ScanReport) => normalKey(r, r.findings[0]);

  it("нельзя отметить важное, непроверенное, угрозу и соединение без пути", () => {
    const one = (e: SecurityEvent, f: ReportFinding) => key(report([e], [f]));
    expect(one(auto(1, "C:\\a.exe"), finding("AUT-002", "info", 1))).not.toBeNull();
    expect(one(auto(1, "C:\\a.exe"), finding("FW-001", "high", 1))).toBeNull();
    expect(one(auto(1, "C:\\a.exe"), finding("X", "critical", 1))).toBeNull();
    expect(one(auto(1, "C:\\a.exe"), finding("CHK-101", "low", 1))).toBeNull();
    expect(one(event(1, { kind: "check_failed" }), finding("CHK-001", "medium", 1))).toBeNull();
    expect(one(event(1, { kind: "threat_detected" }), finding("THR", "low", 1))).toBeNull();
    expect(one(net(1), finding("NET-002", "medium", 1))).toBeNull();
    // Событие выпало при урезании — что именно отмечают, неизвестно.
    expect(one(auto(2, "C:\\a.exe"), finding("AUT-002", "info", 1))).toBeNull();
  });

  it("соединение: ключ не зависит от event_id и регистра пути, но другой путь или правило — другой ключ", () => {
    const k = (path: string, rule = "NET-002", n = 1) => key(report([net(n, path)], [finding(rule, "medium", n)]));
    expect(k("C:\\A.exe", "NET-002", 5)).toBe(k("c:\\a.exe"));
    expect(k("C:\\b.exe")).not.toBe(k("C:\\a.exe"));
    expect(k("C:\\a.exe", "NET-001")).not.toBe(k("C:\\a.exe"));
  });

  it("автозапуск и программа: отметка — только на эту замеченную запись (новая с тем же именем и путём видна)", () => {
    // Служба держит event_id записи, пока та новая; смена команды или повторное появление дают новый.
    const k = (n: number) => key(report([auto(n, "C:\\Windows\\System32\\rundll32.exe")], [finding("AUT-002", "info", n)]));
    expect(k(1)).toBe(k(1));
    expect(k(2)).not.toBe(k(1));
  });

  it("отмеченное уходит из списка и следующего шага, оценка и итог не меняются", () => {
    const before = buildView(linked);
    const v = buildView(linked, false, false, new Set([normalKey(linked, linked.findings[1])!]));
    expect(v.problems.map((p) => p.ruleId)).toEqual(["AUT-002", "AUT-002"]);
    expect(v.hidden).toBe(1);
    expect([v.score, v.verdict]).toEqual([before.score, before.verdict]);
    expect(v.next.text).not.toBe(before.next.text);
  });

  it("признаки заражения отметки не убирают", () => {
    const r = { ...linked, infection_assessment: "indicators_found" as const };
    const all = new Set(r.findings.map((f) => normalKey(r, f)!));
    expect(buildView(r, false, false, all).next.from).toBe("признаки заражения");
  });

  it("кнопка отмечает, отметка переживает перезапуск и снимается", async () => {
    const user = userEvent.setup();
    const r = report([auto(1, "C:\\Temp\\u.exe")], [finding("AUT-002", "info", 1)]);
    const dash = <Dashboard service={svc} load={{ kind: "report", report: r }} />;
    const button = (host: HTMLElement, name: RegExp) => queryByRole(host, "button", { name });
    let host = render(dash);
    await act(() => user.click(getByRole(host, "button", { name: /Это нормально/ })));
    expect(button(host, /Это нормально/)).toBeNull();
    expect(getByText(host, /Кроме отмеченного вами/)).toBeTruthy();
    unmount();
    host = render(dash);
    expect(button(host, /Это нормально/)).toBeNull();
    await act(() => user.click(getByRole(host, "button", { name: /Вернуть в список/ })));
    expect(button(host, /Это нормально/)).not.toBeNull();
    expect(loadNormal()).toEqual([]);
  });

  it("повреждённое хранилище — отметок нет; лишние поля и записи отбрасываются", () => {
    const get = (v: string) => loadNormal({ getItem: () => v });
    for (const bad of ["", "{", "{}", "[1,null,{}]", '[{"key":1,"title":"t"}]']) expect(get(bad), bad).toEqual([]);
    expect(get('[{"key":"k","title":"t","x":1}]')).toEqual([{ key: "k", title: "t" }]);
    let saved = "";
    saveNormal(Array.from({ length: 300 }, (_, i) => ({ key: `${i}`, title: "t" })), { setItem: (_, v) => (saved = v) });
    expect(get(saved)).toHaveLength(200);
  });

  it("отмеченная находка не глушит настоящее выключение, появившееся позже", () => {
    const on = { defender: true, firewall: true, windows_update: true, autostart: true };
    const fw = (n: number, severity: "medium" | "high") =>
      event(n, { kind: "protection_state_changed", component: "firewall", severity });
    const weak = report([fw(9, "medium")], [finding("FW-002", "medium", 9)]);
    const off = report([fw(9, "medium"), fw(8, "high")], [finding("FW-002", "medium", 9), finding("FW-001", "high", 8)]);
    const marked = new Set([normalKey(weak, weak.findings[0])!]);
    const first = observe(null, report([], []), on).mem;
    const quiet = observe(first, weak, on, marked);
    expect(quiet.fire).toEqual([]);
    expect(observe(quiet.mem, off, on, marked).fire).toEqual(["firewall"]);
  });

  it("уведомление об отмеченной записи автозагрузки и ослабленном брандмауэре не приходит", () => {
    const on = { defender: true, firewall: true, windows_update: true, autostart: true };
    const first = observe(null, report([], []), on).mem;
    const fw = event(9, { kind: "protection_state_changed", component: "firewall", severity: "medium" });
    const r = report([auto(1, "C:\\a.exe"), fw], [finding("AUT-002", "info", 1), finding("FW-002", "medium", 9)]);
    const marked = new Set(r.findings.map((f) => normalKey(r, f)!));
    expect(observe(first, r, on, marked).fire).toEqual([]);
    expect(observe(first, r, on).fire).toEqual(["firewall", "autostart"]);
  });
});
