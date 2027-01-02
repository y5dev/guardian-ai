// @vitest-environment jsdom
import { getByRole, getByText, queryByRole } from "@testing-library/dom";
import userEvent from "@testing-library/user-event";
import { act, type ReactNode } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, describe, expect, it } from "vitest";
import type { ReportFinding, ScanReport, SecurityEvent } from "../../../packages/shared-types/src/generated";
import { expire, loadNormal, normalKey, saveNormal, syncNormal } from "./normal";
import { Dashboard } from "./pages";
import markKeys from "../../../packages/notify/tests/mark_keys.json";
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
  generated_at: new Date().toISOString(),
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
    const key = (parts: unknown) => JSON.stringify(parts);
    const good = key(["autostart", "AUT-002", "info", "x", "", "e"]);
    // Ключи, которые normalKey вернуть не может.
    for (const k of [
      "",
      "k",
      "{}",
      key([]),
      key(["autostart", "AUT-002", "info"]),
      key(["autostart", "AUT-002", "high", "x", "", ""]),
      key(["firewall", "FW-002", "medium", "x", "", ""]),
      key(["defender", "CHK-100", "low", "", "", ""]),
      key(["nope", "AUT-002", "info", "x", "", ""]),
      key(["autostart", "AUT-002", "info", "x", "", 1]),
    ])
      expect(get(JSON.stringify([{ key: k, title: "t" }])), k).toEqual([]);
    expect(get(JSON.stringify([{ key: good, title: "t", x: 1 }]))).toEqual([{ key: good, title: "t" }]);
    let saved = "";
    const many = Array.from({ length: 300 }, (_, i) => ({ key: key(["autostart", "AUT-002", "info", `${i}`, "", ""]), title: "t" }));
    saveNormal(many, { setItem: (_, v) => (saved = v) });
    expect(get(saved)).toHaveLength(200);
  });

  it("брандмауэр отметить нельзя: «входящие разрешены», ставшее «профиль выключен», видно и уведомляет", () => {
    const fw = event(9, {
      kind: "protection_state_changed",
      component: "firewall",
      severity: "medium",
      subject: { name: "Private" },
    });
    for (const rule of ["FW-002", "FW-004", "FW-005", "SS-001", "SS-002", "CHK-005"]) {
      const r = report([fw], [finding(rule, "medium", 9)]);
      expect(normalKey(r, r.findings[0]), rule).toBeNull();
    }
    // Старая отметка с тем же правилом и профилем (если бы она была) тоже ничего не скрывает.
    const r = report([fw], [finding("FW-002", "medium", 9)]);
    const stale = new Set([JSON.stringify(["FW-002", "medium", "Private", "", ""])]);
    expect(buildView(r, false, false, stale).problems).toHaveLength(1);
  });

  it("ключ отметки — та же строка, что строит ядро для уведомлений (packages/notify)", () => {
    const e = event(1, { subject: { name: "Updater", path: "C:\\Apps\\Up.exe" } });
    const r = report([e], [finding("AUT-002", "info", 1)]);
    expect(normalKey(r, r.findings[0])).toBe(`["autostart","AUT-002","info","Updater","c:\\\\apps\\\\up.exe","${id(1)}"]`);
  });

  it("общие с ядром ключи отметок (packages/notify/tests/mark_keys.json)", () => {
    expect(markKeys.length).toBeGreaterThan(0);
    for (const m of markKeys) {
      const r = report([m.event as SecurityEvent], [m.finding as ReportFinding]);
      expect(normalKey(r, r.findings[0])).toBe(m.key);
    }
  });

  it("метка с пустым ключом не прячет неотмечаемое: из списка", () => {
    const threat = event(2, { kind: "threat_detected", component: "defender", severity: "low" });
    const r = report([auto(1, "C:\\a.exe"), threat], [finding("AUT-002", "high", 1), finding("THR", "low", 2)]);
    const empty = new Set([""]);
    const v = buildView(r, false, false, empty);
    expect(v.problems.map((p) => p.ruleId)).toEqual(["AUT-002", "THR"]);
    expect(v.hidden).toBe(0);
  });
});

describe("SmartScreen: отметить можно только SS-003", () => {
  const ss = (n: number, rule: string, severity: ReportFinding["severity"], name: string) =>
    [
      event(n, { kind: "protection_state_changed", component: "smartscreen", severity, subject: { name } }),
      finding(rule, severity, n),
    ] as const;
  const edge = ss(11, "SS-003", "medium", "smartscreen_edge_off_policy");
  const apps = ss(12, "SS-001", "high", "smartscreen_off_policy");
  const machine = ss(13, "SS-002", "high", "smartscreen_off_machine");
  /** Отчёт службы: `read` — настройки компьютера прочитаны целиком; «проверен» SmartScreen не бывает. */
  const rep = (found: (readonly [SecurityEvent, ReportFinding])[], read = true): ScanReport => ({
    ...report(
      found.map((x) => x[0]),
      found.map((x) => x[1]),
    ),
    incomplete_components: ["smartscreen"],
    incomplete_reasons: read ? [{ component: "smartscreen", reason: "user_profile_unread" }] : [],
  });
  const off = rep([edge]);
  const key = normalKey(off, off.findings[0])!;

  it("отмеченная SS-003 не показывается и не даёт рекомендаций", () => {
    const v = buildView(off, false, false, new Set([key]));
    expect(v.problems).toEqual([]);
    expect(v.hidden).toBe(1);
    expect(v.next.text).not.toBe(buildView(off).next.text);
  });

  it("появилась SS-001 или SS-002 — предупреждение есть", () => {
    for (const other of [apps, machine]) {
      const v = buildView(rep([edge, other]), false, false, new Set([key]));
      expect(v.problems.map((p) => p.ruleId)).toEqual([other[1].rule_id]);
    }
  });

  it("SS-001, SS-002 и CHK-005 не отметить и ключом, записанным в хранилище вручную", () => {
    const chk = ss(14, "CHK-005", "medium", "smartscreen");
    for (const [e, f] of [apps, machine, chk]) {
      const r = rep([[e, f]]);
      expect(normalKey(r, r.findings[0]), f.rule_id).toBeNull();
      for (const severity of [f.severity, "medium"]) {
        const forged = JSON.stringify(["smartscreen", f.rule_id, severity, e.subject!.name, "", ""]);
        localStorage.setItem("guardian.normal.v1", JSON.stringify([{ key: forged, title: "t" }]));
        expect(loadNormal(), forged).toEqual([]);
        expect(buildView(r, false, false, new Set([forged])).problems).toHaveLength(1);
      }
    }
  });

  it("политика прочитана и SmartScreen включён — отметка снята, новое выключение видно; не прочиталась — остаётся", () => {
    saveNormal([{ key, title: "t" }]);
    expect(syncNormal(off)).toHaveLength(1);
    expect(syncNormal(rep([], false))).toHaveLength(1);
    expect(syncNormal(rep([]))).toEqual([]);
    expect(loadNormal()).toEqual([]);
    const host = render(<Dashboard service={svc} load={{ kind: "report", report: off }} />);
    expect(queryByRole(host, "button", { name: /Это нормально/ })).not.toBeNull();
  });
});

describe("отметка снимается, когда находка пропала из проверенного", () => {
  const tamper = event(7, {
    kind: "protection_state_changed",
    component: "defender",
    severity: "medium",
    subject: { name: "defender_tamper_off" },
  });
  const weak = report([tamper], [finding("DEF-005", "medium", 7)]);
  const mark = () => {
    const marks = [{ key: normalKey(weak, weak.findings[0])!, title: "t" }];
    saveNormal(marks);
    return marks;
  };

  it("пропала и появилась снова — снова видна (в окне и в памяти)", () => {
    mark();
    expect(syncNormal(weak)).toHaveLength(1);
    expect(syncNormal(report([], []))).toEqual([]);
    expect(loadNormal()).toEqual([]);
    const host = render(<Dashboard service={svc} load={{ kind: "report", report: weak }} />);
    expect(queryByRole(host, "button", { name: /Это нормально/ })).not.toBeNull();
  });

  it("окно само не показывает пропавшую метку", () => {
    mark();
    const host = render(<Dashboard service={svc} load={{ kind: "report", report: report([], []) }} />);
    expect(queryByRole(host, "button", { name: /Вернуть в список/ })).toBeNull();
  });

  it("компонент не проверен полностью или отчёт урезан — отметка остаётся", () => {
    const marks = mark();
    const gone = report([], []);
    expect(expire(marks, { ...gone, checked_components: ["firewall"] })).toEqual(marks);
    expect(expire(marks, { ...gone, truncated: true })).toEqual(marks);
    expect(expire(marks, { ...gone, other_account_data: true })).toEqual(marks);
    expect(expire(marks, gone)).toEqual([]);
  });
});
