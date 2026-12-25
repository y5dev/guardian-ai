// @vitest-environment jsdom
// T-0040: окно не решает, о чём уведомлять; оно присылает настройки и открывает «Главные проблемы» по нажатию.
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { App } from "./App";
import { report } from "./fixtures";
import { loadNormal, normalKey, saveNormal } from "./normal";

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
beforeEach(() => localStorage.clear());
afterEach(() => clearMocks());

const tick = () => act(async () => new Promise((r) => setTimeout(r, 0)));

async function launch() {
  const calls: string[] = [];
  mockIPC((cmd) => {
    calls.push(cmd);
    if (cmd === "service_status") return "running";
    if (cmd === "notify_prefs") return 0;
    return { state: "report", report: report({ findings: [{ rule_id: "DEF-001", severity: "high", points: 30 }] }) };
  });
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => root.render(<App />));
  await tick();
  const close = () => {
    act(() => root.unmount());
    host.remove();
  };
  return { calls, host, close };
}

describe("окно и уведомления", () => {
  it("при запуске ядру уходят настройки — до первого запроса отчёта; решения окно не принимает", async () => {
    const { calls, close } = await launch();
    expect(calls.indexOf("notify_prefs")).toBeLessThan(calls.indexOf("latest_report"));
    expect(calls).not.toContain("notify_change");
    close();
  });

  it("старый список объявленного (guardian.notified.v1) удаляется при запуске", async () => {
    localStorage.setItem("guardian.notified.v1", '["a"]');
    const { close } = await launch();
    expect(localStorage.getItem("guardian.notified.v1")).toBeNull();
    close();
  });

  it("нажатие на уведомление открывает главные проблемы и берёт свежий отчёт", async () => {
    const { calls, host, close } = await launch();
    const settings = [...host.querySelectorAll("nav button")].find((b) => b.textContent === "Настройки")!;
    await act(() => userEvent.setup().click(settings));
    expect(host.querySelector("#top-h")).toBeNull();
    const before = calls.filter((c) => c === "latest_report").length;
    for (let i = 0; i < 2; i++) {
      await act(async () => {
        window.location.hash = "problems";
      });
      await tick();
      expect(window.location.hash).toBe("");
    }
    expect(host.querySelector("#top-h")?.textContent).toBe("Главные проблемы");
    expect(calls.filter((c) => c === "latest_report").length).toBe(before + 2);
    close();
  });
  it("отметка, чья находка пропадала после неё (по истории), уходит из списка для ядра", async () => {
    const findings = [
      { rule_id: "WU-001", severity: "medium" as const, points: 5, component: "windows_update" as const },
      { rule_id: "DEF-009", severity: "low" as const, points: 1, component: "defender" as const },
    ];
    // Обе находки есть в текущем отчёте: по нему одному отметки остались бы.
    const now = report({ findings });
    const [gone, kept] = findings.map((f) => normalKey(now, f)!);
    saveNormal([gone, kept].map((key) => ({ key, title: "t", at: "2026-12-10T00:00:00.000Z" })));
    const seen = { first_seen: "2026-12-01T10:00:00Z", last_seen: "2026-12-20T10:05:00Z" };
    const items = [{ finding: findings[0], ...seen, gone_at: "2026-12-15T10:00:00Z" }, { finding: findings[1], ...seen }];
    const sent: string[][] = [];
    mockIPC((cmd, args) => {
      if (cmd === "service_status") return "running";
      if (cmd === "history") return { state: "history", history: { items, unread: [], truncated: false } };
      if (cmd === "notify_prefs") {
        sent.push((args as { prefs: { normal: string[] } }).prefs.normal);
        return 0;
      }
      return { state: "report", report: now };
    });
    const host = document.body.appendChild(document.createElement("div"));
    const root = createRoot(host);
    await act(async () => root.render(<App />));
    await tick();
    expect(sent[0]).toEqual([gone, kept]);
    expect(sent.at(-1)).toEqual([kept]);
    expect(loadNormal().map((m) => m.key)).toEqual([kept]);
    act(() => root.unmount());
    host.remove();
  });
});
