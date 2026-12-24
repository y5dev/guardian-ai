import { readFileSync } from "node:fs";
import { runInNewContext } from "node:vm";
import { describe, expect, it } from "vitest";

type Hook = (m: unknown) => unknown;

function loadHook(): Hook {
  const src = readFileSync(new URL("../isolation/index.js", import.meta.url), "utf8");
  const window: { __TAURI_ISOLATION_HOOK__?: Hook } = {};
  runInNewContext(src, { window });
  return window.__TAURI_ISOLATION_HOOK__!;
}

const msg = (cmd: unknown, payload: unknown = {}) => ({ cmd, callback: 1, error: 2, payload, options: {} });

describe("isolation pattern: хук пропускает только перечень команд без аргументов", () => {
  const hook = loadHook();

  it("service_status без аргументов проходит без изменений", () => {
    const m = msg("service_status");
    expect(hook(m)).toBe(m);
    expect(hook(msg("service_status", undefined))).toBeTruthy();
  });

  it("latest_report, rescan и cancel_scan без аргументов проходят", () => {
    for (const c of ["latest_report", "rescan", "cancel_scan"]) {
      const m = msg(c);
      expect(hook(m)).toBe(m);
      expect(() => hook(msg(c, { path: "C:\\x" }))).toThrow();
    }
  });

  it("notify_change проходит только с одним category из перечня", () => {
    for (const c of ["defender", "firewall", "windows_update", "autostart"]) {
      const m = msg("notify_change", { category: c });
      expect(hook(m)).toBe(m);
    }
    for (const p of [undefined, {}, { category: "program" }, { category: "<b>x</b>" }, { category: 1 }, { category: "defender", title: "x" }, { title: "x" }, "defender", null, ["defender"]]) {
      expect(() => hook(msg("notify_change", p))).toThrow();
    }
  });

  it("исправление и журнал действий — только без аргументов: объект действия определяет помощник", () => {
    for (const c of ["enable_firewall", "action_log"]) {
      const m = msg(c);
      expect(hook(m)).toBe(m);
      for (const p of [{ profile: "Public" }, { action_id: "disable_firewall" }, ["firewall_domain"]])
        expect(() => hook(msg(c, p))).toThrow();
    }
    for (const cmd of ["apply_action", "disable_firewall", "run_command"]) expect(() => hook(msg(cmd))).toThrow();
  });

  it("удаление устройства — без аргументов; экспорт — только с настройками уведомлений из перечня (T-0044)", () => {
    const m = msg("forget_device");
    expect(hook(m)).toBe(m);
    expect(() => hook(msg("forget_device", { cloud: true }))).toThrow();
    const n = { defender: true, firewall: false, windows_update: true, autostart: false };
    const e = msg("export_data", { notifications: n });
    expect(hook(e)).toBe(e);
    for (const p of [
      undefined,
      {},
      { notifications: { ...n, program: true } },
      { notifications: { defender: true, firewall: true, windows_update: true } },
      { notifications: { ...n, defender: "yes" } },
      { notifications: n, path: "C:\\x.json" },
      { path: "C:\\x.json" },
      { notifications: [true, true, true, true] },
      { notifications: null },
    ])
      expect(() => hook(msg("export_data", p))).toThrow();
  });

  it("неизвестные, внутренние и плагинные команды отклоняются", () => {
    for (const cmd of ["run_action", "plugin:shell|execute", "plugin:fs|read_file", "plugin:event|listen", "", undefined, 1]) {
      expect(() => hook(msg(cmd))).toThrow();
    }
  });

  it("аргументы к команде отклоняются", () => {
    for (const p of [{ path: "C:\\x" }, [], [1], "x", 1, null]) {
      expect(() => hook(msg("service_status", p))).toThrow();
    }
  });

  it("не-объект отклоняется", () => {
    for (const m of [null, undefined, "service_status", 1]) {
      expect(() => hook(m)).toThrow();
    }
  });

  it("перечень совпадает с build.rs и capabilities", () => {
    const build = readFileSync(new URL("../src-tauri/build.rs", import.meta.url), "utf8");
    const caps = readFileSync(new URL("../src-tauri/capabilities/default.json", import.meta.url), "utf8");
    expect(build.replace(/\s+/g, "")).toContain('commands(&["service_status","latest_report","rescan","cancel_scan","notify_change","enable_firewall","action_log","export_data","forget_device",])');
    expect(JSON.parse(caps).permissions).toEqual(["allow-service-status", "allow-latest-report", "allow-rescan", "allow-cancel-scan", "allow-notify-change", "allow-enable-firewall", "allow-action-log", "allow-export-data", "allow-forget-device"]);
  });
});
