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

  it("notify_prefs проходит только с настройками по форме", () => {
    const prefs = {
      defender: true,
      firewall: false,
      smartscreen: true,
      windows_update: true,
      autostart: true,
      programs: false,
      quiet: true,
      quiet_from: 22,
      quiet_to: 8,
      gap_minutes: 60,
      normal: ['["autostart"]'],
    };
    const m = msg("notify_prefs", { prefs });
    expect(hook(m)).toBe(m);
    const bad = [
      undefined,
      {},
      { prefs: null },
      { prefs: [] },
      { prefs, title: "x" },
      { category: "defender" },
      ...[
        { title: "x" },
        { defender: "yes" },
        { quiet_from: "22" },
        { quiet_to: 1.5 },
        { gap_minutes: -1 },
        { normal: [1] },
        { normal: "x" },
        { normal: Array(201).fill("x") },
        { normal: ["x".repeat(2001)] },
      ].map((o) => ({ prefs: { ...prefs, ...o } })),
    ];
    for (const p of bad) expect(() => hook(msg("notify_prefs", p)), JSON.stringify(p)).toThrow();
    expect(() => hook(msg("notify_change", { category: "defender" }))).toThrow();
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

  it("удаление устройства и экспорт — без аргументов: путь и настройки берёт ядро (T-0044)", () => {
    for (const cmd of ["forget_device", "export_data"]) {
      const m = msg(cmd);
      expect(hook(m)).toBe(m);
      for (const p of [
        { cloud: true },
        { path: "C:\\x.json" },
        { notifications: { defender: true, firewall: true, windows_update: true, autostart: true } },
        [],
        null,
      ])
        expect(() => hook(msg(cmd, p))).toThrow();
    }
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
    expect(build.replace(/\s+/g, "")).toContain('commands(&["service_status","latest_report","rescan","cancel_scan","notify_prefs","enable_firewall","action_log","history","clear_history","export_data","forget_device","threat_data","threat_data_on","threat_data_off","update_status","update_checks_on","update_checks_off","update_install",])');
    expect(JSON.parse(caps).permissions).toEqual(["allow-service-status", "allow-latest-report", "allow-rescan", "allow-cancel-scan", "allow-notify-prefs", "allow-enable-firewall", "allow-action-log", "allow-history", "allow-clear-history", "allow-export-data", "allow-forget-device", "allow-threat-data", "allow-threat-data-on", "allow-threat-data-off", "allow-update-status", "allow-update-checks-on", "allow-update-checks-off", "allow-update-install"]);
  });
});
