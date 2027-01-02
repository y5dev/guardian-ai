// @vitest-environment jsdom
// Окну остаются только настройки уведомлений (T-0040): решение принимает ядро, его тесты — packages/notify.
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { CATEGORIES, DEFAULT_SETTINGS, loadSettings, saveSettings, syncPrefs } from "./notify";

const store = () => {
  const m = new Map<string, string>();
  return { getItem: (k: string) => m.get(k) ?? null, setItem: (k: string, v: string) => void m.set(k, v) };
};

beforeEach(() => localStorage.clear());
afterEach(() => clearMocks());

describe("настройки уведомлений", () => {
  it("по умолчанию категории включены, тихие часы выключены; мусор в хранилище — тоже значения по умолчанию", () => {
    expect(loadSettings(store())).toEqual(DEFAULT_SETTINGS);
    expect(DEFAULT_SETTINGS).toEqual({
      defender: true,
      firewall: true,
      smartscreen: true,
      windows_update: true,
      autostart: true,
      programs: true,
      quiet: false,
      quiet_from: 22,
      quiet_to: 8,
      gap_minutes: 10,
    });
    for (const raw of ["{", "null", "[]", '"x"', '{"defender":0,"quiet":1,"quiet_from":24,"quiet_to":1.5,"gap_minutes":1}']) {
      expect(loadSettings({ getItem: () => raw })).toEqual(DEFAULT_SETTINGS);
    }
  });

  it("настройки прежней версии и выбранные значения читаются", () => {
    expect(loadSettings({ getItem: () => '{"firewall":false}' })).toEqual({ ...DEFAULT_SETTINGS, firewall: false });
    // T-0157: файл прежней версии без новой настройки — она включена; выключенная читается.
    expect(loadSettings({ getItem: () => '{"autostart":false}' }).programs).toBe(true);
    expect(loadSettings({ getItem: () => '{"programs":false}' }).programs).toBe(false);
    const s = store();
    const chosen = { ...DEFAULT_SETTINGS, quiet: true, quiet_from: 0, quiet_to: 23, gap_minutes: 1440 as const };
    saveSettings(chosen, s);
    expect(loadSettings(s)).toEqual(chosen);
  });

  it("хранилища нет или оно падает — без исключений", () => {
    expect(loadSettings(undefined)).toEqual(DEFAULT_SETTINGS);
    expect(() => saveSettings(DEFAULT_SETTINGS, { setItem: () => { throw new Error("quota"); } })).not.toThrow();
    expect(CATEGORIES).toHaveLength(6);
  });

  it("ядру уходят настройки и только ключи отметок; в ответ — число уведомлений", async () => {
    const sent: unknown[] = [];
    mockIPC((cmd, args) => {
      sent.push([cmd, args]);
      return 3;
    });
    const key = JSON.stringify(["autostart", "AUT-002", "info", "a", "c:\\a.exe", "x"]);
    localStorage.setItem("guardian.normal.v1", JSON.stringify([{ key, title: "Новая запись", object: "a" }]));
    expect(await syncPrefs()).toBe(3);
    expect(sent).toEqual([["notify_prefs", { prefs: { ...DEFAULT_SETTINGS, normal: [key] } }]]);
  });

  it("вне Tauri или при сбое — null, без исключений", async () => {
    mockIPC(() => {
      throw new Error("no");
    });
    expect(await syncPrefs()).toBeNull();
  });
});
