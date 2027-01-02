// @vitest-environment jsdom
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import inventory from "../../../docs/data-inventory.json";
import { Privacy } from "./privacy";
import { cloudStatus, exportData, forgetDevice, parseCloud, parseExport, parseForget, type CloudState, type ExportReply, type ForgetReply } from "./service";

let root: Root;
beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
  clearMocks();
});

async function open(save = vi.fn(async (): Promise<ExportReply> => ({ state: "cancelled" })), forget = vi.fn(async (): Promise<ForgetReply> => "none"), cloud = vi.fn(async (): Promise<CloudState> => "off")) {
  const host = document.body.appendChild(document.createElement("div"));
  await act(async () => {
    root = createRoot(host);
    root.render(<Privacy save={save} forget={forget} cloud={cloud} />);
  });
  return { save, forget, cloud };
}

const text = () => document.body.textContent ?? "";
const button = (name: string) => [...document.querySelectorAll("button")].find((b) => b.textContent === name)!;
const click = async (name: string) => {
  await act(async () => {
    await userEvent.click(button(name));
  });
};

describe("экран «Приватность» (T-0044)", () => {
  it("облако выключено: ничего не уходит, переключатель выключен и недоступен", async () => {
    await open();
    expect(document.querySelector('[role="status"]')?.textContent).toBe("ничего");
    const sw = document.querySelector<HTMLInputElement>("#cloud-link")!;
    expect(sw.getAttribute("role")).toBe("switch");
    expect(sw.checked).toBe(false);
    expect(sw.disabled).toBe(true);
    expect(document.getElementById(sw.getAttribute("aria-describedby")!)?.textContent).toContain(
      "Облачная часть не подключена, данные не покидают устройство",
    );
    expect(document.querySelector('label[for="cloud-link"]')?.textContent).toContain("Связь с облаком");
  });

  const shown = () => {
    const sw = document.querySelector<HTMLInputElement>("#cloud-link")!;
    return { sent: document.querySelector('[role="status"]')?.textContent, on: sw.checked, label: sw.parentElement?.textContent?.trim(), note: document.getElementById("cloud-note")?.textContent ?? "" };
  };

  it("облако включено: экран говорит, что уходит, и не утверждает, что данные не покидают устройство (T-0159)", async () => {
    await open(undefined, undefined, vi.fn(async (): Promise<CloudState> => "on"));
    expect(shown()).toMatchObject({ sent: "служебные данные", on: true, label: "включена" });
    expect(shown().note).toContain("версию Guardian");
    expect(shown().note).toContain("События и результаты проверок не отправляются");
    expect(text()).not.toContain("аналитика");
    expect(text()).not.toContain("не покидают устройство");
    expect(text()).not.toContain("выключена");
  });

  it("облако работает, согласия нет — ничего не уходит; состояние не узнали — «неизвестно», а не «ничего»", async () => {
    await open(undefined, undefined, vi.fn(async (): Promise<CloudState> => "no_consent"));
    expect(shown()).toMatchObject({ sent: "ничего", on: false, label: "выключена" });
    expect(shown().note).toContain("согласия на облако нет");
    act(() => root.unmount());
    document.body.replaceChildren();
    await open(undefined, undefined, vi.fn(async (): Promise<CloudState> => "unknown"));
    expect(shown()).toMatchObject({ sent: "неизвестно", on: false, label: "состояние неизвестно" });
  });

  it("отзыв не завершён: экран это показывает, пока служба не подтвердит (T-0159)", async () => {
    vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
    try {
      let state: CloudState = "on";
      const forget = vi.fn(async (): Promise<ForgetReply> => ((state = "revoke_pending"), state));
      await open(undefined, forget, vi.fn(async () => state));
      await click("Удалить устройство из облака…");
      await click("Удалить");
      expect(text()).toContain("Отзыв в облаке ещё не выполнен");
      expect(text()).not.toContain("Готово");
      expect(shown()).toMatchObject({ sent: "только запрос на отзыв", on: false });
      state = "no_consent";
      await act(async () => void (await vi.advanceTimersByTimeAsync(10_000)));
      expect(text()).not.toContain("Отзыв в облаке ещё не выполнен");
      expect(shown()).toMatchObject({ sent: "ничего", on: false });
    } finally {
      vi.useRealTimers();
    }
  });

  it("перечень данных — из каталога: каждая запись в своей группе по leaves_device, плюс «не собирается никогда»", async () => {
    await open();
    const groups = [...document.querySelectorAll("#catalog-h ~ div")];
    expect(groups.map((g) => g.querySelector("h3")?.textContent)).toEqual([
      "Может уйти только с вашего согласия",
      "Учётные данные для облака",
      "Только проверка подписи при установке обновления",
      "Не покидает этот компьютер",
    ]);
    const shown = groups.map((g) => [...g.querySelectorAll("li")].map((li) => li.textContent));
    for (const [i, leaves] of ["on_consent", "credential_to_cloud", "revocation_on_consent", "never"].entries())
      expect(shown[i]).toEqual(inventory.entries.filter((e) => e.leaves_device === leaves).map((e) => e.title));
    expect(shown.flat()).toHaveLength(inventory.entries.length);
    for (const t of inventory.not_collected) expect(text()).toContain(t);
  });

  it("экспорт — только после подтверждения с предупреждением; отмена ничего не делает", async () => {
    const { save } = await open(vi.fn(async (): Promise<ExportReply> => ({ state: "saved", reports: 12, files: 13, unreadable: 1 })));
    await click("Выгрузить данные…");
    const dlg = document.querySelector('[role="group"][aria-label="Подтверждение выгрузки"]')!;
    expect(dlg.textContent).toContain("карта слабых мест");
    expect(dlg.textContent).toContain("смогут прочитать ваши программы");
    await click("Отмена");
    expect(save).not.toHaveBeenCalled();
    await click("Выгрузить данные…");
    await click("Выбрать файл и сохранить");
    expect(save).toHaveBeenCalledTimes(1);
    expect(text()).toContain("Отчётов в выгрузке: 12");
    expect(text()).toContain("Не удалось прочитать файлов истории: 1");
  });

  it("удаление устройства — только после подтверждения; итог словами по коду", async () => {
    const { forget } = await open(undefined, vi.fn(async (): Promise<ForgetReply> => "forgotten"));
    await click("Удалить устройство из облака…");
    expect(forget).not.toHaveBeenCalled();
    expect(text()).toContain("История проверок, журнал и настройки останутся");
    await click("Удалить");
    expect(forget).toHaveBeenCalledTimes(1);
    expect(text()).toContain("учётные данные облака удалены с этого компьютера");
  });
});

describe("ответы ядра на экспорт и удаление", () => {
  it("неизвестное и не по форме — не «готово»", () => {
    expect(parseForget({ state: "forgotten" })).toBe("forgotten");
    expect(parseForget({ state: "revoke_pending" })).toBe("revoke_pending");
    for (const s of ["off", "no_consent", "on", "revoke_pending", "unknown"]) expect(parseCloud({ state: s })).toBe(s);
    for (const raw of [null, {}, { state: "unavailable" }, { state: "foreign" }, "off"]) expect(parseCloud(raw)).toBe("unknown");
    for (const raw of [null, {}, { state: "deleted" }, "forgotten"]) expect(parseForget(raw)).toBe("unavailable");
    expect(parseExport({ state: "saved", reports: 1, files: 1, unreadable: 0 })).toEqual({ state: "saved", reports: 1, files: 1, unreadable: 0 });
    for (const raw of [{ state: "saved" }, { state: "saved", reports: -1, files: 1, unreadable: 0 }, { state: "saved", reports: "1", files: 1, unreadable: 0 }, null, { state: "ok" }])
      expect(parseExport(raw)).toEqual({ state: "failed" });
    expect(parseExport({ state: "cancelled" })).toEqual({ state: "cancelled" });
  });

  it("экспорт уходит в ядро без аргументов; сбой вызова — «failed»/«unavailable»", async () => {
    const calls: [string, unknown][] = [];
    mockIPC((cmd, args) => {
      calls.push([cmd, args]);
      if (cmd === "forget_device" || cmd === "cloud_status") throw new Error("x");
      return { state: "cancelled" };
    });
    expect(await exportData()).toEqual({ state: "cancelled" });
    expect(calls).toEqual([["export_data", {}]]);
    expect(await forgetDevice()).toBe("unavailable");
    expect(await cloudStatus()).toBe("unknown");
  });
});
