// @vitest-environment jsdom
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, it, vi } from "vitest";
import inventory from "../../../docs/data-inventory.json";
import { Privacy } from "./privacy";
import { exportData, forgetDevice, parseExport, parseForget, type ExportReply, type ForgetReply } from "./service";

let root: Root;
beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterEach(() => {
  act(() => root.unmount());
  document.body.replaceChildren();
  clearMocks();
});

async function open(save = vi.fn(async (): Promise<ExportReply> => ({ state: "cancelled" })), forget = vi.fn(async (): Promise<ForgetReply> => "none")) {
  const host = document.body.appendChild(document.createElement("div"));
  await act(async () => {
    root = createRoot(host);
    root.render(<Privacy save={save} forget={forget} />);
  });
  return { save, forget };
}

const text = () => document.body.textContent ?? "";
const button = (name: string) => [...document.querySelectorAll("button")].find((b) => b.textContent === name)!;
const click = async (name: string) => {
  await act(async () => {
    await userEvent.click(button(name));
  });
};

describe("экран «Приватность» (T-0044)", () => {
  it("сейчас ничего не уходит, статистика не собирается: переключателя аналитики нет", async () => {
    await open();
    expect(document.querySelector('[role="status"]')?.textContent).toBe("ничего");
    const sent = document.querySelector("#sent-h")!.parentElement!;
    expect(sent.querySelector('[role="note"]')?.textContent).toContain("Guardian не собирает статистику использования");
    expect(sent.querySelector('[role="note"]')?.textContent).toContain("Облачная часть не подключена, данные не покидают устройство");
    expect(document.querySelector('input, [role="switch"]')).toBeNull();
    expect(text()).not.toMatch(/аналитик/i);
  });

  it("перечень данных — из каталога: каждая запись в своей группе по leaves_device, плюс «не собирается никогда»", async () => {
    await open();
    const groups = [...document.querySelectorAll("#catalog-h ~ div")];
    expect(groups.map((g) => g.querySelector("h3")?.textContent)).toEqual([
      "Может уйти только с вашего согласия",
      "Учётные данные для облака",
      "Только проверка подписи при установке обновления",
      "Загружается с вашего согласия",
      "Не покидает этот компьютер",
    ]);
    const shown = groups.map((g) => [...g.querySelectorAll("li")].map((li) => li.textContent));
    for (const [i, leaves] of ["on_consent", "credential_to_cloud", "revocation_on_consent", "download_on_consent", "never"].entries())
      expect(shown[i]).toEqual(inventory.entries.filter((e) => e.leaves_device === leaves).map((e) => e.title));
    expect(shown.flat()).toHaveLength(inventory.entries.length);
    for (const t of inventory.not_collected) expect(text()).toContain(t);
  });

  it("загрузка CISA и NVD: что видят сайты и состояние согласия; без ответа службы — «неизвестно»", async () => {
    for (const [state, expected] of [
      ["on", "Сейчас загрузка списков уязвимостей разрешена"],
      ["off", "Сейчас загрузка списков уязвимостей выключена: запросов нет"],
      ["unavailable", "разрешена ли загрузка списков уязвимостей, неизвестно"],
    ]) {
      mockIPC((cmd) => (cmd === "threat_data" ? { state } : null));
      await open();
      const group = [...document.querySelectorAll("#catalog-h ~ div")].find((g) => g.textContent!.includes("CISA"))!;
      expect(group.textContent).toContain("сайты источников видят IP-адрес, время и имя программы в запросе файлов");
      expect(group.querySelector('[role="status"]')?.textContent).toContain(expected);
      act(() => root.unmount());
      document.body.replaceChildren();
    }
    await open();
  });

  it("обновления (DI-027): запись в группе загрузок, своё согласие, сейчас запросов нет", async () => {
    await open();
    const group = [...document.querySelectorAll("#catalog-h ~ div")].find((g) => g.textContent!.includes("обновления Guardian"))!;
    const entry = inventory.entries.find((e) => e.id === "DI-027")!;
    expect([...group.querySelectorAll("li")].map((li) => li.textContent)).toContain(entry.title);
    expect(group.textContent).toContain("у каждого своё согласие в окне Windows");
    expect(group.textContent).toContain("обновления Guardian с GitHub");
    expect(group.textContent).toContain("Обновления сейчас не запрашиваются: в этой сборке ещё нет ключей");
    expect(group.textContent).not.toContain("адрес сервера");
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
      if (cmd === "forget_device") throw new Error("x");
      return { state: "cancelled" };
    });
    expect(await exportData()).toEqual({ state: "cancelled" });
    expect(calls).toEqual([["export_data", {}]]);
    expect(await forgetDevice()).toBe("unavailable");
  });
});
