// @vitest-environment jsdom
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, expect, it } from "vitest";
import { loadSettings } from "./notify";
import { Settings } from "./pages";

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
beforeEach(() => localStorage.clear());
afterEach(() => clearMocks());

const PHRASE =
  "Guardian не просит скачать или запустить файл по ссылке, с сайта или из уведомления: такое сообщение поддельное. " +
  "Исправления запускаются только из окна Guardian, а обновление — только из окна Guardian или установщиком, который вы сами скачали из " +
  "официального источника.";

async function open() {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => root.render(<Settings />));
  const close = () => {
    act(() => root.unmount());
    host.remove();
  };
  return { host, close };
}

it("переключатель — нативный чекбокс: управляется мышью и пробелом, выбор сохраняется", async () => {
  const { host, close } = await open();
  const box = host.querySelector<HTMLInputElement>('input[type="checkbox"]')!;
  const label = box.closest("label")!;
  const saved = () => Object.values(loadSettings())[0];
  const user = userEvent.setup();
  const initial = box.checked;

  await act(() => user.click(label));
  expect([box.checked, saved()]).toEqual([!initial, !initial]);

  act(() => box.focus());
  await act(() => user.keyboard(" "));
  expect([box.checked, saved()]).toEqual([initial, initial]);
  close();
});

it("тихие часы и частота сохраняются и уходят ядру; виден счётчик уведомлений", async () => {
  const sent: Record<string, unknown>[] = [];
  mockIPC((cmd, args) => {
    if (cmd !== "notify_prefs") return null;
    sent.push((args as { prefs: Record<string, unknown> }).prefs);
    return 7;
  });
  const { host, close } = await open();
  expect(host.textContent).toContain("Показано за последние 30 дней: 7");
  const user = userEvent.setup();
  const byLabel = <T extends HTMLElement>(text: string) =>
    [...host.querySelectorAll("label")].find((l) => l.textContent!.includes(text))!.querySelector<T>("input, select")!;
  const from = byLabel<HTMLSelectElement>("Начало");
  expect(from.disabled).toBe(true);
  await act(() => user.click(byLabel("Тихие часы")));
  expect(from.disabled).toBe(false);
  await act(() => user.selectOptions(from, "23"));
  await act(() => user.selectOptions(byLabel<HTMLSelectElement>("Окончание"), "7"));
  await act(() => user.selectOptions(byLabel<HTMLSelectElement>("Напоминать"), "1440"));
  const chosen = { quiet: true, quiet_from: 23, quiet_to: 7, gap_minutes: 1440 };
  expect(loadSettings()).toMatchObject(chosen);
  expect(sent.at(-1)).toMatchObject(chosen);
  close();
});

it("загрузка данных об уязвимостях: что уходит в сеть, включение и отзыв; без ответа службы — «неизвестно»", async () => {
  let on = false;
  const sent: string[] = [];
  mockIPC((cmd) => {
    if (cmd === "notify_prefs" || cmd === "update_status") return null;
    sent.push(cmd);
    if (cmd === "threat_data") return { state: on ? "on" : "off" };
    on = cmd === "threat_data_on";
    return { state: "done" };
  });
  const { host, close } = await open();
  expect(host.textContent).toContain("Список ваших программ не отправляется");
  expect(host.textContent).toContain("прокси-сервер требует вход, загрузка работать не будет");
  expect(host.textContent).toContain("в первый раз около 270 МБ, затем около 5 МБ в день.");
  expect(host.textContent).toContain("Если Windows сообщает, что подключение лимитное, большие файлы не загружаются.");
  expect(host.textContent).toContain("Загрузка выключена: запросов нет.");
  expect(host.textContent).toContain("На диске — примерно 180 МБ, со временем больше");
  const user = userEvent.setup();
  const button = (text: string) => [...host.querySelectorAll("button")].find((b) => b.textContent!.includes(text))!;
  await act(() => user.click(button("Разрешить")));
  expect(host.textContent).toContain("Загрузка разрешена.");
  await act(() => user.click(button("Запретить")));
  expect(host.textContent).toContain("Загрузка выключена: запросов нет.");
  expect(sent).toEqual(["threat_data", "threat_data_on", "threat_data", "threat_data_off", "threat_data"]);
  close();

  mockIPC(() => ({ state: "unavailable" }));
  const second = await open();
  expect(second.host.textContent).toContain("разрешена ли загрузка, неизвестно");
  expect(second.host.textContent).not.toContain("Загрузка выключена");
  second.close();
});

it("рядом с уведомлениями сказано, что сообщение с просьбой скачать — поддельное (УГ-17)", async () => {
  const { host, close } = await open();
  expect(host.querySelector('section[aria-labelledby="notify-h"]')!.textContent).toContain(PHRASE);
  close();
});

it("у автозагрузки сказано, чем грозит выключение (ревью #297); вне Tauri счётчика нет", async () => {
  const { host, close } = await open();
  expect(host.textContent).toContain("если выключить, о новых записях вы узнаете только с главной в течение суток");
  expect(host.textContent).not.toContain("Показано за последние");
  close();
});

it("«О программе»: лицензия, «как есть» и список сторонних компонентов", async () => {
  const { host, close } = await open();
  const text = host.textContent ?? "";
  expect(text).toContain("О программе");
  expect(text).toContain("Apache License 2.0");
  expect(text).toContain("«как есть», без каких-либо гарантий");
  expect(text).toContain("THIRD-PARTY-LICENSES.txt");
  close();
});
