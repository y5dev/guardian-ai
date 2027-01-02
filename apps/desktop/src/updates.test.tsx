// @vitest-environment jsdom
// T-0117: вопрос о проверке обновлений, настройка и установка только с согласия.
import userEvent from "@testing-library/user-event";
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, expect, it } from "vitest";
import { parseUpdates } from "./service";
import { UpdateNotice, UpdateSettings } from "./updates";

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
beforeEach(() => localStorage.clear());
afterEach(() => clearMocks());

/** Подделка ядра: состояние обновлений и журнал вызванных команд. */
function core(status: object, reply = "done") {
  const called: string[] = [];
  mockIPC((cmd) => {
    called.push(cmd);
    if (cmd === "update_status") return status;
    if (cmd === "update_checks_on") status = { state: "on", result: "unconfirmed" };
    return { state: reply };
  });
  return called;
}
const commands = (called: string[]) => called.filter((c) => c !== "update_status");

async function open(node: React.ReactNode) {
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => root.render(node));
  const click = async (text: string) => {
    const b = [...host.querySelectorAll("button")].find((x) => x.textContent === text);
    if (!b) throw new Error(`нет кнопки «${text}»: ${host.textContent}`);
    await act(() => userEvent.setup().click(b));
  };
  const close = () => {
    act(() => root.unmount());
    host.remove();
  };
  return { host, click, close };
}

const ASK = "Разрешить проверку обновлений?";
const OFF = { state: "off", result: "unconfirmed" };

it.each([
  ["Не разрешать", []],
  ["Разрешить…", ["update_checks_on"]],
])("вопрос задаётся ровно один раз: ответ «%s»", async (answer, sent) => {
  const called = core(OFF);
  const first = await open(<UpdateNotice />);
  expect(first.host.textContent).toContain(ASK);
  expect(commands(called)).toEqual([]);
  await first.click(answer);
  expect(commands(called)).toEqual(sent);
  expect(first.host.textContent).not.toContain(ASK);
  first.close();

  core(OFF);
  const again = await open(<UpdateNotice />);
  expect(again.host.textContent).toBe("");
  again.close();
});

it("отказ: приложение прямо пишет, что обновления не проверяются; окна UAC нет", async () => {
  const called = core(OFF);
  const v = await open(<UpdateNotice />);
  await v.click("Не разрешать");
  expect(v.host.textContent).toContain("Обновления не проверяются");
  expect(commands(called)).toEqual([]);
  v.close();
});

it("ответ меняется в настройках: разрешить и запретить", async () => {
  const called = core(OFF);
  const v = await open(<UpdateSettings />);
  expect(v.host.textContent).toContain("Обновления не проверяются");
  await v.click("Разрешить проверку…");
  expect(commands(called)).toEqual(["update_checks_on"]);
  await v.click("Запретить проверку…");
  expect(commands(called)).toEqual(["update_checks_on", "update_checks_off"]);
  v.close();

  // Ответ дан в настройках — при следующем запуске вопроса нет.
  core(OFF);
  const again = await open(<UpdateNotice />);
  expect(again.host.textContent).toBe("");
  again.close();
});

it("служба не ответила — не спрашиваем и спросим потом", async () => {
  core({ state: "unavailable" });
  const v = await open(<UpdateNotice />);
  expect(v.host.textContent).toBe("");
  v.close();
  core(OFF);
  const later = await open(<UpdateNotice />);
  expect(later.host.textContent).toContain(ASK);
  later.close();
});

it.each([
  ["главная", <UpdateNotice />],
  ["настройки", <UpdateSettings />],
])("%s: обновление не ставится без согласия на экране; каждое — заново", async (_, node) => {
  const called = core({ state: "on", result: "available", version: "9.9.9" }, "cancelled");
  const v = await open(node);
  expect(v.host.textContent).toContain("9.9.9");
  expect(commands(called)).toEqual([]);

  await v.click("Установить обновление…");
  expect(v.host.textContent).toContain("Windows спросит разрешение администратора");
  await v.click("Отмена");
  expect(commands(called)).toEqual([]);

  await v.click("Установить обновление…");
  await v.click("Установить");
  expect(commands(called)).toEqual(["update_install"]);
  expect(v.host.textContent).toContain("отказали в окне Windows");

  await v.click("Установить обновление…");
  expect(commands(called)).toEqual(["update_install"]);
  v.close();
});

it("нечего ставить — кнопки установки нет", async () => {
  core({ state: "on", result: "up_to_date" });
  const v = await open(<UpdateSettings />);
  expect(v.host.textContent).toContain("Установлена последняя версия");
  expect(v.host.textContent).not.toContain("Установить обновление");
  v.close();
});

it("ответ ядра не по форме — состояние неизвестно", () => {
  for (const raw of [
    null,
    {},
    { state: "on" },
    { state: "on", result: "ready" },
    { state: "on", result: "available" },
    { state: "on", result: "available", version: "<b>" },
    { state: "on", result: "up_to_date", version: "1.0.0" },
    { state: "unavailable" },
  ])
    expect(parseUpdates(raw), JSON.stringify(raw)).toBeNull();
  expect(parseUpdates({ state: "on", result: "available", version: "1.2.3" })).toEqual({
    on: true,
    version: "1.2.3",
    result: "available",
  });
});
