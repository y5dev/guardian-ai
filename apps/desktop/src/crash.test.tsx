// @vitest-environment jsdom
// T-0229: сбой отрисовки не оставляет пустое окно.
import { act } from "react";
import { afterAll, beforeAll, expect, it, vi } from "vitest";

vi.mock("./App", () => ({
  App: () => {
    throw new Error("секрет из отчёта");
  },
}));

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
afterAll(() => document.body.replaceChildren());

it("main.tsx: исключение при отрисовке App — фиксированный текст, а не пустое окно", async () => {
  const host = document.body.appendChild(document.createElement("div"));
  host.id = "root";
  await act(async () => {
    await import("./main");
  });
  const alert = host.querySelector('[role="alert"]');
  expect(alert?.textContent).toContain("Окно не смогло показать данные. Состояние защиты неизвестно.");
  expect(alert?.textContent).toContain("«Безопасность Windows»");
  expect(document.body.textContent).not.toContain("в порядке");
  expect(document.body.textContent).not.toContain("секрет из отчёта");
});
