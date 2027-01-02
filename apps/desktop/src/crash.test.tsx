// @vitest-environment jsdom
// T-0229: сбой отрисовки не оставляет пустое окно.
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { renderToStaticMarkup } from "react-dom/server";
import { afterAll, beforeAll, expect, it, vi } from "vitest";
import { CrashBoundary } from "./crash";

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
  host.remove();
});

it("«Открыть заново» доступна с клавиатуры и перезагружает окно", async () => {
  const Broken = (): never => {
    throw new Error("сбой");
  };
  const reload = vi.fn();
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => {
    root.render(
      <CrashBoundary reload={reload}>
        <Broken />
      </CrashBoundary>,
    );
  });
  const button = host.querySelector("button")!;
  expect(button.textContent).toBe("Открыть заново");
  const user = userEvent.setup();
  await act(() => user.tab());
  expect(document.activeElement).toBe(button);
  expect(reload).not.toHaveBeenCalled();
  await act(() => user.keyboard("{Enter}"));
  expect(reload).toHaveBeenCalledTimes(1);
  act(() => root.unmount());
});

it("без исключения интерфейс не меняется", () => {
  const ui = <p className="x">обычный экран</p>;
  expect(renderToStaticMarkup(<CrashBoundary>{ui}</CrashBoundary>)).toBe(renderToStaticMarkup(ui));
});
