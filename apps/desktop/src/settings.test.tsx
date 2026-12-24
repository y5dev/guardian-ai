// @vitest-environment jsdom
import userEvent from "@testing-library/user-event";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { expect, it } from "vitest";
import { loadSettings } from "./notify";
import { Settings } from "./pages";

it("переключатель — нативный чекбокс: управляется мышью и пробелом, выбор сохраняется", async () => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  act(() => root.render(<Settings />));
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

  act(() => root.unmount());
  host.remove();
});
