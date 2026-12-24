// @vitest-environment jsdom
// T-0149: запись, найденная пока приложение было закрыто, даёт уведомление один раз — и после перезапусков тоже.
import { clearMocks, mockIPC } from "@tauri-apps/api/mocks";
import { act } from "react";
import { createRoot } from "react-dom/client";
import { afterEach, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { App } from "./App";
import { report } from "./fixtures";

beforeAll(() => {
  Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
});
beforeEach(() => localStorage.clear());
afterEach(() => clearMocks());

const found = report({
  events: [
    {
      schema_version: "2.0",
      event_id: "11111111-1111-4111-8111-111111111111",
      occurred_at: "2026-12-20T10:00:00Z",
      kind: "autostart_added",
      component: "autostart",
      severity: "info",
      anonymized: true,
    },
  ],
});

/** Запуск приложения: открыть, дождаться отчёта службы, закрыть. Возвращает показанные уведомления. */
async function launch(shown = true) {
  const notices: unknown[] = [];
  mockIPC((cmd, args) => {
    if (cmd === "service_status") return "running";
    if (cmd === "notify_change") {
      notices.push((args as { category: string }).category);
      return shown;
    }
    return { state: "report", report: found };
  });
  const host = document.body.appendChild(document.createElement("div"));
  const root = createRoot(host);
  await act(async () => root.render(<App />));
  await act(async () => new Promise((r) => setTimeout(r, 0)));
  act(() => root.unmount());
  host.remove();
  return notices;
}

describe("уведомление о новой записи и перезапуск приложения", () => {
  it("первый запуск говорит о записи, следующие — нет", async () => {
    expect(await launch()).toEqual(["autostart"]);
    expect(await launch()).toEqual([]);
    expect(await launch()).toEqual([]);
  });

  it("отклонённое ядром уведомление не считается сказанным", async () => {
    expect(await launch(false)).toEqual(["autostart"]);
    expect(await launch()).toEqual(["autostart"]);
    expect(await launch()).toEqual([]);
  });

  it("повреждённое хранилище не мешает", async () => {
    localStorage.setItem("guardian.notified.v1", "{not json");
    expect(await launch()).toEqual(["autostart"]);
    expect(await launch()).toEqual([]);
  });
});
