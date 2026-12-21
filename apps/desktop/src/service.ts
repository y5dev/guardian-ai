import { invoke } from "@tauri-apps/api/core";
import type { ScanReport } from "../../../packages/shared-types/src/generated";

/** Что показать о службе. `alarm` — тревожное состояние (выделяется и объявляется экранным диктором). */
export type ServiceView = { text: string; alarm: boolean };

const UNAVAILABLE: ServiceView = { text: "недоступна — состояние неизвестно", alarm: false };

/** Код из команды `service_status` (фиксированный набор, см. src-tauri/src/lib.rs) → текст для UI. */
export function describeService(code: unknown): ServiceView {
  switch (code) {
    case "running":
      return { text: "работает", alarm: false };
    case "foreign":
      return {
        text:
          "тревога: связь со службой Guardian заблокирована — канал занят посторонней программой или служба " +
          "не распознала вашу учётную запись. Состояние неизвестно. Перезагрузите компьютер; если тревога " +
          "повторится, запустите полную проверку Microsoft Defender.",
        alarm: true,
      };
    default:
      return UNAVAILABLE;
  }
}

// Единственная команда Tauri, доступная UI (см. capabilities и build.rs). Вне Tauri — безопасный ответ.
export async function serviceStatus(): Promise<ServiceView> {
  try {
    return describeService(await invoke<string>("service_status"));
  } catch {
    return UNAVAILABLE;
  }
}

/** Что известно об отчёте. Тексты ошибок без технических подробностей и без цитирования ответа. */
export type ReportLoad =
  | { kind: "loading" }
  | { kind: "none" } // служба ответила: отчёт не строился — «проверка ещё не выполнялась», не «в порядке»
  | { kind: "unavailable" }
  | { kind: "foreign" }
  | { kind: "error" }
  | { kind: "report"; report: ScanReport };

/** Код из `latest_report`/`rescan` (фиксированный набор, см. src-tauri/src/lib.rs). Всё незнакомое — ошибка. */
export function describeReport(code: unknown): ReportLoad {
  switch (code) {
    case "no_report":
      return { kind: "none" };
    case "unavailable":
      return { kind: "unavailable" };
    case "foreign":
      return { kind: "foreign" };
    default:
      return { kind: "error" };
  }
}

async function ask(cmd: "latest_report" | "rescan"): Promise<ReportLoad> {
  try {
    return describeReport(await invoke<string>(cmd));
  } catch {
    return { kind: "error" };
  }
}

export const latestReport = () => ask("latest_report");
/** Повторная проверка: просьба службе. Ответ — то же состояние отчёта. */
export const rescan = () => ask("rescan");
