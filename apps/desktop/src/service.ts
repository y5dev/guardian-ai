import { invoke } from "@tauri-apps/api/core";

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
