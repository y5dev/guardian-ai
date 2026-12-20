import { invoke } from "@tauri-apps/api/core";

// Единственная команда Tauri, доступная UI (см. capabilities и build.rs). Вне Tauri — безопасный ответ.
export async function serviceStatus(): Promise<string> {
  try {
    return await invoke<string>("service_status");
  } catch {
    return "недоступна";
  }
}
