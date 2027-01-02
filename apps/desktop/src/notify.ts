import { invoke } from "@tauri-apps/api/core";
import { loadNormal } from "./normal";

// Локальные уведомления о значимых изменениях (T-0035, T-0040). Окно хранит только тихие часы и частоту и отдаёт их
// ядру: «состояние сменилось», группировку и тексты решает ядро (packages/notify) по отчётам, которые само получает от
// службы. Какие категории выключены, хранит служба отдельно для каждой учётной записи (T-0196).

export const CATEGORIES = ["defender", "firewall", "smartscreen", "windows_update", "autostart", "programs"] as const;
export type Category = (typeof CATEGORIES)[number];

export const CATEGORY_LABEL: Record<Category, string> = {
  defender: "Защита Defender выключена",
  firewall: "Брандмауэр выключен или ослаблен",
  smartscreen: "SmartScreen выключен",
  windows_update: "Обновления Windows выключены или не работают",
  autostart: "Появилась новая запись в автозагрузке",
  programs: "Установлена новая программа",
};

/** Короткое название категории: «Выключены: …». */
export const CATEGORY_SHORT: Record<Category, string> = {
  defender: "защита Defender",
  firewall: "брандмауэр",
  smartscreen: "SmartScreen",
  windows_update: "обновления Windows",
  autostart: "автозагрузка",
  programs: "новые программы",
};

// Настройки: только на этом компьютере (localStorage окна приложения), без облака и без службы.
// data-inventory: DI-023
/** УГ-17: запретить чужое окно «под Guardian» нельзя, поэтому пользователь заранее знает, чего Guardian не делает. */
export const FAKE_WARNING =
  "Guardian не просит скачать или запустить файл по ссылке, с сайта или из уведомления: такое сообщение поддельное. " +
  "Исправления запускаются только из окна Guardian, а обновление — только установщиком, который вы сами скачали из " +
  "официального источника.";

const KEY = "guardian.notify.v1";
/** Как часто напоминать рекомендациями одной категории, минуты. */
export const GAPS = [10, 60, 1440] as const;
export type NotifySettings = {
  quiet: boolean;
  /** Часы местного времени 0–23; конец меньше начала — через полночь. */
  quiet_from: number;
  quiet_to: number;
  gap_minutes: (typeof GAPS)[number];
};
export const DEFAULT_SETTINGS: NotifySettings = {
  quiet: false,
  quiet_from: 22,
  quiet_to: 8,
  gap_minutes: 10,
};

const hour = (v: unknown, fallback: number) =>
  typeof v === "number" && Number.isInteger(v) && v >= 0 && v < 24 ? v : fallback;

export function loadSettings(storage: Pick<Storage, "getItem"> | undefined = globalThis.localStorage): NotifySettings {
  try {
    const raw: unknown = JSON.parse(storage?.getItem(KEY) ?? "null");
    const o = typeof raw === "object" && raw !== null ? (raw as Record<string, unknown>) : {};
    return {
      quiet: o.quiet === true,
      quiet_from: hour(o.quiet_from, DEFAULT_SETTINGS.quiet_from),
      quiet_to: hour(o.quiet_to, DEFAULT_SETTINGS.quiet_to),
      gap_minutes: GAPS.find((g) => g === o.gap_minutes) ?? DEFAULT_SETTINGS.gap_minutes,
    };
  } catch {
    return { ...DEFAULT_SETTINGS };
  }
}

export function saveSettings(s: NotifySettings, storage: Pick<Storage, "setItem"> | undefined = globalThis.localStorage) {
  try {
    storage?.setItem(KEY, JSON.stringify(s));
  } catch {
    // Хранилище недоступно: настройка действует до закрытия окна, ничего не ломаем.
  }
}

/**
 * Отдать ядру настройки и ключи отметок «это нормально». Возвращает число уведомлений за 30 дней; вне Tauri или при
 * сбое — `null`.
 */
export async function syncPrefs(settings: NotifySettings = loadSettings()): Promise<number | null> {
  try {
    const count = await invoke<unknown>("notify_prefs", {
      prefs: { ...settings, normal: loadNormal().map((m) => m.key) },
    });
    return typeof count === "number" ? count : null;
  } catch {
    return null;
  }
}
