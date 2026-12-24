"use strict";
// Isolation pattern Tauri (УГ-18): каждое сообщение интерфейса к ядру проходит через этот хук в изолированном
// iframe до шифрования. Пропускаются только команды из перечня; у всех аргументов нет, кроме notify_change —
// у неё ровно один: category из закрытого перечня, — и export_data — ровно notifications: флаги тех же категорий
// (настройки уведомлений для файла экспорта; путь файла выбирает пользователь в окне ядра). Остальное отклоняется до ядра.
// Перечень совпадает с build.rs и capabilities/default.json — новая команда добавляется во все три места.
(function () {
  const ALLOWED = Object.freeze(["service_status", "latest_report", "rescan", "cancel_scan", "notify_change", "enable_firewall", "action_log", "export_data", "forget_device"]);
  const CATEGORIES = Object.freeze(["defender", "firewall", "windows_update", "autostart"]);
  const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

  window.__TAURI_ISOLATION_HOOK__ = function (message) {
    if (typeof message !== "object" || message === null || !ALLOWED.includes(message.cmd)) {
      throw new Error("Guardian: команда отклонена");
    }
    const p = message.payload;
    if (message.cmd === "notify_change") {
      const keys = isPlainObject(p) ? Object.keys(p) : [];
      if (keys.length !== 1 || keys[0] !== "category" || !CATEGORIES.includes(p.category)) {
        throw new Error("Guardian: аргументы не разрешены");
      }
      return message;
    }
    if (message.cmd === "export_data") {
      const n = isPlainObject(p) && Object.keys(p).length === 1 ? p.notifications : undefined;
      const keys = isPlainObject(n) ? Object.keys(n) : [];
      if (keys.length !== CATEGORIES.length || !CATEGORIES.every((c) => typeof n[c] === "boolean")) {
        throw new Error("Guardian: аргументы не разрешены");
      }
      return message;
    }
    if (p !== undefined && !(isPlainObject(p) && Object.keys(p).length === 0)) {
      throw new Error("Guardian: аргументы не разрешены");
    }
    return message;
  };
})();
