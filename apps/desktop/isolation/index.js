"use strict";
// Isolation pattern Tauri (УГ-18): каждое сообщение интерфейса к ядру проходит через этот хук в изолированном
// iframe до шифрования. Пропускаются только команды из перечня; у всех аргументов нет, кроме трёх:
// notify_prefs — ровно один prefs, настройки уведомлений заданной формы; notifications_off и notifications_on — ровно
// один category из перечня (выключение подтверждает системное окно ядра, T-0196). Остальное отклоняется до ядра.
// Перечень совпадает с build.rs и capabilities/default.json — новая команда добавляется во все три места.
(function () {
  const ALLOWED = Object.freeze(["service_status", "latest_report", "rescan", "cancel_scan", "notify_prefs", "notifications", "notifications_off", "notifications_on", "enable_firewall", "action_log", "history", "clear_history", "export_data", "forget_device", "threat_data", "threat_data_on", "threat_data_off"]);
  const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
  const flag = (v) => typeof v === "boolean";
  const count = (v) => Number.isInteger(v) && v >= 0 && v <= 1440;
  const PREFS = Object.freeze({
    quiet: flag,
    quiet_from: count,
    quiet_to: count,
    gap_minutes: count,
    normal: (v) => Array.isArray(v) && v.length <= 200 && v.every((k) => typeof k === "string" && k.length <= 2000),
  });

  const CATEGORY = Object.freeze(["all", "defender", "firewall", "smartscreen", "windows_update", "autostart", "programs"]);

  window.__TAURI_ISOLATION_HOOK__ = function (message) {
    if (typeof message !== "object" || message === null || !ALLOWED.includes(message.cmd)) {
      throw new Error("Guardian: команда отклонена");
    }
    const p = message.payload;
    if (message.cmd === "notify_prefs") {
      const ok =
        isPlainObject(p) &&
        Object.keys(p).join() === "prefs" &&
        isPlainObject(p.prefs) &&
        Object.entries(p.prefs).every(([k, v]) => Object.hasOwn(PREFS, k) && PREFS[k](v));
      if (!ok) {
        throw new Error("Guardian: аргументы не разрешены");
      }
      return message;
    }
    if (message.cmd === "notifications_off" || message.cmd === "notifications_on") {
      if (!(isPlainObject(p) && Object.keys(p).join() === "category" && CATEGORY.includes(p.category))) {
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
