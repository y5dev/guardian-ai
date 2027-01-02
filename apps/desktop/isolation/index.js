"use strict";
// Isolation pattern Tauri (УГ-18): каждое сообщение интерфейса к ядру проходит через этот хук в изолированном
// iframe до шифрования. Пропускаются только команды из перечня; у всех аргументов нет, кроме notify_prefs —
// у неё ровно один: prefs, настройки уведомлений заданной формы. Остальное отклоняется до ядра.
// Перечень совпадает с build.rs и capabilities/default.json — новая команда добавляется во все три места.
(function () {
  const ALLOWED = Object.freeze(["service_status", "latest_report", "rescan", "cancel_scan", "notify_prefs", "enable_firewall", "action_log", "history", "clear_history", "export_data", "forget_device", "threat_data", "threat_data_on", "threat_data_off", "update_status", "update_checks_on", "update_checks_off", "update_install"]);
  const isPlainObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);
  const flag = (v) => typeof v === "boolean";
  const count = (v) => Number.isInteger(v) && v >= 0 && v <= 1440;
  const PREFS = Object.freeze({
    defender: flag,
    firewall: flag,
    smartscreen: flag,
    windows_update: flag,
    autostart: flag,
    programs: flag,
    quiet: flag,
    quiet_from: count,
    quiet_to: count,
    gap_minutes: count,
    normal: (v) => Array.isArray(v) && v.length <= 200 && v.every((k) => typeof k === "string" && k.length <= 2000),
  });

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
    if (p !== undefined && !(isPlainObject(p) && Object.keys(p).length === 0)) {
      throw new Error("Guardian: аргументы не разрешены");
    }
    return message;
  };
})();
