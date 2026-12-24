"use strict";
// Isolation pattern Tauri (УГ-18): каждое сообщение интерфейса к ядру проходит через этот хук в изолированном
// iframe до шифрования. Пропускаются только команды из перечня и без аргументов; остальное отклоняется до ядра.
// Перечень совпадает с build.rs и capabilities/default.json — новая команда добавляется во все три места.
(function () {
  const ALLOWED = Object.freeze(["service_status", "latest_report", "rescan", "cancel_scan", "enable_firewall", "action_log"]);
  const isEmptyObject = (v) =>
    typeof v === "object" && v !== null && !Array.isArray(v) && Object.keys(v).length === 0;

  window.__TAURI_ISOLATION_HOOK__ = function (message) {
    if (typeof message !== "object" || message === null || !ALLOWED.includes(message.cmd)) {
      throw new Error("Guardian: команда отклонена");
    }
    if (message.payload !== undefined && !isEmptyObject(message.payload)) {
      throw new Error("Guardian: аргументы не разрешены");
    }
    return message;
  };
})();
