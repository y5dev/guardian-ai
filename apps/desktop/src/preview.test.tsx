import { fileURLToPath } from "node:url";
import { renderToStaticMarkup } from "react-dom/server";
import { build } from "vite";
import { describe, expect, it } from "vitest";
import { Preview, STATES } from "./preview";

const view = (id: keyof typeof STATES) => renderToStaticMarkup(<Preview initial={id} />);

describe("стенд состояний (только dev)", () => {
  it("каждое состояние показывает своё", () => {
    const expected: Record<keyof typeof STATES, string> = {
      first: "Первая проверка",
      loading: "Загрузка отчёта",
      unavailable: "Служба недоступна",
      foreign: "тревога: связь со службой",
      error: "Не удалось получить отчёт",
      ok: "verdict-ok",
      attention: "verdict-attention",
      risk: "verdict-risk",
      five: "AUT-002",
      many: "…и ещё 2",
      fixDone: "Исправить: включить брандмауэр",
      fixUnknown: "Исправить: включить брандмауэр",
      infected: "Найдены признаки заражения",
      partial: "проверено не полностью",
      unsupported: "в режиме диагностики",
      otherAccount: "Проверено не всё: часть данных относится к другой учётной записи",
      truncated: "Показано не всё",
      severity: "всего 27; критическая — 2",
      running: "Проверка идёт: 40%",
      canceled: "Ниже прежний отчёт",
      outdated: "Данные устарели: отчёт от 20.12.2026",
      outdatedRunning: "Проверяем состояние защиты…",
      noticesOff: "Уведомления выключены с 02.01.2027",
      noticesPartial: "Уведомления выключены: защита Defender — с 02.01.2027",
      defOn: "обновлены 1 дн. назад",
      defOff: "обновлены 30 дн. назад — устарели",
      defUnknown: "<strong>неизвестно</strong>",
      defThird: "работает другой антивирус",
      defPartial: "другой антивирус, подтверждён частично",
      defNone: "Служба Guardian",
      reportAll: "Все проблемы: 7",
      reportStale: "Ниже прежний отчёт",
      reportOutdated: "Данные устарели",
      reportVulnerable: "Уязвимые программы: 28",
      reportNoConsent: "В этом отчёте сравнения нет",
      reportOtherAccount: "раздел скрыт, потому что данные относятся к другой учётной записи",
      reportNotLoaded: "В этом отчёте сравнения нет",
      reportWhyUnknown: "Возможные причины",
      reportNone: "Проверка ещё не выполнялась",
      reportForeign: "связь со службой заблокирована",
      reportLoading: 'class="skeleton"',
      reportError: "Не удалось получить отчёт",
      logEmpty: "Изменений не было",
      logEntries: "выполнено, результат проверен",
      logNotices: "выключить уведомления (все категории)",
      logUnavailable: "журнал получить не удалось",
      logLoading: "Загрузка журнала…",
      logForeign: "Связь со службой заблокирована",
      history: "Пропало по проверке от",
      historyEmpty: "Находок в сохранённых отчётах нет",
      historyUnavailable: "историю получить не удалось",
      historyLoading: "Загрузка истории…",
      settings: 'type="checkbox"',
      settingsOff: "Включить все",
      aiReply: "написан ИИ",
      aiOff: "выключены или нет согласия",
      aiLoading: "Ждём объяснение ИИ",
      aiLimit: "Превышен лимит",
      aiUnavailable: "Сервис ИИ недоступен",
      aiRejected: "Ответ ИИ отклонён",
    };
    expect(Object.keys(STATES)).toEqual(Object.keys(expected));
    for (const [id, text] of Object.entries(expected)) expect(view(id as keyof typeof STATES)).toContain(text);
  });

  // write: false — та же сборка, что `vite build`, но без записи в dist.
  it("в сборку приложения не попадает", { timeout: 60_000 }, async () => {
    const root = fileURLToPath(new URL("..", import.meta.url));
    const result = await build({ root, logLevel: "silent", build: { write: false } });
    const output = [result].flat().flatMap((r) => ("output" in r ? r.output : []));
    const names = output.flatMap((o) => [o.fileName, ...(o.type === "chunk" ? o.moduleIds : [])]);
    expect(names.some((n) => n.endsWith("main.tsx"))).toBe(true);
    expect(names.filter((n) => /preview|fixtures|[\\/]ai\.tsx/.test(n))).toEqual([]);
  });
});
