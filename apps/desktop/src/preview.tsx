// Стенд для разработки: экраны с выдуманными отчётами и журналом, без службы и без Tauri. В `vite build` не входит.
import { useState } from "react";
import { createRoot } from "react-dom/client";
import { AiReportPage, type AiLoad } from "./ai";
import { AI_REPLY, aiSample, historyOf, LONG_AGO, report, vulnerabilitiesOf } from "./fixtures";
import { ActionLog, Dashboard, HistoryPage, IDLE, Report, type Scan, Settings } from "./pages";
import { CATEGORIES, type Category } from "./notify";
import { describeService, type FixReply, type HistoryLoad, type LogLoad, type ReportLoad, type ServiceView } from "./service";
import "./styles.css";

type State =
  | { title: string; load: ReportLoad; scan?: Partial<Scan>; service?: ServiceView; fix?: FixReply; off?: readonly Category[] }
  | { title: string; log: LogLoad }
  | { title: string; report: ReportLoad; scan?: Partial<Scan>; service?: ServiceView; threats?: boolean | null }
  | { title: string; history: HistoryLoad }
  | { title: string; settings: true; off?: readonly Category[] }
  | { title: string; ai: AiLoad };

const show = (o: Parameters<typeof report>[0] = {}): ReportLoad => ({ kind: "report", report: report(o) });
const RISK = {
  score: 45,
  status: "risk" as const,
  findings: [
    { rule_id: "DEF-001", severity: "high" as const, points: 30 },
    { rule_id: "FW-001", severity: "high" as const, points: 20, component: "firewall" as const },
    { rule_id: "WU-001", severity: "medium" as const, points: 5, component: "windows_update" as const },
  ],
};
const MANY = [
  ...RISK.findings,
  { rule_id: "DEF-003", severity: "low" as const, points: 2 },
  { rule_id: "AUT-002", severity: "info" as const, points: 0 },
  { rule_id: "PRG-002", severity: "info" as const, points: 0 },
  { rule_id: "PRG-002", severity: "info" as const, points: 0 },
];
const offOf = (c: readonly Category[] = []) => c.map((category) => ({ category, since: "2027-01-02T10:00:00Z" }));
const UNKNOWN = describeService("unavailable");

export const STATES = {
  first: { title: "Первая проверка", load: { kind: "none" } },
  loading: { title: "Загрузка", load: { kind: "loading" }, service: { text: "проверка…", alarm: false } },
  unavailable: { title: "Служба недоступна", load: { kind: "unavailable" }, service: UNKNOWN },
  foreign: { title: "Тревога связи", load: { kind: "foreign" }, service: describeService("foreign") },
  error: { title: "Ошибка", load: { kind: "error" }, service: UNKNOWN },
  ok: { title: "В порядке", load: show() },
  attention: {
    title: "Требует внимания",
    load: show({ score: 75, status: "attention", findings: [RISK.findings[2]] }),
  },
  risk: { title: "Риск", load: show(RISK) },
  five: { title: "5 проблем", load: show({ ...RISK, findings: MANY.slice(0, 5) }) },
  many: { title: "Больше 5 проблем", load: show({ ...RISK, findings: MANY }) },
  fixDone: { title: "Исправление: итог «готово»", load: show({ ...RISK, findings: [RISK.findings[1]] }), fix: "done" },
  fixUnknown: { title: "Исправление: итог неизвестен", load: show({ ...RISK, findings: [RISK.findings[1]] }), fix: "unknown" },
  infected: { title: "Признаки заражения", load: show({ ...RISK, infection_assessment: "indicators_found" }) },
  partial: {
    title: "Неполная проверка",
    load: show({ checked_components: ["defender"], incomplete_components: ["firewall", "process"] }),
  },
  unsupported: { title: "Windows без поддержки", load: show({ ...RISK, findings: [...RISK.findings.slice(0, 2), { rule_id: "WU-004", severity: "high", points: 20, component: "windows_update" }] }) },
  otherAccount: { title: "Данные другой учётной записи", load: show({ ...RISK, other_account_data: true }) },
  truncated: { title: "Урезанный отчёт", load: show({ ...RISK, truncated: true }) },
  severity: {
    title: "Много находок по важности",
    load: show({
      ...RISK,
      findings: (["critical", "high", "medium", "low", "info"] as const).flatMap((severity, i) =>
        Array.from({ length: [2, 6, 9, 7, 3][i] }, () => ({ rule_id: "DEF-003", severity, points: 5 - i })),
      ),
    }),
  },
  running: { title: "Идёт проверка", load: show(), scan: { running: true, progress: 40 } },
  canceled: { title: "Прежний отчёт после отмены", load: show(), scan: { lastEnd: "canceled", notice: "canceled" } },
  outdated: {
    title: "Данные устарели",
    load: show({ generated_at: LONG_AGO, defender_summary: { realtime: "on", signature_age_days: 1 } }),
  },
  outdatedRunning: {
    title: "Данные устарели, идёт проверка",
    load: show({ generated_at: LONG_AGO }),
    scan: { running: true, progress: 10 },
  },
  noticesOff: { title: "Уведомления выключены", load: show(), off: CATEGORIES },
  noticesPartial: { title: "Часть уведомлений выключена", load: show(RISK), off: ["defender", "programs"] },
  defOn: { title: "Defender: вкл", load: show({ defender_summary: { realtime: "on", signature_age_days: 1 } }) },
  defOff: {
    title: "Defender: выкл, базы устарели",
    load: show({
      ...RISK,
      findings: [RISK.findings[0], { rule_id: "DEF-003", severity: "medium", points: 5 }],
      defender_summary: { realtime: "off", signature_age_days: 30 },
    }),
  },
  defUnknown: { title: "Defender: неизвестно", load: show({ defender_summary: { realtime: "unknown" } }) },
  defThird: {
    title: "Сторонний антивирус подтверждён",
    load: show({ findings: [{ rule_id: "DEF-006", severity: "info", points: 0 }], defender_summary: { realtime: "not_applicable" } }),
  },
  defPartial: {
    title: "Сторонний антивирус подтверждён частично",
    load: show({
      score: 97,
      status: "attention",
      findings: [{ rule_id: "DEF-007", severity: "low", points: 3 }],
      defender_summary: { realtime: "not_applicable" },
    }),
  },
  defNone: { title: "Отчёт без сводки Defender", load: show() },
  reportAll: { title: "Отчёт: все проблемы", report: show({ ...RISK, findings: MANY }) },
  reportStale: { title: "Отчёт: прежний после отмены", report: show(RISK), scan: { lastEnd: "canceled" } },
  reportOutdated: { title: "Отчёт: данные устарели", report: show({ generated_at: LONG_AGO }) },
  reportVulnerable: { title: "Отчёт: уязвимые программы", report: show({ status: "attention", vulnerabilities: vulnerabilitiesOf(25, 3) }) },
  reportNoConsent: { title: "Отчёт: сравнения нет, согласия нет", report: show(), threats: false },
  reportOtherAccount: { title: "Отчёт: сравнения нет, другая учётная запись", report: show({ other_account_data: true }), threats: true },
  reportNotLoaded: { title: "Отчёт: сравнения нет, данные не загружены", report: show(), threats: true },
  reportWhyUnknown: { title: "Отчёт: сравнения нет, причина неизвестна", report: show(), threats: null },
  reportNone: { title: "Отчёт: проверки не было", report: { kind: "none" } },
  reportForeign: { title: "Отчёт: тревога связи", report: { kind: "foreign" }, service: describeService("foreign") },
  reportLoading: { title: "Отчёт: загрузка", report: { kind: "loading" } },
  reportError: { title: "Отчёт: ошибка", report: { kind: "error" }, service: UNKNOWN },
  logEmpty: { title: "Журнал: пусто", log: { kind: "log", log: [] } },
  logEntries: {
    title: "Журнал: записи",
    log: {
      kind: "log",
      log: (["done", "already_done", "managed_by_policy", "rolled_back", "failed"] as const).map((outcome, i) => ({
        action_id: "enable_firewall",
        target: i % 2 ? "firewall_private" : "firewall_public",
        at: `2026-12-2${i}T10:15:00Z`, // как у службы: от старых к новым
        outcome,
      })),
    },
  },
  logNotices: {
    title: "Журнал: уведомления",
    log: {
      kind: "log",
      log: [
        { action_id: "notifications_off", target: "notify_all", at: "2027-01-02T10:00:00Z", outcome: "done" },
        { action_id: "clear_history", target: "history", at: "2027-01-02T10:05:00Z", outcome: "done" },
        { action_id: "notifications_on", target: "notify_firewall", at: "2027-01-02T10:10:00Z", outcome: "done" },
      ],
    },
  },
  logUnavailable: { title: "Журнал: служба недоступна", log: { kind: "unavailable" } },
  logLoading: { title: "Журнал: загрузка", log: { kind: "loading" } },
  logForeign: { title: "Журнал: тревога связи", log: { kind: "foreign" } },
  history: { title: "История: записи", history: { kind: "history", history: historyOf() } },
  historyEmpty: {
    title: "История: пусто",
    history: { kind: "history", history: { items: [], unread: [], truncated: false } },
  },
  historyUnavailable: { title: "История: служба недоступна", history: { kind: "unavailable" } },
  historyLoading: { title: "История: загрузка", history: { kind: "loading" } },
  settings: { title: "Настройки", settings: true },
  settingsOff: { title: "Настройки: часть уведомлений выключена", settings: true, off: ["defender", "programs"] },
  aiReply: { title: "ИИ-отчёт: ответ", ai: { kind: "reply", reply: AI_REPLY } },
  aiOff: { title: "ИИ-отчёт: выключен", ai: { kind: "off" } },
  aiLoading: { title: "ИИ-отчёт: загрузка", ai: { kind: "loading" } },
  aiLimit: { title: "ИИ-отчёт: лимит", ai: { kind: "limit" } },
  aiUnavailable: { title: "ИИ-отчёт: сервис недоступен", ai: { kind: "unavailable" } },
  aiRejected: {
    title: "ИИ-отчёт: ответ отклонён",
    // Чужая находка — экран отклоняет ответ сам.
    ai: { kind: "reply", reply: { ...AI_REPLY, advice: [{ ...AI_REPLY.advice[0], event_id: "99999999-9999-4999-8999-999999999999" }] } },
  },
} satisfies Record<string, State>;

type Id = keyof typeof STATES;

// Журнал в карточке «Последние события» главной — по смыслу состояния; по умолчанию записи.
const DASH_LOG: Partial<Record<Id, LogLoad>> = {
  first: { kind: "log", log: [] },
  loading: { kind: "loading" },
  unavailable: { kind: "unavailable" },
  foreign: { kind: "foreign" },
  error: { kind: "unavailable" },
};
const isId = (s: string): s is Id => Object.hasOwn(STATES, s);

export function Preview({ initial = "first" }: { initial?: Id }) {
  const [id, setId] = useState(initial);
  const s: State = STATES[id];
  return (
    <>
      <nav aria-label="Стенд">
        <label>
          Состояние:{" "}
          <select
            value={id}
            onChange={(e) => {
              if (!isId(e.target.value)) return;
              setId(e.target.value);
              window.location.hash = e.target.value;
            }}
          >
            {Object.entries(STATES).map(([key, v]) => (
              <option key={key} value={key}>
                {v.title}
              </option>
            ))}
          </select>
        </label>
      </nav>
      <main>
        {"log" in s ? (
          <ActionLog key={id} load={s.log} />
        ) : "report" in s ? (
          <Report
            key={id}
            service={s.service ?? describeService("running")}
            load={s.report}
            scan={{ ...IDLE, ...s.scan }}
            onFix={async () => "cancelled"}
            getThreats={"threats" in s ? async () => s.threats ?? null : undefined}
          />
        ) : "history" in s ? (
          <HistoryPage key={id} load={s.history} clear={async () => "cancelled"} />
        ) : "ai" in s ? (
          <AiReportPage key={id} report={aiSample()} load={s.ai} apply={async () => "cancelled"} />
        ) : "settings" in s ? (
          <Settings key={id} noticesOff={offOf(s.off)} />
        ) : (
          <Dashboard
            key={id}
            service={s.service ?? describeService("running")}
            load={s.load}
            scan={{ ...IDLE, ...s.scan }}
            onFix={async () => s.fix ?? "cancelled"}
            noticesOff={offOf(s.off)}
            log={DASH_LOG[id] ?? STATES.logEntries.log}
          />
        )}
      </main>
    </>
  );
}

// В тестах (node) документа нет — только экспорт.
if (typeof document !== "undefined") {
  const hash = window.location.hash.slice(1);
  createRoot(document.getElementById("root")!).render(<Preview initial={isId(hash) ? hash : "first"} />);
}
