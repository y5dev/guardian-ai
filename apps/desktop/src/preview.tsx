// Стенд для разработки: экраны с выдуманными отчётами, без службы и без Tauri. В `vite build` не входит.
import { useState } from "react";
import { createRoot } from "react-dom/client";
import { report } from "./fixtures";
import { Dashboard, IDLE, type Scan } from "./pages";
import { describeService, type ReportLoad, type ServiceView } from "./service";
import "./styles.css";

type State = { title: string; load: ReportLoad; scan?: Partial<Scan>; service?: ServiceView };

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
  infected: { title: "Признаки заражения", load: show({ ...RISK, infection_assessment: "indicators_found" }) },
  partial: {
    title: "Неполная проверка",
    load: show({ checked_components: ["defender"], incomplete_components: ["firewall", "process"] }),
  },
  truncated: { title: "Урезанный отчёт", load: show({ ...RISK, truncated: true }) },
  running: { title: "Идёт проверка", load: show(), scan: { running: true, progress: 40 } },
  canceled: { title: "Прежний отчёт после отмены", load: show(), scan: { lastEnd: "canceled", notice: "canceled" } },
} satisfies Record<string, State>;

type Id = keyof typeof STATES;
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
        <Dashboard
          key={id}
          service={s.service ?? describeService("running")}
          load={s.load}
          scan={{ ...IDLE, ...s.scan }}
          onFix={async () => "cancelled"}
        />
      </main>
    </>
  );
}

// В тестах (node) документа нет — только экспорт.
if (typeof document !== "undefined") {
  const hash = window.location.hash.slice(1);
  createRoot(document.getElementById("root")!).render(<Preview initial={isId(hash) ? hash : "first"} />);
}
