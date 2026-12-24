import { useCallback, useEffect, useRef, useState } from "react";
import { Icon, type IconName, Logo } from "./icons";
import { itemReport } from "./history";
import { expireByHistory, loadNormal, NORMAL_CHANGED, normalKey, saveNormal, syncNormal } from "./normal";
import { loadSeen, loadSettings, notify, observe, retract, saveSeen, type Memory } from "./notify";
import { ActionLog, Dashboard, HistoryPage, Report, Settings } from "./pages";
import {
  cancelScan,
  exchange,
  history,
  INITIAL,
  latestReport,
  rescan,
  serviceStatus,
  type Action,
  type Reply,
  type Screen,
  type ServiceView,
} from "./service";

const PAGES = {
  dashboard: ["Dashboard", "home"],
  report: ["Отчёт", "report"],
  history: ["История", "clock"],
  actions: ["Журнал действий", "journal"],
  settings: ["Настройки", "settings"],
} as const satisfies Record<string, readonly [string, IconName]>;
type PageId = keyof typeof PAGES;

/** Версия из package.json — константа сборки (vite.config.ts). */
declare const __APP_VERSION__: string;

/** Пока идёт проверка, спрашиваем у службы её состояние раз в секунду. */
const POLL_MS = 1000;

export function App() {
  const [page, setPage] = useState<PageId>("dashboard");
  const [status, setStatus] = useState<ServiceView>({ text: "проверка…", alarm: false });
  const [screen, setScreen] = useState<Screen>(INITIAL);
  const alive = useRef(true);
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  // Уведомления: по смене состояния между отчётами (см. notify.ts). Настройки читаем в момент отчёта — они всегда свежие.
  const memory = useRef<Memory | null>(null);
  useEffect(() => {
    if (screen.load.kind !== "report") return;
    const normal = new Set(syncNormal(screen.load.report).map((m) => m.key));
    const r = observe(memory.current, screen.load.report, loadSettings(), normal, loadSeen());
    memory.current = r.mem;
    saveSeen(r.mem.seen);
    const report = screen.load.report;
    r.fire.forEach((c) =>
      void notify(c).then((shown) => {
        // Ядро отказало (предел частоты): не считаем сказанным, следующий отчёт попробует снова.
        if (!shown && memory.current) {
          memory.current = retract(memory.current, c, report);
          saveSeen(memory.current.seen);
        }
      }),
    );
  }, [screen.load]);

  // Отметки «это нормально»: находка могла пропасть и вернуться, пока окно было закрыто, — сверяем с историей службы.
  const reportId = screen.load.kind === "report" ? screen.load.report.report_id : null;
  useEffect(() => {
    if (!reportId || !loadNormal().some((m) => m.at)) return;
    void history().then((h) => {
      if (h.kind !== "history") return;
      const marks = loadNormal();
      const left = expireByHistory(marks, h.history.items, (i) => normalKey(itemReport(i), i.finding));
      if (left.length === marks.length) return;
      saveNormal(left);
      window.dispatchEvent(new Event(NORMAL_CHANGED));
    });
  }, [reportId]);

  const run = useCallback(async (ask: () => Promise<Reply | null>, action: Action) => {
    await exchange(ask, action, (f) => alive.current && setScreen(f));
    serviceStatus().then((s) => alive.current && setStatus(s));
  }, []);

  useEffect(() => {
    serviceStatus().then(setStatus);
    void run(latestReport, "poll");
  }, [run]);

  // Опрос идущей проверки (в том числе запущенной другим пользователем или после отмены, пока этап дорабатывает).
  useEffect(() => {
    if (!screen.running) return;
    // После неудачного опроса — реже: службе нужно время, а сбой не должен превращаться в частые запросы.
    const t = setTimeout(() => void run(latestReport, "poll"), screen.lost > 0 ? POLL_MS * 3 : POLL_MS);
    return () => clearTimeout(t);
  }, [screen, run]);

  return (
    <div className="shell">
      <div className="sidebar">
        <div className="brand">
          <Logo size={40} />
          <div>
            <strong>Guardian AI</strong>
            <span>Помощник по безопасности Windows</span>
          </div>
        </div>
        <nav aria-label="Разделы">
          {(Object.keys(PAGES) as PageId[]).map((id) => (
            <button type="button" key={id} aria-current={id === page ? "page" : undefined} onClick={() => setPage(id)}>
              <Icon name={PAGES[id][1]} />
              {PAGES[id][0]}
            </button>
          ))}
        </nav>
      </div>
      {/* key: новый раздел открывается сверху, а не с прокруткой прежнего. */}
      <main key={page}>
        {page === "dashboard" && (
          <Dashboard
            service={status}
            load={screen.load}
            scan={screen}
            onRescan={() => void run(rescan, "rescan")}
            onCancel={() => void run(cancelScan, "cancel")}
          />
        )}
        {page === "report" && <Report />}
        {page === "history" && <HistoryPage />}
        {page === "actions" && <ActionLog />}
        {page === "settings" && <Settings />}
      </main>
      <footer>
        <p role={status.alarm ? "alert" : undefined} className={status.alarm ? "alarm" : undefined}>
          <Icon name={status.alarm ? "warning" : "shield"} size={20} />
          <span>Служба: {status.text}</span>
        </p>
        <p>Версия: {__APP_VERSION__}</p>
      </footer>
    </div>
  );
}
