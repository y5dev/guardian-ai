import { useCallback, useEffect, useRef, useState } from "react";
import { loadSettings, notify, observe, retract, type Memory } from "./notify";
import { ActionLog, Dashboard, Report, Settings } from "./pages";
import {
  cancelScan,
  exchange,
  INITIAL,
  latestReport,
  rescan,
  serviceStatus,
  type Action,
  type Reply,
  type Screen,
  type ServiceView,
} from "./service";

const PAGES = { dashboard: "Dashboard", report: "Отчёт", actions: "Журнал действий", settings: "Настройки" } as const;
type PageId = keyof typeof PAGES;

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
    const r = observe(memory.current, screen.load.report, loadSettings());
    memory.current = r.mem;
    const report = screen.load.report;
    r.fire.forEach((c) =>
      void notify(c).then((shown) => {
        // Ядро отказало (предел частоты): не считаем сказанным, следующий отчёт попробует снова.
        if (!shown && memory.current) memory.current = retract(memory.current, c, report);
      }),
    );
  }, [screen.load]);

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
    <>
      <nav aria-label="Разделы">
        {(Object.keys(PAGES) as PageId[]).map((id) => (
          <button key={id} aria-current={id === page ? "page" : undefined} onClick={() => setPage(id)}>
            {PAGES[id]}
          </button>
        ))}
      </nav>
      <main>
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
        {page === "actions" && <ActionLog />}
        {page === "settings" && <Settings />}
      </main>
    </>
  );
}
