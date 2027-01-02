import { useCallback, useEffect, useRef, useState } from "react";
import { Icon, type IconName, Logo } from "./icons";
import { itemReport } from "./history";
import { expireByHistory, loadNormal, NORMAL_CHANGED, normalKey, saveNormal, syncNormal } from "./normal";
import { syncPrefs } from "./notify";
import { isOutdated } from "./report";
import { ActionLog, Dashboard, HistoryPage, Report, Settings } from "./pages";
import { Privacy } from "./privacy";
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
  privacy: ["Приватность", "lock"],
  settings: ["Настройки", "settings"],
} as const satisfies Record<string, readonly [string, IconName]>;
type PageId = keyof typeof PAGES;

/** Версия из package.json — константа сборки (vite.config.ts). */
declare const __APP_VERSION__: string;

/** Пока идёт проверка, спрашиваем у службы её состояние раз в секунду. */
const POLL_MS = 1000;
/** Раз в минуту — не устарел ли отчёт; отчёт перечитывается раз в 15 минут, а устаревший и после сна — сразу. */
const TICK_MS = 60_000;
const REFRESH_MS = 15 * TICK_MS;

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

  // Список объявленного переехал в ядро (T-0040): старый ключ окна больше не нужен.
  useEffect(() => {
    try {
      window.localStorage.removeItem("guardian.notified.v1");
    } catch {
      // Хранилище недоступно: ключ никто не читает.
    }
  }, []);

  // Уведомления решает ядро (packages/notify); окно отдаёт ему настройки — при запуске и после каждого отчёта
  // (отчёт мог снять отметку «это нормально»). Эффект стоит раньше первого запроса отчёта.
  useEffect(() => {
    if (screen.load.kind === "report") syncNormal(screen.load.report);
    void syncPrefs();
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
      void syncPrefs(); // ядро уведомлений должно узнать о снятых отметках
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

  // Переход из содержимого экрана или по уведомлению переносит фокус на заголовок (T-0227): нажатая кнопка исчезает
  // вместе с разделом. Заголовка может ещё не быть (нет отчёта) — ждём его; если пользователь сам перевёл фокус, не трогаем.
  const pending = useRef<{ target: string; from: Element | null } | null>(null);
  const focusLater = useCallback((target: string) => {
    pending.current = { target, from: document.activeElement };
  }, []);
  useEffect(() => {
    const p = pending.current;
    const el = p && document.querySelector<HTMLElement>(p.target);
    if (!p || !el) return;
    pending.current = null;
    if (document.activeElement !== p.from && document.activeElement !== document.body) return;
    el.tabIndex = -1;
    el.scrollIntoView?.();
    el.focus({ preventScroll: true });
  });
  const open = (id: PageId) => {
    focusLater("main h1");
    setPage(id);
  };

  // Нажатие на уведомление: ядро ставит `#problems` — открываем главные проблемы со свежим отчётом.
  const [, setJump] = useState(0); // счётчик: перерисовка, даже если главная уже открыта
  useEffect(() => {
    const onHash = () => {
      if (window.location.hash !== "#problems") return;
      window.history.replaceState(null, "", window.location.pathname + window.location.search);
      focusLater("#top-h");
      setPage("dashboard");
      setJump((n) => n + 1);
      void run(latestReport, "poll");
    };
    window.addEventListener("hashchange", onHash);
    return () => window.removeEventListener("hashchange", onHash);
  }, [run, focusLater]);

  // Опрос идущей проверки (в том числе запущенной другим пользователем или после отмены, пока этап дорабатывает).
  useEffect(() => {
    if (!screen.running) return;
    // После неудачного опроса — реже: службе нужно время, а сбой не должен превращаться в частые запросы.
    const t = setTimeout(() => void run(latestReport, "poll"), screen.lost > 0 ? POLL_MS * 3 : POLL_MS);
    return () => clearTimeout(t);
  }, [screen, run]);

  // Отчёт устаревает, пока окно открыто (T-0196). Разрыв между тиками больше двух минут — компьютер спал.
  const [, tick] = useState(0);
  const last = useRef({ tick: Date.now(), read: Date.now() });
  useEffect(() => {
    const t = setInterval(() => {
      const now = Date.now();
      const slept = now - last.current.tick > 2 * TICK_MS;
      last.current.tick = now;
      tick((n) => n + 1);
      const old = screen.load.kind === "report" && isOutdated(screen.load.report, now);
      if (screen.running || !(slept || old || now - last.current.read >= REFRESH_MS)) return;
      last.current.read = now;
      void run(latestReport, "poll");
    }, TICK_MS);
    return () => clearInterval(t);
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
            <button type="button" key={id} aria-current={id === page ? "page" : undefined} onClick={() => {
              pending.current = null;
              setPage(id);
            }}>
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
            onOpenLog={() => open("actions")}
            onReport={() => open("report")}
          />
        )}
        {page === "report" && <Report service={status} load={screen.load} scan={screen} onRescan={() => void run(rescan, "rescan")} />}
        {page === "history" && <HistoryPage />}
        {page === "actions" && <ActionLog />}
        {page === "privacy" && <Privacy />}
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
