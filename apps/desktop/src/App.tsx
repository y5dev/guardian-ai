import { useEffect, useState } from "react";
import { Dashboard, Report, Settings } from "./pages";
import { latestReport, rescan, serviceStatus, type ReportLoad, type ServiceView } from "./service";

const PAGES = { dashboard: "Dashboard", report: "Отчёт", settings: "Настройки" } as const;
type PageId = keyof typeof PAGES;

export function App() {
  const [page, setPage] = useState<PageId>("dashboard");
  const [status, setStatus] = useState<ServiceView>({ text: "проверка…", alarm: false });
  const [load, setLoad] = useState<ReportLoad>({ kind: "loading" });
  const [busy, setBusy] = useState(false);
  useEffect(() => {
    serviceStatus().then(setStatus);
    latestReport().then(setLoad);
  }, []);
  const onRescan = async () => {
    setBusy(true);
    setLoad(await rescan());
    serviceStatus().then(setStatus);
    setBusy(false);
  };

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
        {page === "dashboard" && <Dashboard service={status} load={load} busy={busy} onRescan={onRescan} />}
        {page === "report" && <Report />}
        {page === "settings" && <Settings />}
      </main>
    </>
  );
}
