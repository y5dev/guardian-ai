import { useEffect, useState } from "react";
import { Dashboard, Report, Settings } from "./pages";
import { serviceStatus, type ServiceView } from "./service";

const PAGES = { dashboard: "Dashboard", report: "Отчёт", settings: "Настройки" } as const;
type PageId = keyof typeof PAGES;

export function App() {
  const [page, setPage] = useState<PageId>("dashboard");
  const [status, setStatus] = useState<ServiceView>({ text: "проверка…", alarm: false });
  useEffect(() => {
    serviceStatus().then(setStatus);
  }, []);

  return (
    <>
      <nav>
        {(Object.keys(PAGES) as PageId[]).map((id) => (
          <button key={id} aria-current={id === page ? "page" : undefined} onClick={() => setPage(id)}>
            {PAGES[id]}
          </button>
        ))}
      </nav>
      <main>
        {page === "dashboard" && <Dashboard service={status} />}
        {page === "report" && <Report />}
        {page === "settings" && <Settings />}
      </main>
    </>
  );
}
