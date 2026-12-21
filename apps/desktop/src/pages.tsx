import type { ReportLoad, ServiceView } from "./service";
import { buildView, type DashboardView } from "./report";

// Недоверенные строки (имена программ, текст модели) выводятся только как текст JSX — без вставки HTML.

const MESSAGES: Record<"none" | "unavailable" | "foreign" | "error", string> = {
  none: "Проверка ещё не выполнялась. Это не значит, что всё в порядке: состояние защиты пока неизвестно.",
  unavailable: "Служба недоступна — состояние защиты неизвестно.",
  foreign: "Состояние защиты неизвестно: связь со службой заблокирована (см. тревогу выше).",
  error: "Не удалось получить отчёт. Состояние защиты неизвестно — попробуйте ещё раз.",
};

function ReportView({ v }: { v: DashboardView }) {
  return (
    <>
      {v.infected && (
        <p role="alert" className="alarm">
          Найдены признаки заражения. Запустите полную проверку Microsoft Defender.
        </p>
      )}
      <section aria-labelledby="score-h">
        <h2 id="score-h">Состояние защиты</h2>
        <p className={`verdict verdict-${v.verdict}`}>{v.verdictText}</p>
        <p>
          Оценка: <strong>{v.score}</strong> из 100 (начальная версия оценки
          {v.partial ? ", только по проверенному" : ""}).
        </p>
        <p>{v.infectionText}</p>
        <p>Отчёт от {v.generatedAt}</p>
      </section>
      <section aria-labelledby="comp-h">
        <h2 id="comp-h">Что проверено</h2>
        <ul>
          {v.components.map((c) => (
            <li key={c.id}>
              {c.name}: <span className={`state state-${c.state}`}>{c.text}</span>
            </li>
          ))}
        </ul>
      </section>
      <section aria-labelledby="top-h">
        <h2 id="top-h">Главные проблемы</h2>
        {v.problems.length === 0 ? (
          <p>Проблем в проверенном не найдено.</p>
        ) : (
          <ol>
            {v.problems.map((p) => (
              <li key={p.key}>
                <h3>{p.title}</h3>
                <p>
                  Важность: {p.severity} ({p.ruleId})
                  {p.label ? ` — ${p.label}` : ""}
                  {p.object ? ` — объект: ${p.object}` : ""}
                </p>
                <p>Почему: {p.why}</p>
                <p>Что сделать вручную: {p.todo}</p>
              </li>
            ))}
          </ol>
        )}
        {v.more > 0 && <p>…и ещё {v.more}.</p>}
      </section>
      <p>Программа ничего не изменяет на компьютере.</p>
    </>
  );
}

export function Dashboard({
  service,
  load,
  busy = false,
  onRescan,
}: {
  service: ServiceView;
  load: ReportLoad;
  busy?: boolean;
  onRescan?: () => void;
}) {
  return (
    <section aria-labelledby="dash-h" aria-busy={busy || load.kind === "loading"}>
      <h1 id="dash-h">Dashboard</h1>
      <p role={service.alarm ? "alert" : undefined} className={service.alarm ? "alarm" : undefined}>
        Служба: {service.text}
      </p>
      <p>
        <button type="button" onClick={onRescan} disabled={busy || load.kind === "loading"}>
          {busy ? "Проверка…" : "Проверить ещё раз"}
        </button>
      </p>
      <div role="status" aria-live="polite">
        {load.kind === "loading" && <p>Загрузка отчёта…</p>}
        {load.kind !== "loading" && load.kind !== "report" && <p>{MESSAGES[load.kind]}</p>}
      </div>
      {load.kind === "report" && <ReportView v={buildView(load.report)} />}
    </section>
  );
}

export function Report() {
  return (
    <section>
      <h1>Отчёт</h1>
      <p>Отчёт о состоянии системы появится здесь. Заглушка.</p>
    </section>
  );
}

export function Settings() {
  return (
    <section>
      <h1>Настройки</h1>
      <p>Настройки появятся здесь. Заглушка.</p>
    </section>
  );
}
