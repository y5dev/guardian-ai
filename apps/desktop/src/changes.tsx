// Карточка «Что изменилось за 7 дней» на главной (T-0233). Только история службы (команда `history`): новых данных не
// собирает, на итог и оценку не влияет. Тексты находок — те же, что в «Истории». data-inventory: DI-011
import { useEffect, useState } from "react";
import type { History } from "../../../packages/shared-types/src/generated";
import { toRow, type HistoryRow } from "./history";
import { Icon, type IconName } from "./icons";
import { LEVEL_TONE, Plaque } from "./pages";
import { formatReportTime, safeText } from "./report";
import { history, type HistoryLoad } from "./service";

const DAYS = 7;
const SHOWN = 5;
/** Служба строит историю в фоне и, не успев, отдаёт её урезанной: один повторный запрос через это время. */
const RETRY_MS = 5000;
/** Время в истории позже текущего больше чем на столько — часы компьютера переводили. */
const CLOCK_SLACK_MS = 5 * 60_000;

type Change = { row: HistoryRow; at: string; what: string; gone: boolean };
export type Changes = {
  /** Новые сверху. */
  list: Change[];
  /** Почему изменения известны не полностью; пусто — известны. */
  gaps: string[];
  /** Первая сохранённая проверка, если она позже начала периода: раньше сравнивать было не с чем. */
  from?: string;
};

/**
 * Изменения за последние дни. Находка новая, только если её не было в первой проверке этой учётной записи
 * (`earliest_report_at`); пропавшая — только по `gone_at`: его служба ставит лишь по полному отчёту.
 */
export function recentChanges(h: History, now = Date.now()): Changes {
  const start = now - DAYS * 86_400_000;
  const future = (t?: string) => t !== undefined && Date.parse(t) > now + CLOCK_SLACK_MS;
  const recent = (t: string) => Date.parse(t) >= start && !future(t);
  const base = Date.parse(h.earliest_report_at ?? "");
  const list: Change[] = [];
  let returned = false;
  h.items.forEach((i, n) => {
    const row = toRow(i, n);
    if (row.goneAt !== undefined) {
      if (recent(row.goneAt)) list.push({ row, at: row.goneAt, what: "Пропало", gone: true });
    } else if (i.gone_at !== undefined && recent(i.gone_at)) {
      list.push({ row, at: i.gone_at, what: "Пропадало, затем замечено снова", gone: false });
    } else if (Date.parse(row.firstSeen) > base && recent(row.firstSeen)) {
      list.push({ row, at: row.firstSeen, what: "Впервые замечено", gone: false });
    } else if (i.gone_at !== undefined && recent(row.lastSeen)) {
      returned = true; // когда вернулась — в истории нет: могла и на этой неделе
    }
  });
  list.sort((a, b) => Date.parse(b.at) - Date.parse(a.at));
  const clock =
    h.clock_changed === true ||
    future(h.earliest_report_at) ||
    h.items.some((i) => future(i.first_seen) || future(i.last_seen) || future(i.gone_at));
  // Служба ещё не построила историю: есть ли проверки этой учётной записи, пока неизвестно.
  const building = h.truncated && h.items.length === 0 && Number.isNaN(base);
  const gaps = [
    clock && "часы компьютера менялись",
    h.truncated && (building ? "история ещё готовится" : "история показана не вся или ещё готовится"),
    h.unread.length > 0 && "часть отчётов не прочитана",
    h.other_account_data === true && "часть находок относится к другой учётной записи",
    Number.isNaN(base) && !building && "нет сохранённой проверки вашей учётной записи, с которой можно сравнить",
    returned && "находка пропадала раньше и вернулась, время возврата неизвестно",
  ].filter((x) => typeof x === "string");
  return { list, gaps, from: base > start && !clock ? h.earliest_report_at : undefined };
}

const MESSAGES: Record<"loading" | "unavailable" | "foreign", string> = {
  loading: "Загрузка изменений…",
  unavailable: "Служба недоступна — что изменилось, неизвестно.",
  foreign: "Связь со службой заблокирована — что изменилось, неизвестно.",
};

export function RecentChanges({
  load: initial,
  get = history,
  refresh,
  onAll,
}: {
  /** Готовая история (стенд, тесты) — тогда службу не спрашиваем. */
  load?: HistoryLoad;
  get?: () => Promise<HistoryLoad>;
  /** Сменилось — история запрашивается заново (новый отчёт, конец проверки). */
  refresh?: string;
  onAll?: () => void;
}) {
  const [load, setLoad] = useState<HistoryLoad>(initial ?? { kind: "loading" });
  useEffect(() => {
    if (initial) return;
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const ask = async (again: boolean) => {
      const l = await get();
      if (!alive) return;
      setLoad(l);
      if (again && l.kind === "history" && l.history.truncated) timer = setTimeout(() => void ask(false), RETRY_MS);
    };
    void ask(true);
    return () => {
      alive = false;
      clearTimeout(timer);
    };
  }, [initial, get, refresh]);
  return (
    <section className="changes" aria-labelledby="changes-h" aria-busy={load.kind === "loading"}>
      <div className="card-head">
        <h2 id="changes-h">Что изменилось за {DAYS} дней</h2>
        <button type="button" className="link" onClick={onAll}>
          Вся история
        </button>
      </div>
      {load.kind === "history" ? (
        <List {...recentChanges(load.history)} onAll={onAll} />
      ) : (
        <Plaque kind={load.kind} role="status">
          {MESSAGES[load.kind]}
        </Plaque>
      )}
    </section>
  );
}

function List({ list, gaps, from, onAll }: Changes & { onAll?: () => void }) {
  return (
    <>
      {list.length > 0 && (
        <ol className="rows">
          {list.slice(0, SHOWN).map(({ row, at, what, gone }) => {
            const [icon, tone]: [IconName, string] = gone ? ["info", "info"] : LEVEL_TONE[row.level];
            return (
              <li key={row.key}>
                <span className={`row-icon tone-${tone}`}>
                  <Icon name={icon} size={20} />
                </span>
                <span className="row-text">
                  {row.title}
                  <span className="row-note">
                    {what}. Важность: {row.severity}
                    {row.label ? ` — ${row.label}` : ""}
                    {row.object ? ` — объект: ${row.object}` : ""}
                  </span>
                </span>
                <time dateTime={safeText(at, 40)}>{formatReportTime(at)}</time>
              </li>
            );
          })}
        </ol>
      )}
      {list.length > SHOWN && (
        <p>
          <button type="button" className="link" onClick={onAll}>
            …и ещё {list.length - SHOWN} — открыть «Историю»
          </button>
        </p>
      )}
      {gaps.length > 0 ? (
        <p role="note">Изменения известны не полностью: {gaps.join("; ")}.</p>
      ) : (
        list.length === 0 && (
          <Plaque kind="empty">
            {from ? `С первой проверки (${formatReportTime(from)}) новых` : "Новых"} и пропавших находок не замечено.
          </Plaque>
        )
      )}
      {from && (list.length > 0 || gaps.length > 0) && <p role="note">Сравниваем с первой сохранённой проверкой: {formatReportTime(from)}.</p>}
    </>
  );
}
