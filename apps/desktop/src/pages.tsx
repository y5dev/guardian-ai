import { type ReactNode, useEffect, useRef, useState } from "react";
import type { ActionOutcome, Component, Confidence, NotificationChoice, NotificationOff, ScanReport, Severity, ThreatSourceState } from "../../../packages/shared-types/src/generated";
import { incidents, matches, NO_FILTER, toRow, type Filter, type HistoryRow } from "./history";
import { Icon, type IconName, Shield } from "./icons";
import { expire, loadNormal, NORMAL_CHANGED, saveNormal, type Mark } from "./normal";
import { CATEGORIES, CATEGORY_LABEL, CATEGORY_SHORT, FAKE_WARNING, GAPS, loadSettings, saveSettings, syncPrefs, type NotifySettings } from "./notify";
import {
  actionLog,
  clearHistory,
  setThreatData,
  threatData,
  enableFirewall,
  history,
  notices,
  setNotices,
  SLOW_TICKS,
  type FixReply,
  type HistoryLoad,
  type LogLoad,
  type Notice,
  type NoticesReply,
  type ReportLoad,
  type Screen,
  type ServiceView,
} from "./service";
import {
  ACTION_NAME,
  buildTiles,
  buildView,
  CLEAR_RESULT,
  compName,
  consentResult,
  countSeverity,
  FIX_RESULT,
  FIX_TEXT,
  formatReportTime,
  formatSince,
  isOutdated,
  OTHER_ACCOUNT,
  OUTCOME_SHORT,
  safeText,
  SEVERITIES,
  SEVERITY_TEXT,
  SHOWN,
  TARGET_TEXT,
  type ComponentState,
  type DashboardView,
  type FixId,
  type Incident,
  type Problem,
  type Tile,
} from "./report";

// Недоверенные строки (имена программ, текст модели) выводятся только как текст JSX — без вставки HTML.

/** Состояние проверки без отчёта. */
export type Scan = Omit<Screen, "load">;
export const IDLE: Scan = { running: false, progress: null, canceling: false, cancelable: true, notice: null, ticks: 0, lost: 0, lastEnd: "none" };

const NOTICES: Record<Notice, string> = {
  canceled: "Проверка отменена: полный результат не получен. Её могли отменить вы или другой пользователь компьютера.",
  failed: "Проверка не завершилась из-за ошибки. Результата нет — это не значит, что всё в порядке.",
  too_often: "Проверку можно запускать не чаще раза в минуту: повторить можно примерно через минуту.",
  not_cancelable: "Эту проверку отменить нельзя: она запущена сразу после отменённой. Дождитесь её окончания.",
  nothing_to_cancel: "Сейчас нечего отменять: проверка уже закончилась.",
};

const MESSAGES: Record<"none" | "unavailable" | "foreign" | "error", string> = {
  none: "Проверка ещё не выполнялась. Это не значит, что всё в порядке: состояние защиты пока неизвестно.",
  unavailable: "Служба недоступна — состояние защиты неизвестно.",
  foreign: "Состояние защиты неизвестно: связь со службой заблокирована (см. тревогу выше).",
  error: "Не удалось получить отчёт. Состояние защиты неизвестно — попробуйте ещё раз.",
};

const outdatedText = (r: ScanReport, running: boolean) =>
  `Данные устарели: отчёт от ${formatReportTime(r.generated_at)}. ` +
  (Date.parse(r.generated_at) > Date.now()
    ? "Это позже часов компьютера — проверьте дату и время. "
    : "Текущим считается отчёт не старше двух часов. ") +
  (running ? "Проверяем, что сейчас." : "Что с защитой сейчас, неизвестно — запустите проверку.");

type PlaqueKind = "loading" | "empty" | "none" | "notice" | "stale" | "unavailable" | "error" | "foreign";
const PLAQUE_ICON: Record<PlaqueKind, [IconName, "info" | "warn" | "danger"]> = {
  loading: ["clock", "info"],
  empty: ["info", "info"],
  none: ["info", "info"],
  notice: ["info", "info"],
  stale: ["clock", "warn"],
  unavailable: ["warning", "warn"],
  error: ["warning", "warn"],
  foreign: ["warning", "danger"],
};

/**
 * Плашка состояния (T-0136) — одна на все экраны: значок, текст и при необходимости кнопка. Тревога связи заметнее
 * остальных (`alarm`), но role="alert" у неё нет: тревогу объявляет строка состояния окна (App) на любом экране,
 * второй alert дал бы двойное объявление.
 */
export function Plaque({
  kind,
  role,
  action,
  children,
}: {
  kind: PlaqueKind;
  role?: "status";
  action?: ReactNode;
  children: ReactNode;
}) {
  const [icon, tone] = PLAQUE_ICON[kind];
  return (
    <div className={`plaque tone-${tone}${kind === "foreign" ? " alarm" : ""}`} role={role}>
      <Icon name={icon} size={20} />
      <div>
        <p>{children}</p>
        {action}
      </div>
    </div>
  );
}

/** Скелет карточки на время загрузки: приглушённые полосы. Диктору не виден — загрузку называет плашка рядом. */
export function Skeleton({ lines = 3 }: { lines?: number }) {
  return (
    <div className="skeleton" aria-hidden="true">
      {Array.from({ length: lines }, (_, i) => (
        <span key={i} />
      ))}
    </div>
  );
}

/** Шаг исправления: кнопка → экран «что изменится» с подтверждением → выполнение → итог. */
export type FixStep = "idle" | "confirm" | "running" | FixReply;

/**
 * Исправление с подтверждением. Экран здесь — объяснение для человека; само подтверждение — окно UAC Windows вне
 * WebView (THREAT_MODEL, УГ-03): помощник с правами администратора запускает только Windows после «Да».
 */
export function Fix({
  fix,
  apply = enableFirewall,
  initial = "idle",
}: {
  fix: FixId;
  apply?: () => Promise<FixReply>;
  initial?: FixStep;
}) {
  const [step, setStep] = useState<FixStep>(initial);
  const t = FIX_TEXT[fix];
  if (step === "idle")
    return (
      <p>
        <button type="button" className="primary" onClick={() => setStep("confirm")}>
          {t.button}
        </button>
      </p>
    );
  if (step === "confirm")
    return (
      <div role="group" aria-label="Подтверждение исправления">
        <p>
          <strong>Что изменится:</strong> {t.change}
        </p>
        <p>
          <strong>Окно Windows:</strong> {t.rights}
        </p>
        <p>
          <strong>Как вернуть:</strong> {t.undo}
        </p>
        <p>
          <button
            type="button"
            className="primary"
            onClick={() => {
              setStep("running");
              void apply().then(setStep);
            }}
          >
            {t.confirm}
          </button>{" "}
          <button type="button" onClick={() => setStep("idle")}>
            Не менять
          </button>
        </p>
      </div>
    );
  return (
    <p role="status" aria-live="polite" className="fix-result">
      {step === "running" ? "Ждём ответа в окне Windows и результата исправления…" : FIX_RESULT[step]}
    </p>
  );
}

function MarkNormal({ p, onMark }: { p: Problem; onMark: (m: Mark) => void }) {
  const key = p.normalKey;
  if (key === null) return null;
  return (
    <p>
      <button
        type="button"
        aria-label={`Это нормально: ${p.title}${p.object ? `, ${p.object}` : ""}`}
        onClick={() => onMark({ key, title: p.title, object: p.object })}
      >
        Это нормально
      </button>
    </p>
  );
}

const SCORE_WORD: Record<DashboardView["verdict"], string> = { unknown: "неизвестно", ok: "проблем не найдено", attention: "требует внимания", risk: "под риском" };

// Значок состояния компонента; смысл несёт текст рядом.
const STATE_ICON: Record<ComponentState, [IconName, "ok" | "info" | "warn"]> = {
  checked: ["check-circle", "ok"],
  list_only: ["info", "info"],
  incomplete: ["warning", "warn"],
  list_incomplete: ["warning", "warn"],
  not_checked: ["warning", "warn"],
};

/** Оценка защиты: кольцо по `score`, цвет — как у щита итога. Без отчёта — «нет данных», а не 0 или 100. */
function ScoreCard({ v: view, tone }: { v: DashboardView | null; tone: string }) {
  // Устаревшая оценка о защите сейчас ничего не говорит: число не показываем.
  const v = view?.outdated ? null : view;
  const label = v
    ? `Оценка ${v.score} из 100, ${SCORE_WORD[v.verdict]}${v.partial ? ", только по проверенному" : ""}`
    : "Оценка защиты: нет данных";
  return (
    <section className="home-score" aria-labelledby="score-h">
      <h2 id="score-h">Оценка защиты</h2>
      <div className="score-body">
        <div role="img" aria-label={label} className={`ring tone-${tone}`}>
          <svg viewBox="0 0 120 120" aria-hidden="true" focusable="false">
            <circle className="ring-track" cx="60" cy="60" r="52" />
            {v && (
              <circle
                className="ring-fill"
                cx="60"
                cy="60"
                r="52"
                pathLength={100}
                strokeDasharray={`${v.score} 100`}
                transform="rotate(-90 60 60)"
              />
            )}
          </svg>
          <div className="ring-text">
            {v ? (
              <>
                <strong className="score">{v.score}</strong>
                <span className="muted">из 100</span>
                <span className="ring-word">{SCORE_WORD[v.verdict]}</span>
              </>
            ) : (
              <span className="muted">нет данных</span>
            )}
          </div>
        </div>
        <div className="score-notes">
          {v ? (
            <>
              <p className="muted">Начальная версия оценки{v.partial ? ", только по проверенному" : ""}.</p>
              <p>{v.infectionText}</p>
            </>
          ) : (
            <p className="muted">
              {view
                ? "Отчёт устарел: оценка появится после новой проверки. Сейчас оценки нет — это не 0 и не 100."
                : "Оценка появится, когда будет отчёт проверки. Без него оценки нет — это не 0 и не 100."}
            </p>
          )}
        </div>
      </div>
    </section>
  );
}

const cap = (t: string) => t[0].toUpperCase() + t.slice(1);

/** Проблемы по важности: кольцо из сегментов по всем находкам отчёта. Без отчёта — «нет данных». */
function SeverityCard({ report, onAll }: { report: ScanReport | null; onAll?: () => void }) {
  const c = report && countSeverity(report.findings);
  const total = c ? SEVERITIES.reduce((n, s) => n + c[s], 0) : 0;
  const cut = report?.truncated === true;
  let at = 0;
  return (
    <section className="home-sev" aria-labelledby="sev-h">
      <h2 id="sev-h">Проблемы по важности</h2>
      {!c ? (
        <p className="muted">нет данных</p>
      ) : (
        <>
          <div className="sev-body">
            {total === 0 ? (
              <p>В проверенном проблем не найдено.</p>
            ) : (
              <div
                role="img"
                aria-label={`Проблемы по важности: всего ${total}; ${SEVERITIES.map((s) => `${SEVERITY_TEXT[s]} — ${c[s]}`).join(", ")}${cut ? "; показано не всё" : ""}`}
                className="ring"
              >
                <svg viewBox="0 0 120 120" aria-hidden="true" focusable="false">
                  <circle className="ring-track" cx="60" cy="60" r="52" />
                  {SEVERITIES.filter((s) => c[s] > 0).map((s) => {
                    const seg = (
                      <circle
                        key={s}
                        className={`sev-seg sev-${s}`}
                        cx="60"
                        cy="60"
                        r="52"
                        pathLength={total}
                        strokeDasharray={`${c[s]} ${total}`}
                        strokeDashoffset={-at}
                        transform="rotate(-90 60 60)"
                      />
                    );
                    at += c[s];
                    return seg;
                  })}
                </svg>
                <div className="ring-text">
                  <strong className="score">{total}</strong>
                  <span className="muted">всего</span>
                </div>
              </div>
            )}
            <ul className="sev-legend">
              {SEVERITIES.map((s) => (
                <li key={s}>
                  <span className={`sev-dot sev-${s}`} aria-hidden="true" />
                  <span>{cap(SEVERITY_TEXT[s])}</span>
                  <strong>{c[s]}</strong>
                </li>
              ))}
            </ul>
          </div>
          {report?.other_account_data === true && <p role="note">Данные другой учётной записи не показаны.</p>}
          {cut && <p role="note">Отчёт урезан по размеру — показано не всё.</p>}
          <button type="button" className="link" onClick={onAll}>
            Все проблемы
          </button>
        </>
      )}
    </section>
  );
}

// Значок важности; саму важность называет текст карточки.
const SEVERITY_ICON: Record<Severity, [IconName, "info" | "warn" | "danger"]> = {
  critical: ["warning", "danger"],
  high: ["warning", "danger"],
  medium: ["warning", "warn"],
  low: ["info", "info"],
  info: ["info", "info"],
};

/** Отметки «это нормально» для отчёта: снятые отчётом не показываем; из хранилища их убирает App (`syncNormal`). */
function useMarks(report: Parameters<typeof buildView>[0]) {
  const [stored, setStored] = useState(loadNormal);
  // App снял отметки по истории службы — перечитать, иначе экран записал бы их обратно.
  useEffect(() => {
    const reload = () => setStored(loadNormal());
    window.addEventListener(NORMAL_CHANGED, reload);
    return () => window.removeEventListener(NORMAL_CHANGED, reload);
  }, []);
  const marks = expire(stored, report);
  useEffect(() => {
    if (marks.length !== stored.length) {
      saveNormal(marks);
      setStored(marks);
    }
  });
  const update = (next: Mark[]) => {
    setStored(next);
    saveNormal(next);
    void syncPrefs();
  };
  const mark = (m: Mark) => update([...marks.filter((x) => x.key !== m.key), { ...m, at: new Date().toISOString() }]);
  return { marks, update, mark, keys: new Set(marks.map((m) => m.key)) };
}

/** Карточка проблемы (T-0131) — одна и та же на главной и в «Отчёте»; исправление — через тот же `Fix`. */
function ProblemCard({ p, apply, onMark }: { p: Incident; apply?: () => Promise<FixReply>; onMark: (m: Mark) => void }) {
  const [icon, tone] = SEVERITY_ICON[p.level] ?? ["warning", "warn"];
  return (
    <li>
      <h3>
        <span className={`row-icon tone-${tone}`}>
          <Icon name={icon} size={20} />
        </span>
        {p.title}
      </h3>
      <p>
        Важность: <strong className={`tone-${tone}`}>{p.severity}</strong> ({p.ruleId})
        {p.label ? ` — ${p.label}` : ""}
        {p.object ? ` — объект: ${p.object}` : ""}
      </p>
      <p>Почему: {p.why}</p>
      <p>Что сделать вручную: {p.todo}</p>
      {p.related.length > 0 && (
        <>
          <p>Связано с тем же объектом:</p>
          <ul>
            {p.related.map((x) => (
              <li key={x.key}>
                {x.title} — {x.severity} ({x.ruleId}){x.object ? ` — объект: ${x.object}` : ""}. {x.why}
                <MarkNormal p={x} onMark={onMark} />
              </li>
            ))}
          </ul>
        </>
      )}
      <div className="problem-actions">
        {p.fix && <Fix fix={p.fix} apply={apply} />}
        <MarkNormal p={p} onMark={onMark} />
      </div>
    </li>
  );
}

/** Что проверено: компоненты и примечания. */
function Checked({ v }: { v: DashboardView }) {
  return (
    <section aria-labelledby="comp-h">
      <h2 id="comp-h">Что проверено</h2>
      <ul className="rows">
        {v.components.map((c) => {
          const fresh = !(v.outdated && c.state === "checked");
          const [icon, tone] = fresh ? STATE_ICON[c.state] : (["clock", "info"] as const);
          return (
            <li key={c.id}>
              <span className={`row-icon tone-${tone}`}>
                <Icon name={icon} size={20} />
              </span>
              <span className="row-text">
                {c.name}: <span className={fresh ? `state state-${c.state}` : "state"}>{c.text}{fresh ? "" : " раньше"}</span>
                {c.note && <span className="row-note">{c.note}</span>}
              </span>
            </li>
          );
        })}
      </ul>
      <p>
        Автозагрузка и программы из профиля пользователя (HKCU) службой пока не проверяются — это «не проверено», а
        не «в порядке».
      </p>
    </section>
  );
}

/** Карточки под итогом и оценкой. Обёртки — места сетки: main (T-0131, T-0132), side (T-0130, T-0133). */
function ReportView({
  report,
  stale,
  running,
  apply,
  events,
  onReport,
}: {
  report: ScanReport;
  stale: boolean;
  running: boolean;
  apply?: () => Promise<FixReply>;
  events: ReactNode;
  onReport?: () => void;
}) {
  const { marks, update, mark, keys } = useMarks(report);
  const v: DashboardView = buildView(report, stale, running, keys, undefined, isOutdated(report));
  return (
    <>
      <div className="home-main">
        <section className="next" aria-labelledby="next-h">
          <h2 id="next-h">Следующий шаг</h2>
          <p>
            {v.next.from && <strong>{v.next.from.replace(/\.$/, "")}: </strong>}
            {v.next.text}
          </p>
        </section>
        <section aria-labelledby="top-h">
          <h2 id="top-h">Главные проблемы</h2>
          {v.problems.length === 0 ? (
            <p>
              {v.outdated
                ? "Отчёт устарел: есть ли проблемы сейчас, неизвестно."
                : v.hidden > 0
                ? "Кроме отмеченного вами как нормальное, проблем в проверенном не найдено."
                : "Проблем в проверенном не найдено."}
            </p>
          ) : (
            <ol className="problems">
              {v.problems.map((p) => (
                <ProblemCard key={p.key} p={p} apply={apply} onMark={mark} />
              ))}
            </ol>
          )}
          {v.more > 0 && (
            <p>
              <button type="button" className="link" onClick={onReport}>
                …и ещё {v.more} — открыть «Отчёт»
              </button>
            </p>
          )}
        </section>
        {marks.length > 0 && (
          <section aria-labelledby="normal-h">
            <h2 id="normal-h">Отмечено вами как нормальное</h2>
            <p>
              Отмеченное не показывается в списке проблем и не вызывает уведомлений у вашей учётной записи. Оценку и итог
              проверки отметки не меняют. Если находка пропадёт из проверенного, отметка снимется.
            </p>
            <ul>
              {marks.map((m) => (
                <li key={m.key}>
                  {safeText(m.title, 120)}
                  {m.object ? ` — ${safeText(m.object)}` : ""}{" "}
                  <button
                    type="button"
                    aria-label={`Вернуть в список: ${safeText(m.title, 120)}`}
                    onClick={() => update(marks.filter((x) => x.key !== m.key))}
                  >
                    Вернуть в список
                  </button>
                </li>
              ))}
            </ul>
          </section>
        )}
        <SeverityCard report={v.outdated && report.findings.length === 0 ? null : report} onAll={onReport} />
      </div>
      <div className="home-side">
        {events}
        <Checked v={v} />
      </div>
      <p className="home-foot">Программа ничего не изменяет на компьютере без вашего подтверждения.</p>
    </>
  );
}

function Progress({ scan, onCancel }: { scan: Scan; onCancel?: () => void }) {
  const p = scan.progress;
  return (
    <div role="status" aria-live="polite">
      {scan.canceling ? (
        <p>Отменяем: текущий этап дорабатывает, это займёт немного времени. Проверка ещё не остановлена.</p>
      ) : (
        <p>
          Проверка идёт{p === null ? "…" : `: ${p}%`}
          {p !== null && <progress value={p} max={100} aria-label="Ход проверки" />}
        </p>
      )}
      {scan.lost > 0 && (
        <p role="alert">
          Состояние проверки неизвестно: служба не ответила. Проверка могла продолжаться — спрашиваем ещё раз
          (попытка {scan.lost}).
        </p>
      )}
      {scan.ticks >= SLOW_TICKS && (
        <p role="alert">
          Проверка идёт необычно долго (больше двух минут): служба ждёт ответа от системы. Подождите ещё
          {scan.cancelable && !scan.canceling ? " или отмените её и повторите позже" : ""}; если так и не закончится,
          откройте «Безопасность Windows» и посмотрите состояние там — здесь оно пока неизвестно.
        </p>
      )}
      <p>Проверка общая для компьютера: её мог запустить или отменить другой пользователь.</p>
      {!scan.canceling && scan.cancelable && (
        <p>
          <button type="button" onClick={onCancel}>
            Отменить проверку
          </button>
        </p>
      )}
      {!scan.canceling && !scan.cancelable && (
        <p>Эту проверку отменить нельзя: она запущена сразу после отменённой. Дождитесь её окончания.</p>
      )}
    </div>
  );
}

// Прежний отчёт — пока идёт новая проверка или последняя закончилась отменой/сбоем (а не по последнему уведомлению:
// «слишком часто» или «нечего отменять» его не отменяют).
const endedBadly = (scan: Scan) => !scan.running && (scan.lastEnd === "canceled" || scan.lastEnd === "failed");

const CHECK_ICON: Record<DashboardView["verdict"], [IconName, "ok" | "info" | "warn" | "danger"]> = {
  ok: ["check-circle", "ok"],
  attention: ["warning", "warn"],
  risk: ["warning", "danger"],
  unknown: ["info", "info"],
};

// Значок плашки по смыслу; «не знаем» — всегда info, а не щит с галочкой.
const TILE_ICON: Record<Tile["id"], Record<Tile["tone"], IconName>> = {
  realtime: { ok: "shield-check", warn: "warning", unknown: "info" },
  bases: { ok: "refresh", warn: "warning", unknown: "info" },
  service: { ok: "check-circle", warn: "warning", unknown: "info" },
};

/** Плашки блока итога (T-0138), как в макете: значок, подпись, значение. */
function Tiles({ tiles, note }: ReturnType<typeof buildTiles>) {
  return (
    <div className="tiles">
      <ul aria-label="Состояние защиты">
        {tiles.map((t) => (
          <li key={t.id} data-tile={t.id} className={`tone-${t.tone}`}>
            <Icon name={TILE_ICON[t.id][t.tone]} />
            <span>
              <span className="tile-label">{t.label}</span> <strong>{t.value}</strong>
            </span>
          </li>
        ))}
      </ul>
      {note && <p className="muted">{note}</p>}
    </div>
  );
}

/** Время строки события: машинное — в атрибуте (только по форме), человеку — `formatReportTime`. */
function When({ at }: { at: string }) {
  return <time dateTime={safeText(at, 40)}>{formatReportTime(at)}</time>;
}

/**
 * Последние события (T-0133): последняя проверка, затем до 4 самых новых записей журнала (служба отдаёт их от старых
 * к новым). Только наши тексты по кодам; прошлых проверок нет — истории отчётов пока нет.
 */
function Events({
  check,
  log,
  onOpenLog,
}: {
  check: { tone: DashboardView["verdict"]; text: string; at?: string };
  log: LogLoad;
  onOpenLog?: () => void;
}) {
  const [icon, tone] = CHECK_ICON[check.tone];
  return (
    <section className="events" aria-labelledby="events-h">
      <div className="card-head">
        <h2 id="events-h">Последние события</h2>
        <button type="button" className="link" onClick={onOpenLog}>
          Весь журнал
        </button>
      </div>
      <ol className="rows">
        <li>
          <span className={`row-icon tone-${tone}`}>
            <Icon name={icon} size={20} />
          </span>
          <span className="row-text">
            Проверка компьютера<span className="row-note">{check.text}</span>
          </span>
          {check.at && <When at={check.at} />}
        </li>
        {log.kind === "log" &&
          log.log
            .slice(-4)
            .reverse()
            .map((r, i) => {
              const [icon, tone] = OUTCOME_ICON[r.outcome];
              return (
                <li key={i}>
                  <span className={`row-icon tone-${tone}`}>
                    <Icon name={icon} size={20} />
                  </span>
                  <span className="row-text">
                    {ACTION_NAME[r.action_id]}
                    <span className="row-note">
                      {TARGET_TEXT[r.target]}: {OUTCOME_SHORT[r.outcome]}
                    </span>
                  </span>
                  <When at={r.at} />
                </li>
              );
            })}
      </ol>
      {log.kind !== "log" ? (
        <Plaque kind={log.kind} role="status">
          {LOG_MESSAGES[log.kind]}
        </Plaque>
      ) : (
        log.log.length === 0 && <Plaque kind="empty">Изменений не было.</Plaque>
      )}
    </section>
  );
}

const NOTICE_REFUSAL: Record<Exclude<NoticesReply["state"], "ok">, string> = {
  cancelled: "Уведомления остались включены.",
  too_often: "Не изменено: слишком часто. Подождите немного и повторите.",
  not_saved: "Не изменено: служба не смогла сделать запись в журнале действий.",
  unavailable: "Служба не ответила: изменилась ли настройка, неизвестно.",
  foreign: "Не изменено: связь со службой заблокирована.",
};

/**
 * Какие уведомления выключены — по словам службы (T-0196). `undefined` — ещё спрашиваем, `null` — служба не ответила.
 * `refresh` — спросить заново, когда значение сменилось.
 */
function useNotices(initial?: NotificationOff[], refresh?: unknown) {
  const [off, setOff] = useState<NotificationOff[] | null | undefined>(initial);
  const [busy, setBusy] = useState(false);
  const [refusal, setRefusal] = useState("");
  // Служба замолчала — остаётся последнее, что она сказала: плашка «выключены» не должна пропадать.
  const read = async () => {
    const r = await notices();
    setOff((prev) => (r.state === "ok" ? r.off : (prev ?? null)));
  };
  useEffect(() => {
    if (!initial) void read();
  }, [initial, refresh]);
  const change = async (category: NotificationChoice, enabled: boolean) => {
    setBusy(true);
    setRefusal("");
    const r = await setNotices(category, enabled);
    if (r.state === "ok") setOff(r.off);
    else {
      setRefusal(NOTICE_REFUSAL[r.state]);
      await read();
    }
    setBusy(false);
  };
  return { off, busy, refusal, change };
}

/** Постоянная плашка: что выключено и с какого времени (по журналу службы). */
function NoticesOff({ off, busy, refusal, change }: ReturnType<typeof useNotices>) {
  if (!off?.length) return null;
  const all = off.length === CATEGORIES.length && off.every((o) => o.since === off[0].since);
  return (
    <Plaque
      kind="stale"
      role="status"
      action={
        <>
          <button type="button" disabled={busy} onClick={() => void change("all", true)}>
            Включить
          </button>
          {refusal && <p>{refusal}</p>}
        </>
      }
    >
      {all
        ? `Уведомления выключены с ${formatSince(off[0].since)}.`
        : `Уведомления выключены: ${off.map((o) => `${CATEGORY_SHORT[o.category]} — с ${formatSince(o.since)}`).join("; ")}.`}{" "}
      Если здесь что-то изменится, вы узнаете об этом, только открыв Guardian.
    </Plaque>
  );
}

export function Dashboard({
  service,
  load,
  scan = IDLE,
  onRescan,
  onCancel,
  onFix = enableFirewall,
  onOpenLog,
  log: initialLog,
  getLog = actionLog,
  onReport,
  noticesOff,
}: {
  service: ServiceView;
  load: ReportLoad;
  scan?: Scan;
  onRescan?: () => void;
  onCancel?: () => void;
  onFix?: () => Promise<FixReply>;
  onOpenLog?: () => void;
  /** Готовый журнал (стенд, тесты) — тогда службу не спрашиваем. */
  log?: LogLoad;
  getLog?: () => Promise<LogLoad>;
  /** Переход в раздел «Отчёт». */
  onReport?: () => void;
  /** Готовый ответ службы о выключенных уведомлениях (стенд, тесты). */
  noticesOff?: NotificationOff[];
}) {
  const mute = useNotices(noticesOff, load.kind === "report" ? load.report.report_id : load.kind);
  // Журнал: один запрос при открытии экрана и ещё один после исправления (`fixes`); опроса по таймеру нет.
  const [log, setLog] = useState<LogLoad>(initialLog ?? { kind: "loading" });
  const [fixes, setFixes] = useState(0);
  useEffect(() => {
    if (initialLog) return;
    let alive = true;
    void getLog().then((l) => alive && setLog(l));
    return () => {
      alive = false;
    };
    // getLog не в зависимостях: новая функция при перерисовке не должна давать новый запрос.
  }, [initialLog, fixes]);
  const fix = async () => {
    const r = await onFix();
    setFixes((n) => n + 1);
    return r;
  };
  const first = load.kind === "none" && !scan.running;
  const ended = endedBadly(scan);
  const stale = load.kind === "report" && (scan.running || ended);
  const outdated = load.kind === "report" && isOutdated(load.report);
  const v = load.kind === "report" ? buildView(load.report, stale, scan.running, undefined, undefined, outdated) : null;
  // «Проблем не найдено» при выключенных уведомлениях — ещё не «всё в порядке».
  const muted = v?.verdict === "ok" && !!mute.off?.length;
  const verdict = muted ? "attention" : v?.verdict;
  const verdictText = muted ? `${v.verdictText} Но уведомления выключены.` : v?.verdictText;
  // Щит повторяет вердикт из заголовка; прежний «без проблем» текущим зелёным не показываем.
  const tone = !v || !verdict || (stale && v.verdict === "ok") ? "unknown" : verdict;
  const events = (
    <Events
      check={
        v && load.kind === "report"
          ? { tone, text: v.outdated ? (scan.running ? "идёт сейчас" : "данные устарели") : v.verdictText, at: load.report.generated_at }
          : { tone: "unknown", text: scan.running ? "идёт сейчас" : first ? "ещё не выполнялась" : "результат неизвестен" }
      }
      log={log}
      onOpenLog={onOpenLog}
    />
  );
  return (
    <section aria-labelledby="dash-h" aria-busy={scan.running || load.kind === "loading"}>
      <h1 id="dash-h">Dashboard</h1>
      <div className="home">
        <section className="hero" aria-labelledby="hero-h">
          <div>
            {/* Тревогу объявляет строка состояния (App): здесь только текст, без второго role="alert". */}
            {/* «работает» уже говорит плашка; прочее — с пояснением строкой. */}
            {(service.alarm || service.text !== "работает") && (
              <p className={service.alarm ? "alarm" : undefined}>Служба: {service.text}</p>
            )}
            {v?.infected && (
              <p role="alert" className="alarm">
                Найдены признаки заражения. Запустите полную проверку Microsoft Defender.
              </p>
            )}
            {v?.diagnosticOnly && (
              <p role="alert" className="alarm">
                Эта версия Windows не поддерживается, поэтому Guardian работает в режиме диагностики: показывает состояние
                защиты и ничего не исправляет. Перейдите на поддерживаемую версию Windows.
              </p>
            )}
            <div role="status" aria-live="polite">
              {ended && (
                <Plaque kind={scan.lastEnd === "failed" ? "error" : "notice"}>
                  {NOTICES[scan.lastEnd as "canceled" | "failed"]}
                </Plaque>
              )}
              {scan.notice && scan.notice !== "canceled" && scan.notice !== "failed" && (
                <Plaque kind="notice">{NOTICES[scan.notice]}</Plaque>
              )}
              {load.kind === "loading" && <Plaque kind="loading">Загрузка отчёта…</Plaque>}
              {load.kind !== "loading" && load.kind !== "report" && <Plaque kind={load.kind}>{MESSAGES[load.kind]}</Plaque>}
              {outdated ? (
                <Plaque kind="stale">{outdatedText(load.report, scan.running)}</Plaque>
              ) : (
                stale && v && (
                  <Plaque kind="stale">Ниже прежний отчёт от {v.generatedAt}: новой полной проверки он не отражает.</Plaque>
                )
              )}
            </div>
            <NoticesOff {...mute} />
            <h2 id="hero-h" className={verdict ? `verdict verdict-${verdict}` : "verdict"}>
              {v ? verdictText : first ? "Первая проверка" : "Состояние защиты неизвестно"}
            </h2>
            {first && (
              <>
                <p>
                  Проверка только читает состояние защиты Windows, ничего не меняет и не требует учётной записи или
                  интернета. Результат останется на этом компьютере.
                </p>
                <p role="note">{FAKE_WARNING}</p>
              </>
            )}
            {v && <p className="muted">Отчёт от {v.generatedAt}</p>}
            {v?.otherAccount && <p role="note">{OTHER_ACCOUNT}</p>}
            {v?.truncated && (
              <p role="note">
                Показано не всё: отчёт урезан по размеру (часть событий или находок отброшена, самые серьёзные
                оставлены).
              </p>
            )}
            <Tiles {...buildTiles(load.kind === "report" ? load.report : null, stale, service, outdated)} />
            <p>
              <button
                type="button"
                className="primary"
                onClick={onRescan}
                disabled={scan.running || load.kind === "loading" || load.kind === "foreign"}
              >
                {scan.running ? "Проверка…" : first ? "Проверить компьютер" : "Проверить ещё раз"}
              </button>
            </p>
            {scan.running && <Progress scan={scan} onCancel={onCancel} />}
          </div>
          <Shield tone={tone} />
        </section>
        {load.kind === "loading" ? (
          <>
            <section className="home-score">
              <Skeleton lines={4} />
            </section>
            <div className="home-main">
              <section>
                <Skeleton />
              </section>
            </div>
            <div className="home-side">
              <section>
                <Skeleton />
              </section>
            </div>
          </>
        ) : load.kind === "report" ? (
          <>
            <ScoreCard v={v} tone={tone} />
            <ReportView
              report={load.report}
              stale={stale}
              running={scan.running}
              apply={fix}
              onReport={onReport}
              events={events}
            />
          </>
        ) : (
          <>
            <ScoreCard v={null} tone={tone} />
            <div className="home-main">
              <SeverityCard report={null} />
            </div>
            <div className="home-side">{events}</div>
          </>
        )}
      </div>
    </section>
  );
}

const LEVELS: Severity[] = ["critical", "high", "medium", "low", "info"];

/** Экран «Отчёт»: тот же отчёт, что на главной (из App, без нового запроса), — все находки, фильтр и что проверено. */
export function Report({
  service,
  load,
  scan = IDLE,
  onFix,
  onRescan,
  getThreats = threatData,
}: {
  service: ServiceView;
  load: ReportLoad;
  scan?: Scan;
  onFix?: () => Promise<FixReply>;
  onRescan?: () => void;
  getThreats?: () => Promise<boolean | null>;
}) {
  const stale = load.kind === "report" && (scan.running || endedBadly(scan));
  return (
    <section aria-labelledby="report-h" aria-busy={scan.running || load.kind === "loading"}>
      <h1 id="report-h">Отчёт</h1>
      {load.kind === "report" ? (
        <FullReport report={load.report} stale={stale} running={scan.running} apply={onFix} onRescan={onRescan} getThreats={getThreats} />
      ) : (
        <section>
          {/* Тревогу объявляет строка состояния (App): здесь только текст. */}
          <p className={service.alarm ? "alarm" : undefined}>Служба: {service.text}</p>
          {load.kind === "loading" ? (
            <>
              <Plaque kind="loading" role="status">
                Загрузка отчёта…
              </Plaque>
              <Skeleton lines={5} />
            </>
          ) : (
            <Plaque kind={load.kind} role="status">
              {MESSAGES[load.kind]}
            </Plaque>
          )}
        </section>
      )}
    </section>
  );
}

function FullReport({
  report,
  stale,
  running,
  apply,
  onRescan,
  getThreats,
}: {
  report: Parameters<typeof buildView>[0];
  stale: boolean;
  running: boolean;
  apply?: () => Promise<FixReply>;
  onRescan?: () => void;
  getThreats: () => Promise<boolean | null>;
}) {
  const [level, setLevel] = useState<Severity | null>(null);
  const { mark, keys } = useMarks(report);
  const v = buildView(report, stale, running, keys, Infinity, isOutdated(report));
  const count = (l: Severity) => v.problems.filter((p) => p.level === l).length;
  const shown = level ? v.problems.filter((p) => p.level === level) : v.problems;
  return (
    <div className="home report">
      <section className="hero" aria-labelledby="rep-verdict-h">
        <div>
          {v.outdated ? (
            <Plaque
              kind="stale"
              role="status"
              action={
                <button type="button" onClick={onRescan} disabled={running}>
                  {running ? "Проверка…" : "Проверить ещё раз"}
                </button>
              }
            >
              {outdatedText(report, running)}
            </Plaque>
          ) : (
            stale && (
              <Plaque kind="stale" role="status">
                Ниже прежний отчёт от {v.generatedAt}: новой полной проверки он не отражает.
              </Plaque>
            )
          )}
          {v.infected && (
            <p role="alert" className="alarm">
              Найдены признаки заражения. Запустите полную проверку Microsoft Defender.
            </p>
          )}
          <h2 id="rep-verdict-h" className={`verdict verdict-${v.verdict}`}>
            {v.verdictText}
          </h2>
          <p className="muted">
            Отчёт от {v.generatedAt}
            {v.outdated ? "" : ` · оценка ${v.score} из 100${v.partial ? ", только по проверенному" : ""}`}
          </p>
          {v.otherAccount && <p role="note">{OTHER_ACCOUNT}</p>}
          {v.truncated && (
            <p role="note">
              Показано не всё: отчёт урезан по размеру (часть событий или находок отброшена, самые серьёзные оставлены).
            </p>
          )}
        </div>
      </section>
      <div className="home-main">
        <section aria-labelledby="all-h">
          <h2 id="all-h">Все проблемы: {v.problems.length}</h2>
          {v.problems.length > 0 && (
            <div className="filters" role="group" aria-label="Важность">
              <button type="button" aria-pressed={level === null} onClick={() => setLevel(null)}>
                Все ({v.problems.length})
              </button>
              {LEVELS.filter((l) => count(l) > 0).map((l) => (
                <button type="button" key={l} aria-pressed={level === l} onClick={() => setLevel(l)}>
                  {SEVERITY_TEXT[l][0].toUpperCase() + SEVERITY_TEXT[l].slice(1)} ({count(l)})
                </button>
              ))}
            </div>
          )}
          {v.problems.length === 0 ? (
            <p>
              {v.outdated
                ? "Отчёт устарел: есть ли проблемы сейчас, неизвестно."
                : v.hidden > 0
                ? "Кроме отмеченного вами как нормальное, проблем в проверенном не найдено."
                : "Проблем в проверенном не найдено."}
            </p>
          ) : (
            <ol className="problems">
              {shown.map((p) => (
                <ProblemCard key={p.key} p={p} apply={apply} onMark={mark} />
              ))}
            </ol>
          )}
          {v.hidden > 0 && <p className="muted">Отмеченное вами как нормальное не показано: вернуть его можно на главной.</p>}
        </section>
        {report.vulnerabilities ? (
          <Vulnerable check={report.vulnerabilities} />
        ) : (
          <NoComparison otherAccount={v.otherAccount} getThreats={getThreats} />
        )}
      </div>
      <div className="home-side">
        <Checked v={v} />
      </div>
      <p className="home-foot">Программа ничего не изменяет на компьютере без вашего подтверждения.</p>
    </div>
  );
}

const CONFIDENCE_TEXT: Record<Confidence, string> = {
  high: "версия уязвима, издатель совпал",
  medium: "версия уязвима, но издатель не подтверждён или есть дополнительные условия",
  low: "совпало только название, версия не проверялась",
};
const SOURCE_NAME = { cisa_kev: "CISA KEV", nvd: "NVD" } as const;
const SOURCE_TEXT: Record<ThreatSourceState, string> = {
  fresh: "данные свежие",
  partial: "часть данных устарела и не использована",
  expired: "данные старше 7 дней и не использованы",
  unavailable: "данных нет",
};
const FIRST_MATCHES = 20;

/** Поля совпадений в отчёте нет: причину называем только ту, что знаем; совет разрешить — только если не разрешено. */
function NoComparison({ otherAccount, getThreats }: { otherAccount: boolean; getThreats: () => Promise<boolean | null> }) {
  const [allowed, setAllowed] = useState<boolean | null>(null);
  useEffect(() => {
    let alive = true;
    void getThreats().then((v) => alive && setAllowed(v));
    return () => {
      alive = false;
    };
  }, [getThreats]);
  const why =
    allowed === false
      ? "Причина: загрузка данных об уязвимостях не разрешена. Чтобы сравнивать, разрешите её в разделе «Настройки» и запустите проверку."
      : otherAccount
        ? "Причина: раздел скрыт, потому что данные относятся к другой учётной записи."
        : allowed === true
          ? "Загрузка разрешена, но когда шла проверка, данные ещё не были загружены. Запустите проверку позже."
          : "Возможные причины: загрузка данных не разрешена, отчёт относится к другой учётной записи или данные ещё не загружены.";
  return (
    <section aria-labelledby="vuln-h">
      <h2 id="vuln-h">Уязвимые программы: нет данных</h2>
      <p>В этом отчёте сравнения нет. {why}</p>
    </section>
  );
}

/** Совпадения установленных программ с CISA KEV и NVD (T-0155). Имена программ — недоверенный текст. */
function Vulnerable({ check }: { check: NonNullable<ScanReport["vulnerabilities"]> }) {
  const [all, setAll] = useState(false);
  const shown = all ? check.items : check.items.slice(0, FIRST_MATCHES);
  const total = check.items.length + check.omitted;
  const checked = check.sources.some((s) => s.state === "fresh" || s.state === "partial");
  const stale = check.sources.some((s) => s.state === "expired");
  const gaps = check.sources.some((s) => s.state !== "fresh");
  const onlyLow = total > 0 && check.items.every((m) => m.confidence === "low");
  const title = onlyLow ? "Возможные совпадения" : "Уязвимые программы";
  const count = total > 0 || checked ? total : stale ? "данные устарели" : "нет данных";
  const empty = !checked
    ? stale
      ? "Данные об уязвимостях устарели, и сравнивать с ними нельзя. Есть ли уязвимые программы, неизвестно."
      : "Данных для сравнения нет. Есть ли уязвимые программы, неизвестно."
    : `Совпадений не найдено${gaps ? ", но не всё проверено: часть данных отсутствует или устарела" : ""}. Это не значит, что уязвимостей нет: в списках есть не всё.`;
  return (
    <section aria-labelledby="vuln-h">
      <h2 id="vuln-h">
        {title}: {count}
      </h2>
      <p>
        {total > 0
          ? "Совпадения установленных программ с открытыми списками уязвимостей. Это повод обновить программу, а не доказательство, что компьютер взломан."
          : empty}
      </p>
      <ul>
        {shown.map((m, i) => (
          <li key={i}>
            {m.confidence === "low" ? "Не подтверждено: " : ""}
            <strong>
              {safeText(m.program)} {safeText(m.version ?? "", 60)}
            </strong>{" "}
            — {safeText(m.cve, 30)}
            {m.known_exploited ? (m.confidence === "low" ? ", саму уязвимость используют в атаках" : ", уже используется в атаках") : ""} ({SOURCE_NAME[m.source]};{" "}
            {CONFIDENCE_TEXT[m.confidence]})
          </li>
        ))}
      </ul>
      {shown.length < check.items.length && (
        <button type="button" onClick={() => setAll(true)}>
          Показать все ({check.items.length})
        </button>
      )}
      {check.omitted > 0 && <p>Ещё {check.omitted} не показано: список ограничен, самые важные — в начале.</p>}
      <p className="muted">
        {check.sources
          .map((s) => `${SOURCE_NAME[s.source]}: ${SOURCE_TEXT[s.state]}${s.as_of ? ` (дата данных: ${formatReportTime(s.as_of)})` : ""}`)
          .join("; ")}
        .
      </p>
    </section>
  );
}

const LOG_MESSAGES: Record<"loading" | "unavailable" | "foreign", string> = {
  loading: "Загрузка журнала…",
  unavailable: "Служба недоступна — журнал получить не удалось.",
  foreign: "Связь со службой заблокирована (см. тревогу на главной) — журнал получить не удалось.",
};

// Значок и его цвет по итогу; смысл несёт текст строки.
const OUTCOME_ICON: Record<ActionOutcome, [IconName, "ok" | "info" | "warn" | "danger"]> = {
  done: ["check-circle", "ok"],
  already_done: ["check-circle", "ok"],
  not_applicable: ["info", "info"],
  managed_by_policy: ["lock", "info"],
  not_effective: ["warning", "warn"],
  rolled_back: ["warning", "warn"],
  no_permission: ["lock", "warn"],
  too_often: ["clock", "warn"],
  failed: ["warning", "danger"],
};

/** Журнал действий службы: что изменено, когда и чем кончилось. Только наши тексты по кодам из перечней. */
export function ActionLog({ load: initial, get = actionLog }: { load?: LogLoad; get?: () => Promise<LogLoad> }) {
  const [load, setLoad] = useState<LogLoad>(initial ?? { kind: "loading" });
  useEffect(() => {
    if (initial) return;
    let alive = true;
    void get().then((l) => alive && setLoad(l));
    return () => {
      alive = false;
    };
  }, [initial, get]);
  return (
    <section aria-labelledby="log-h" aria-busy={load.kind === "loading"}>
      <h1 id="log-h">Журнал действий</h1>
      <section>
        <p>
          Здесь — изменения, которые помощник Guardian пытался сделать по вашему подтверждению в окне Windows, и чем
          это кончилось. Ещё здесь — выключение и включение уведомлений: эти записи делает служба. Журнал общий для
          компьютера, и чья учётная запись это сделала, в нём не указано. Он хранится там, куда без прав администратора записать нельзя; удалить записи из программы
          нельзя.
        </p>
      </section>
      <section>
        {load.kind !== "log" ? (
          <>
            <Plaque kind={load.kind} role="status">
              {LOG_MESSAGES[load.kind]}
            </Plaque>
            {load.kind === "loading" && <Skeleton />}
          </>
        ) : load.log.length === 0 ? (
          <Plaque kind="empty">Изменений не было.</Plaque>
        ) : (
          <ol className="rows">
            {load.log.map((r, i) => {
              const [icon, tone] = OUTCOME_ICON[r.outcome];
              return (
                <li key={i}>
                  <span className={`row-icon tone-${tone}`}>
                    <Icon name={icon} size={20} />
                  </span>
                  <span className="row-text">
                    {ACTION_NAME[r.action_id]} ({TARGET_TEXT[r.target]}):{" "}
                    {r.action_id === "clear_history" && r.outcome === "failed"
                      ? "сбой, часть отчётов могла остаться"
                      : OUTCOME_SHORT[r.outcome]}
                  </span>
                  <time dateTime={safeText(r.at, 40)}>{safeText(r.at, 40)}</time>
                </li>
              );
            })}
          </ol>
        )}
      </section>
    </section>
  );
}

const HISTORY_MESSAGES: Record<"loading" | "unavailable" | "foreign", string> = {
  loading: "Загрузка истории…",
  unavailable: "Служба недоступна — историю получить не удалось.",
  foreign: "Связь со службой заблокирована (см. тревогу на главной) — историю получить не удалось.",
};

const LEVEL_TONE: Record<Severity, [IconName, "ok" | "info" | "warn" | "danger"]> = {
  info: ["info", "info"],
  low: ["info", "info"],
  medium: ["warning", "warn"],
  high: ["warning", "danger"],
  critical: ["warning", "danger"],
};

function HistoryText({ r }: { r: HistoryRow }) {
  return (
    <>
      <strong>{r.title}</strong>
      <br />
      Важность: {r.severity} ({r.ruleId}){r.label ? ` — ${r.label}` : ""}
      {r.object ? ` — объект: ${r.object}` : ""}
      <br />
      Замечено: с {safeText(r.firstSeen, 40)} по {safeText(r.lastSeen, 40)}
      {r.goneAt ? `. Пропало по проверке от ${safeText(r.goneAt, 40)}.` : ""}
    </>
  );
}

/** Удаление истории: экран «что произойдёт» → окно UAC Windows → итог. */
function ClearHistory({ apply, onDone }: { apply: () => Promise<FixReply>; onDone: () => void }) {
  const [step, setStep] = useState<FixStep>("idle");
  if (step === "confirm")
    return (
      <div role="group" aria-label="Подтверждение удаления истории">
        <p>
          <strong>Что произойдёт:</strong> все сохранённые отчёты будут удалены без возможности восстановления. Запись о
          том, что историю удалили, останется в журнале действий. Текущее состояние защиты не изменится.
        </p>
        <p>
          <strong>Окно Windows:</strong> удалять отчёты могут только администраторы, поэтому Windows спросит разрешение.
        </p>
        <p>
          <button
            type="button"
            className="danger"
            onClick={() => {
              setStep("running");
              void apply().then((reply) => {
                setStep(reply);
                onDone();
              });
            }}
          >
            Удалить историю
          </button>{" "}
          <button type="button" onClick={() => setStep("idle")}>
            Не удалять
          </button>
        </p>
      </div>
    );
  return (
    <>
      <p>
        <button type="button" disabled={step === "running"} onClick={() => setStep("confirm")}>
          Удалить историю…
        </button>
      </p>
      {step !== "idle" && (
        <p role="status" aria-live="polite">
          {step === "running" ? "Ждём ответа в окне Windows…" : CLEAR_RESULT[step]}
        </p>
      )}
    </>
  );
}

/** История событий и инцидентов: поиск, фильтры, удаление по запросу. */
export function HistoryPage({
  load: initial,
  get = history,
  clear = clearHistory,
}: {
  load?: HistoryLoad;
  get?: () => Promise<HistoryLoad>;
  clear?: () => Promise<FixReply>;
}) {
  const [load, setLoad] = useState<HistoryLoad>(initial ?? { kind: "loading" });
  const [filter, setFilter] = useState<Filter>(NO_FILTER);
  const [round, setRound] = useState(0);
  const search = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (initial) return;
    let alive = true;
    void get().then((l) => alive && setLoad(l));
    return () => {
      alive = false;
    };
  }, [initial, get, round]);
  const set = (p: Partial<Filter>) => setFilter((f) => ({ ...f, ...p }));
  const all = load.kind === "history" ? load.history.items.map(toRow) : [];
  const found = incidents(all.filter((r) => matches(r, filter)));
  return (
    <section aria-labelledby="history-h" aria-busy={load.kind === "loading"}>
      <h1 id="history-h">История</h1>
      <section>
        <p>
          События и инциденты: находки проверок за последние 90 дней; более старые отчёты удаляются автоматически. История хранится только на
          этом компьютере и удаляется вместе с приложением. Отчёты сохраняются не чаще раза в час (ухудшения — сразу),
          поэтому кратковременные изменения могут сюда не попасть.
        </p>
      </section>
      {load.kind !== "history" ? (
        <section>
          <Plaque kind={load.kind} role="status">
            {HISTORY_MESSAGES[load.kind]}
          </Plaque>
          {load.kind === "loading" && <Skeleton />}
        </section>
      ) : (
        <>
          <section aria-label="Поиск и фильтры">
            <div className="filters">
              <label>
                Поиск
                <input
                  ref={search}
                  type="search"
                  maxLength={100}
                  value={filter.text}
                  onChange={(e) => set({ text: e.target.value })}
                />
              </label>
              <label>
                Компонент
                <select value={filter.component} onChange={(e) => set({ component: e.target.value as Component | "" })}>
                  <option value="">все</option>
                  {SHOWN.map(([id]) => (
                    <option key={id} value={id}>
                      {compName(id)}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Важность
                <select value={filter.level} onChange={(e) => set({ level: e.target.value as Severity | "" })}>
                  <option value="">любая</option>
                  {(Object.keys(SEVERITY_TEXT) as Severity[]).map((s) => (
                    <option key={s} value={s}>
                      {SEVERITY_TEXT[s]}
                    </option>
                  ))}
                </select>
              </label>
              <label>
                Состояние
                <select value={filter.state} onChange={(e) => set({ state: e.target.value as Filter["state"] })}>
                  <option value="">любое</option>
                  <option value="present">не пропадало</option>
                  <option value="gone">пропало</option>
                </select>
              </label>
              <label>
                Период
                <select value={filter.days} onChange={(e) => set({ days: Number(e.target.value) })}>
                  <option value={0}>всё время</option>
                  <option value={1}>сутки</option>
                  <option value={7}>7 дней</option>
                  <option value={30}>30 дней</option>
                </select>
              </label>
            </div>
          </section>
          <section aria-label="Находки">
            {load.history.other_account_data === true && (
              <p role="note">Показано не всё: часть находок относится к другой учётной записи этого компьютера.</p>
            )}
            {load.history.truncated && all.length > 0 && <p role="note">Показана не вся история.</p>}
            {found.length === 0 ? (
              all.length > 0 ? (
                <Plaque
                  kind="empty"
                  action={
                    <button
                      type="button"
                      onClick={() => {
                        setFilter(NO_FILTER);
                        search.current?.focus(); // кнопка исчезнет — фокус не должен пропасть
                      }}
                    >
                      Сбросить фильтры
                    </button>
                  }
                >
                  По этим условиям ничего не найдено.
                </Plaque>
              ) : (
                <Plaque kind="empty">
                  {load.history.truncated
                    ? "История ещё готовится — откройте раздел чуть позже."
                    : "Находок в сохранённых отчётах нет."}
                </Plaque>
              )
            ) : (
              <ol className="rows">
                {found.map(([head, ...rest]) => {
                  const [icon, tone] = LEVEL_TONE[head.level];
                  return (
                    <li key={head.key}>
                      <span className={`row-icon tone-${tone}`}>
                        <Icon name={icon} size={20} />
                      </span>
                      <div className="row-text">
                        <HistoryText r={head} />
                        {rest.length > 0 && (
                          <>
                            <p>Связано с тем же объектом:</p>
                            <ul>
                              {rest.map((r) => (
                                <li key={r.key}>
                                  <div>
                                    <HistoryText r={r} />
                                  </div>
                                </li>
                              ))}
                            </ul>
                          </>
                        )}
                      </div>
                    </li>
                  );
                })}
              </ol>
            )}
          </section>
          {load.history.unread.length > 0 && (
            <section aria-labelledby="unread-h">
              <h2 id="unread-h">Не прочитано</h2>
              <ul>
                {load.history.unread.map((t, i) => (
                  <li key={i}>Отчёт от {safeText(t, 40)} — не прочитан (повреждён или другой версии).</li>
                ))}
              </ul>
            </section>
          )}
          <section aria-label="Удаление истории">
            <ClearHistory apply={clear} onDone={() => setRound((n) => n + 1)} />
          </section>
        </>
      )}
    </section>
  );
}

const GAP_TEXT: Record<(typeof GAPS)[number], string> = {
  10: "не чаще раза в 10 минут",
  60: "не чаще раза в час",
  1440: "не чаще раза в сутки",
};

function HourSelect({
  label,
  value,
  disabled,
  onChange,
}: {
  label: string;
  value: number;
  disabled: boolean;
  onChange: (h: number) => void;
}) {
  return (
    <label className="field">
      {label}
      <select value={value} disabled={disabled} onChange={(e) => onChange(Number(e.target.value))}>
        {Array.from({ length: 24 }, (_, h) => (
          <option key={h} value={h}>
            {String(h).padStart(2, "0")}:00
          </option>
        ))}
      </select>
    </label>
  );
}

/** Согласие на загрузку данных об уязвимостях (T-0155): что уходит в сеть → окно UAC Windows → итог. */
function ThreatData() {
  // `undefined` — ещё спрашиваем, `null` — служба не ответила.
  const [on, setOn] = useState<boolean | null>();
  const [step, setStep] = useState("idle");
  useEffect(() => {
    let alive = true;
    void threatData().then((v) => alive && setOn(v));
    return () => {
      alive = false;
    };
  }, []);
  const change = (next: boolean) => {
    setStep("running");
    void setThreatData(next).then(async (reply) => {
      setStep(consentResult(next, reply));
      setOn(await threatData());
    });
  };
  return (
    <section aria-labelledby="threat-h">
      <h2 id="threat-h">Уязвимые программы</h2>
      <p>
        Guardian может сравнить установленные программы с открытыми списками известных уязвимостей. Для этого служба
        загружает файлы с официальных сайтов США: CISA (cisa.gov) и NVD (nvd.nist.gov). По умолчанию загрузка выключена.
      </p>
      <p>
        <strong>Что уходит в сеть:</strong> только запросы этих файлов — сайты видят ваш IP-адрес, время и название
        программы Guardian. Список ваших программ не отправляется: сравнение идёт на этом компьютере.
      </p>
      <p>
        <strong>Объём:</strong> в первый раз около 270 МБ, затем около 5 МБ в день и раз в несколько дней — файлы
        изменившихся лет (около 200 МБ). На диске — около 180 МБ.
      </p>
      <p>
        Если в вашей сети прокси-сервер требует вход, загрузка работать не будет: Guardian не отправляет прокси ни имя
        компьютера, ни учётную запись.
      </p>
      <p role="status">
        {on === undefined
          ? "Узнаём состояние…"
          : on === null
            ? "Служба недоступна — разрешена ли загрузка, неизвестно."
            : on
              ? "Загрузка разрешена."
              : "Загрузка выключена: запросов нет."}
      </p>
      {/* Служба не ответила — запретить всё равно можно: отзыв от неё не зависит. */}
      <p>
        {on === false && (
          <button type="button" disabled={step === "running"} onClick={() => change(true)}>
            Разрешить загрузку…
          </button>
        )}
        {(on === true || on === null) && (
          <button type="button" disabled={step === "running"} onClick={() => change(false)}>
            Запретить и удалить данные…
          </button>
        )}
      </p>
      <p className="muted">
        Windows спросит разрешение администратора: настройка действует для всего компьютера. Отозвать согласие тоже
        может только администратор компьютера.
      </p>
      {step !== "idle" && (
        <p role="status" aria-live="polite">
          {step === "running" ? "Ждём ответа в окне Windows…" : step}
        </p>
      )}
    </section>
  );
}

export function Settings({ noticesOff }: { noticesOff?: NotificationOff[] } = {}) {
  const { off, busy, refusal, change: turn } = useNotices(noticesOff);
  const [prefs, setPrefs] = useState(() => loadSettings());
  const [shown, setShown] = useState<number | null>(null);
  useEffect(() => {
    void syncPrefs().then(setShown);
  }, []);
  const change = (patch: Partial<NotifySettings>) => {
    const next = { ...prefs, ...patch };
    setPrefs(next);
    saveSettings(next);
    void syncPrefs(next).then(setShown);
  };
  return (
    <section>
      <h1>Настройки</h1>
      <section aria-labelledby="notify-h">
        <h2 id="notify-h">Уведомления</h2>
        <p>
          Guardian напоминает, когда между двумя проверками что-то изменилось, пока приложение открыто. Несколько
          изменений приходят одним уведомлением, нажатие на него открывает главные проблемы. В уведомлении — только тип
          изменения, без имён файлов и программ.
        </p>
        <p>
          Выключенная категория молчит полностью: предупреждение о выключенной защите по ней тоже не придёт, и вы узнаете
          об этом, только открыв Guardian. Поэтому выключение нужно подтвердить в отдельном окне Windows. Что выключено,
          хранит служба — отдельно для каждой учётной записи; выключение и включение остаются в журнале действий.
        </p>
        <p role="note">{FAKE_WARNING}</p>
        <ul className="rows">
          {CATEGORIES.map((c) => (
            <li key={c}>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={!!off && !off.some((o) => o.category === c)}
                  disabled={!off || busy}
                  onChange={(e) => void turn(c, e.target.checked)}
                />{" "}
                <span>
                  {CATEGORY_LABEL[c]}
                  {c === "autostart" && (
                    <small>если выключить, о новых записях вы узнаете только с главной в течение суток</small>
                  )}
                </span>
              </label>
            </li>
          ))}
        </ul>
        {off && (
          <p>
            {off.length < CATEGORIES.length && (
              <button type="button" disabled={busy} onClick={() => void turn("all", false)}>
                Выключить все…
              </button>
            )}{" "}
            {off.length > 0 && (
              <button type="button" disabled={busy} onClick={() => void turn("all", true)}>
                Включить все
              </button>
            )}
          </p>
        )}
        <p role="status" aria-live="polite">
          {busy
            ? "Ждём ответа…"
            : refusal || (off === null ? "Служба не ответила: какие уведомления выключены, неизвестно." : "")}
        </p>
      </section>
      <section aria-labelledby="noise-h">
        <h2 id="noise-h">Тихие часы и частота</h2>
        <p>
          Действуют на рекомендации. Предупреждения о выключенной защите во включённых категориях приходят и в тихие часы,
          не чаще раза в 10 минут. По выключенным категориям не приходит ничего.
        </p>
        <ul className="rows">
          <li>
            <label className="switch">
              <input type="checkbox" checked={prefs.quiet} onChange={() => change({ quiet: !prefs.quiet })} />{" "}
              <span>Тихие часы</span>
            </label>
          </li>
          <li>
            <HourSelect
              label="Начало"
              value={prefs.quiet_from}
              disabled={!prefs.quiet}
              onChange={(h) => change({ quiet_from: h })}
            />
          </li>
          <li>
            <HourSelect
              label="Окончание"
              value={prefs.quiet_to}
              disabled={!prefs.quiet}
              onChange={(h) => change({ quiet_to: h })}
            />
          </li>
          <li>
            <label className="field">
              Напоминать об одном и том же
              <select
                value={prefs.gap_minutes}
                onChange={(e) => change({ gap_minutes: GAPS.find((g) => g === Number(e.target.value)) })}
              >
                {GAPS.map((g) => (
                  <option key={g} value={g}>
                    {GAP_TEXT[g]}
                  </option>
                ))}
              </select>
            </label>
          </li>
        </ul>
        {shown !== null && <p>Показано за последние 30 дней: {shown}. Число считается только на этом компьютере.</p>}
      </section>
      <ThreatData />
      <section aria-labelledby="about-h">
        <h2 id="about-h">О программе</h2>
        <p>
          Guardian AI — бесплатная программа с открытым исходным кодом под лицензией Apache License 2.0. Распространяется
          «как есть», без каких-либо гарантий.
        </p>
        <p>
          Текст лицензии и список сторонних компонентов — в каталоге программы: файлы LICENSE, NOTICE и
          THIRD-PARTY-LICENSES.txt.
        </p>
      </section>
    </section>
  );
}
