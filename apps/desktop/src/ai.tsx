// Экран ИИ-отчёта (T-0165). Пока только на примерах стенда preview.html: App его не импортирует, в выпуск он не
// входит — команды IPC для запроса отчёта нет. Ответ модели — недоверенный ввод (THREAT_MODEL): выводится только
// текстом JSX, не сохраняется и не попадает в журнал. Итог, важность, названия находок и действия — из локального отчёта.
import type { ActionId, Component, ModelAdvice, ScanReport } from "../../../packages/shared-types/src/generated";
import { Fix, Plaque, Skeleton } from "./pages";
import { buildView, isOutdated, safeText, SEVERITIES, type Problem } from "./report";
import { enableFirewall, type FixReply } from "./service";

/** Что отдаёт источник ИИ-отчёта. `reply` — ещё не проверенный ответ, поэтому `unknown`. */
export type AiLoad = { kind: "off" | "loading" | "limit" | "unavailable" | "rejected" } | { kind: "reply"; reply: unknown };

const ACTION_COMPONENT: Record<ActionId, Component> = {
  enable_defender_realtime: "defender",
  update_defender_signatures: "defender",
  enable_firewall: "firewall",
};

const PLAQUES = {
  off: ["none", "ИИ-объяснения выключены или нет согласия на отправку в облако."],
  loading: ["loading", "Ждём объяснение ИИ…"],
  limit: ["notice", "Превышен лимит запросов к ИИ-отчёту. Попробуйте позже."],
  unavailable: ["unavailable", "Сервис ИИ недоступен."],
  rejected: ["error", "Ответ ИИ отклонён проверкой и не показан."],
} as const;

/** Текст модели для показа: переводы строк — пробелом, управляющие, невидимые и двунаправленные символы — «?». */
const plain = (s: string, max: number) => safeText(s.replace(/\s+/g, " ").replace(/[\p{Co}\p{Default_Ignorable_Code_Point}]/gu, "?"), max);

const onlyKeys = (o: object, keys: string[]) => Object.keys(o).every((k) => keys.includes(k));
const isObject = (v: unknown): v is Record<string, unknown> => typeof v === "object" && v !== null && !Array.isArray(v);

/** Длина по схеме AiReport — в символах Unicode; длиннее — отказ всего ответа, а не обрезка. */
const isText = (v: unknown, max: number): v is string => typeof v === "string" && v.length > 0 && Array.from(v).length <= max;

/** Ответ целиком или `null`: чужая или повторная находка, неизвестное действие, лишнее поле — не показываем ничего. */
function check(reply: unknown, findings: Map<string, Problem & { component?: Component }>) {
  if (!isObject(reply) || !onlyKeys(reply, ["schema_version", "summary", "advice"])) return null;
  if (reply.schema_version !== "2.0" || !isText(reply.summary, 1000) || !Array.isArray(reply.advice)) return null;
  const seen = new Set<string>();
  const explanations = new Map<string, string>(); // ключ локальной проблемы → текст модели
  for (const a of reply.advice as unknown[]) {
    if (!isObject(a) || !onlyKeys(a, ["schema_version", "event_id", "explanation", "action_id"])) return null;
    const { schema_version, event_id, explanation, action_id } = a as Partial<ModelAdvice>;
    if (schema_version !== "2.0" || typeof event_id !== "string" || seen.has(event_id) || !isText(explanation, 2000)) return null;
    const p = findings.get(event_id);
    if (!p) return null;
    if (action_id !== undefined && !(Object.hasOwn(ACTION_COMPONENT, action_id) && ACTION_COMPONENT[action_id] === p.component))
      return null;
    seen.add(event_id);
    explanations.set(p.key, plain(explanation, 2000));
  }
  return { summary: plain(reply.summary, 1000), explanations };
}

function Head({ p }: { p: Problem }) {
  return (
    <>
      <h3>{p.title}</h3>
      <p>
        Важность: <strong>{p.severity}</strong> ({p.ruleId}){p.object ? ` — объект: ${p.object}` : ""}
      </p>
    </>
  );
}

export function AiReportPage({
  report,
  load,
  apply = enableFirewall,
  onReport,
}: {
  report: ScanReport;
  load: AiLoad;
  apply?: () => Promise<FixReply>;
  onReport?: () => void;
}) {
  const v = buildView(report, false, false, new Set(), Infinity, isOutdated(report));
  // По важности локальной находки: порядок ответа ничего не решает.
  const problems = v.problems
    .flatMap((p) => [p, ...p.related])
    .sort((a, b) => SEVERITIES.indexOf(a.level) - SEVERITIES.indexOf(b.level));
  // event_id → локальная находка: ключ проблемы начинается с номера находки в отчёте.
  // Одно событие у нескольких находок — совет достаётся самой важной (reverse: в Map побеждает последняя запись).
  const findings = new Map(
    [...problems].reverse().flatMap((p) => {
      const f = report.findings[parseInt(p.key, 10)];
      const component = f.component ?? report.events.find((e) => e.event_id === f.event_id)?.component;
      return f.event_id ? [[f.event_id, { ...p, component }] as const] : [];
    }),
  );
  const ai = load.kind === "reply" ? check(load.reply, findings) : null;
  const state = load.kind === "reply" ? "rejected" : load.kind;
  return (
    <section aria-labelledby="ai-title">
      <h1 id="ai-title">ИИ-отчёт</h1>
      <div className="home report">
        <section className="hero" aria-label="Итог проверки">
          <div>
            <p className={`verdict verdict-${v.verdict}`}>{v.verdictText}</p>
            <p className="muted">По проверке Guardian: {v.generatedAt}. Итог и важность считает программа, а не ИИ.</p>
          </div>
        </section>
        <div className="home-main">
          {ai ? (
            <section aria-labelledby="ai-h">
              <h2 id="ai-h">Пояснение ИИ</h2>
              <p className="muted">Текст ниже написан ИИ и может ошибаться.</p>
              <p dir="ltr">{ai.summary}</p>
            </section>
          ) : (
            <>
              <Plaque kind={PLAQUES[state][0]} role="status">
                {PLAQUES[state][1]}
              </Plaque>
              {state === "loading" && <Skeleton />}
            </>
          )}
          {/* Все локальные находки и кнопки — всегда: ответ модели не может ничего из них скрыть. */}
          <section aria-labelledby="list-h">
            <h2 id="list-h">{ai ? "Находки" : "Шаблонное объяснение"}</h2>
            {problems.length === 0 && (
              <p>{v.outdated ? "Отчёт устарел: есть ли проблемы сейчас, неизвестно." : "В проверенном проблем не найдено."}</p>
            )}
            <ol className="problems">
              {problems.map((p) => {
                const explanation = ai?.explanations.get(p.key);
                return (
                  <li key={p.key}>
                    <Head p={p} />
                    {explanation === undefined ? (
                      <>
                        <p>Почему: {p.why}</p>
                        <p>Что сделать вручную: {p.todo}</p>
                      </>
                    ) : (
                      <p dir="ltr">Пояснение ИИ: {explanation}</p>
                    )}
                    <div className="problem-actions">{p.fix && <Fix fix={p.fix} apply={apply} />}</div>
                  </li>
                );
              })}
            </ol>
          </section>
          <p>
            <button type="button" className="link" onClick={onReport}>
              Открыть «Отчёт»
            </button>
          </p>
        </div>
      </div>
    </section>
  );
}
