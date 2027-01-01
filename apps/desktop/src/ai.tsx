// Экран ИИ-отчёта (T-0165). Пока только на примерах стенда preview.html: App его не импортирует, в выпуск он не
// входит — команды IPC для запроса отчёта нет. Ответ модели — недоверенный ввод (THREAT_MODEL): выводится только
// текстом JSX, не сохраняется и не попадает в журнал. Итог, важность, названия находок и действия — из локального отчёта.
import type { ActionId, Component, ModelAdvice, ScanReport } from "../../../packages/shared-types/src/generated";
import { Fix, Plaque, Skeleton } from "./pages";
import { buildView, safeText, type Problem } from "./report";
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
const isText = (v: unknown): v is string => typeof v === "string" && v.length > 0;

type Advice = { p: Problem; explanation: string; fix: Problem["fix"] };

/** Ответ целиком или `null`: чужая или повторная находка, неизвестное действие, лишнее поле — не показываем ничего. */
function check(reply: unknown, findings: Map<string, Problem & { component?: Component }>) {
  if (!isObject(reply) || !onlyKeys(reply, ["schema_version", "summary", "advice"])) return null;
  if (reply.schema_version !== "2.0" || !isText(reply.summary) || !Array.isArray(reply.advice)) return null;
  const seen = new Set<string>();
  const advice: Advice[] = [];
  for (const a of reply.advice as unknown[]) {
    if (!isObject(a) || !onlyKeys(a, ["schema_version", "event_id", "explanation", "action_id"])) return null;
    const { event_id, explanation, action_id } = a as Partial<ModelAdvice>;
    if (!isText(event_id) || !isText(explanation) || seen.has(event_id)) return null;
    const p = findings.get(event_id);
    if (!p) return null;
    if (action_id !== undefined && !(Object.hasOwn(ACTION_COMPONENT, action_id) && ACTION_COMPONENT[action_id] === p.component))
      return null;
    seen.add(event_id);
    // Кнопка — только если то же действие предлагает локальное правило; модель лишь не может добавить своё.
    advice.push({ p, explanation: plain(explanation, 2000), fix: action_id === p.fix ? p.fix : undefined });
  }
  return { summary: plain(reply.summary, 1000), advice };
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
  const v = buildView(report, false, false, new Set(), Infinity);
  const problems = v.problems.flatMap((p) => [p, ...p.related]);
  // event_id → локальная находка: ключ проблемы начинается с номера находки в отчёте.
  const findings = new Map(
    problems.flatMap((p) => {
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
            <>
              <section aria-labelledby="ai-h">
                <h2 id="ai-h">Пояснение ИИ</h2>
                <p className="muted">Текст ниже написан ИИ и может ошибаться.</p>
                <p dir="ltr">{ai.summary}</p>
              </section>
              {ai.advice.length > 0 && (
                <ol className="problems">
                  {ai.advice.map(({ p, explanation, fix }) => (
                    <li key={p.key}>
                      <Head p={p} />
                      <p dir="ltr">{explanation}</p>
                      <div className="problem-actions">{fix && <Fix fix={fix} apply={apply} />}</div>
                    </li>
                  ))}
                </ol>
              )}
            </>
          ) : (
            <>
              <Plaque kind={PLAQUES[state][0]} role="status">
                {PLAQUES[state][1]}
              </Plaque>
              {state === "loading" && <Skeleton />}
              <section aria-labelledby="tpl-h">
                <h2 id="tpl-h">Шаблонное объяснение</h2>
                {problems.length === 0 && <p>В проверенном проблем не найдено.</p>}
                <ol className="problems">
                  {problems.map((p) => (
                    <li key={p.key}>
                      <Head p={p} />
                      <p>Почему: {p.why}</p>
                      <p>Что сделать вручную: {p.todo}</p>
                      <div className="problem-actions">{p.fix && <Fix fix={p.fix} apply={apply} />}</div>
                    </li>
                  ))}
                </ol>
              </section>
            </>
          )}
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
