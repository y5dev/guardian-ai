import { Hono, type MiddlewareHandler } from "hono";
import { bodyLimit } from "hono/body-limit";
import { routePath } from "hono/route";
import { checkEventBatch } from "./validate.js";
import { grantUntil, signStatus } from "./access.js";
import { addressHash, agentVersion, noQuery, deriveSecret, newKeyId, NONCE_KEEP_SEC, requireDevice, tokenHash, TOKEN_TTL_SEC } from "./auth.js";
import { buildPrompt, callModel, checkModelReply, checkReportRequest, MODEL_LIMITS, type ModelLimitsConfig } from "./report.js";
import type { Config, Limiter, LogSink, ModelProvider, TokenStore } from "./types.js";

export interface Deps {
  config: Config;
  log: LogSink;
  store: TokenStore;
  /** report — на учётные данные устройства, reportAddress — на адрес, reportTotal — 20 в 60 с в каждой точке сети. */
  limit: { register: Limiter; token: Limiter; report: Limiter; reportAddress: Limiter; reportTotal: Limiter };
  /** Поставщик модели; нет — ИИ-отчёт недоступен (503), устройство показывает шаблонные объяснения. */
  model?: ModelProvider;
  /** Пределы вызова модели; по умолчанию MODEL_LIMITS, в тестах — короче. */
  modelLimits?: ModelLimitsConfig;
  /** Секунды Unix; подменяется в тестах. */
  now: () => number;
}

/**
 * Плановая очистка (cron `triggers` в wrangler.jsonc, раз в 15 минут; T-0044): истёкшие хеши токенов и одноразовые
 * значения старше NONCE_KEEP_SEC. Без неё строки удалялись бы только при следующих запросах — срок удаления данных
 * устройства зависел бы от чужого трафика. Сроки — в README («Срок удаления данных устройства»).
 */
export const purge = async (store: TokenStore, now: number) => {
  await store.purgeExpired(now);
  await store.purgeNonces(now - NONCE_KEEP_SEC);
};

export function createApp(deps: Deps) {
  const { config, log, store, limit, now } = deps;
  const app = new Hono<{ Variables: { tokenHash: string } }>();

  // Журнал: маршрут-шаблон, код, длительность, id запроса. Путь, заголовки, тело, IP и cf не читаются вовсе.
  app.use(async (c, next) => {
    const t0 = Date.now();
    const requestId = crypto.randomUUID();
    await next();
    c.header("x-request-id", requestId);
    log({ route: ["/*", "*"].includes(routePath(c, -1)) ? "unmatched" : routePath(c, -1), status: c.res.status, durationMs: Date.now() - t0, requestId });
  });

  app.get("/healthz", (c) => c.json({ ok: true }));

  const limited = bodyLimit({ maxSize: config.maxBodyBytes, onError: (c) => c.json({ error: "too_large" }, 413) });
  const version = agentVersion(config.minAgentVersion);
  const device = requireDevice(deps);
  const issue = async () => {
    const keyId = newKeyId();
    const k = config.tokenHashKey;
    return { keyId, secret: await deriveSecret(k, keyId), hash: await tokenHash(k, keyId), expiresAt: now() + TOKEN_TTL_SEC };
  };
  // Выдача новых учётных данных (регистрация и ротация) — под общим лимитом на адрес: иначе ротация давала бы новый
  // счётчик лимита на токен. Адрес — только HMAC в ключе лимита (auth.ts, addressHash), не в базе и журнале.
  const addressAllowed = async (ip: string | undefined) => limit.register(`addr:${await addressHash(config.tokenHashKey, "addr", ip ?? "none")}`);
  const credentials = (t: Awaited<ReturnType<typeof issue>>) => ({ keyId: t.keyId, secret: t.secret, expiresAt: t.expiresAt });

  // Регистрация без аккаунта (ADR 0004).
  app.post("/v1/devices/register", limited, noQuery, version, async (c) => {
    if (!(await addressAllowed(c.req.header("cf-connecting-ip")))) return c.json({ error: "rate_limited" }, 429);
    await store.purgeExpired(now());
    const t = await issue();
    await store.add(t.hash, t.expiresAt);
    c.header("cache-control", "no-store");
    return c.json(credentials(t), 201);
  });

  app.post("/v1/devices/rotate", limited, noQuery, version, device, async (c) => {
    if (!(await addressAllowed(c.req.header("cf-connecting-ip")))) return c.json({ error: "rate_limited" }, 429);
    const t = await issue();
    if (!(await store.replace(c.get("tokenHash"), t.hash, t.expiresAt, now()))) return c.json({ error: "unauthorized" }, 401);
    c.header("cache-control", "no-store");
    return c.json(credentials(t));
  });

  // Без проверки версии агента: старое устройство после подъёма MIN_AGENT_VERSION тоже может себя удалить (T-0159).
  app.post("/v1/devices/revoke", limited, noQuery, device, async (c) => {
    await store.remove(c.get("tokenHash"));
    return c.body(null, 204);
  });

  // Статус доступа (T-0043): пустое тело — базовый, тело с ключом доступа владельца — расширенный до срока ключа.
  // Подпись Ed25519, привязка к keyId запроса. Ни ключ доступа, ни статус не сохраняются и не логируются.
  // Без ключа подписи — 500 до проверки подписи запроса: ни базы, ни одноразового значения не трогаем.
  const statusKey = config.statusKey;
  const keyReady: MiddlewareHandler = async (c, next) => (statusKey ? next() : c.json({ error: "config" }, 500));
  app.post("/v1/access", keyReady, limited, noQuery, version, device, async (c) => {
    c.header("cache-control", "no-store");
    const body = await c.req.text();
    const t = now();
    const until = body ? await grantUntil(body, config.grantKeys, t) : null;
    if (body && until === null) return c.json({ error: "invalid_grant" }, 400); // подделан, чужой или истёк
    return c.json(await signStatus(statusKey!, c.req.header("x-guardian-key-id")!, t, until));
  });

  // Пакет событий (T-0031). Повтор отклоняет одноразовое значение запроса (requireDevice). События обрабатываются в
  // памяти этого запроса и не сохраняются: ни в D1, ни в кэше, ни в журнале. Размер — bodyLimit и maxItems схемы.
  app.post("/v1/events/batch", limited, noQuery, version, device, async (c) => {
    c.header("cache-control", "no-store");
    let body: unknown;
    try { body = await c.req.json(); } catch { return c.json({ error: "bad_json" }, 400); }
    const r = checkEventBatch(body);
    return r.ok ? c.json({ ok: true, received: r.value.events.length }) : c.json({ error: "invalid", path: r.path, rule: r.rule }, 400);
  });

  // ИИ-отчёт (T-0032, T-0158). Находки и ответ модели живут только в памяти запроса: не сохраняются, не кешируются,
  // не логируются. Лимиты на учётные данные и на адрес — до разбора тела; лимит точки сети — сразу перед моделью, чтобы его
  // тратили только запросы, которые до неё дошли бы. Ответ модели недоверенный: отказ — весь ответ.
  app.post("/v1/report", limited, noQuery, version, device, async (c) => {
    c.header("cache-control", "no-store");
    const model = deps.model;
    if (!model) return c.json({ error: "model_unavailable" }, 503);
    if (!(await limit.report(`rep:${c.get("tokenHash")}`))) return c.json({ error: "rate_limited" }, 429);
    const ip = c.req.header("cf-connecting-ip") ?? "none";
    if (!(await limit.reportAddress(`radr:${await addressHash(config.tokenHashKey, "radr", ip)}`))) return c.json({ error: "rate_limited" }, 429);
    let body: unknown;
    try { body = await c.req.json(); } catch { return c.json({ error: "bad_json" }, 400); }
    const r = checkReportRequest(body);
    if (!r.ok) return c.json({ error: "invalid", path: r.path, rule: r.rule }, 400);
    if (!(await limit.reportTotal("rtot:all"))) {
      c.header("retry-after", "60");
      return c.json({ error: "busy" }, 503);
    }
    const call = await callModel(model, buildPrompt(r.value), deps.modelLimits ?? MODEL_LIMITS);
    if (!call.ok) return c.json({ error: call.error }, call.status);
    const out = checkModelReply(call.raw, r.value);
    return out.ok ? c.json(out.value) : c.json({ error: "model_rejected" }, 502); // причина отказа наружу не идёт
  });

  app.notFound((c) => c.json({ error: "not_found" }, 404));
  app.onError((_e, c) => c.json({ error: "internal" }, 500)); // причина ни в ответ, ни в журнал не идёт

  return app;
}
