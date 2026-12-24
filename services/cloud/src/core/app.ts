import { Hono, type MiddlewareHandler } from "hono";
import { bodyLimit } from "hono/body-limit";
import { routePath } from "hono/route";
import { checkSecurityEvent } from "./validate.js";
import { signStatus } from "./access.js";
import { addressKey, agentVersion, noQuery, deriveSecret, newKeyId, requireDevice, sha256Hex, tokenHash, TOKEN_TTL_SEC } from "./auth.js";
import type { Config, Limiter, LogSink, TokenStore } from "./types.js";

export interface Deps {
  config: Config;
  log: LogSink;
  store: TokenStore;
  limit: { register: Limiter; token: Limiter };
  /** Секунды Unix; подменяется в тестах. */
  now: () => number;
}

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
  // счётчик лимита на токен. Адрес — только хешем в ключе лимита, не в базе и журнале.
  const addressAllowed = async (ip: string | undefined) => limit.register(`addr:${await sha256Hex(addressKey(ip ?? "none"))}`);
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

  app.post("/v1/devices/revoke", limited, noQuery, version, device, async (c) => {
    await store.remove(c.get("tokenHash"));
    return c.body(null, 204);
  });

  // Статус доступа (T-0043): решает сервер, подпись Ed25519, привязка к keyId запроса. Ничего не сохраняется.
  // Без ключа — 500 до проверки подписи: ни базы, ни одноразового значения не трогаем.
  const statusKey = config.statusKey;
  const keyReady: MiddlewareHandler = async (c, next) => (statusKey ? next() : c.json({ error: "config" }, 500));
  app.post("/v1/access", keyReady, limited, noQuery, version, device, async (c) => {
    c.header("cache-control", "no-store");
    return c.json(await signStatus(statusKey!, c.req.header("x-guardian-key-id")!, now()));
  });

  // Проверка события по общей схеме. Событие живёт только в памяти этого запроса: не сохраняется и не логируется.
  app.post("/v1/events/check", limited, noQuery, version, device, async (c) => {
    let body: unknown;
    try { body = await c.req.json(); } catch { return c.json({ error: "bad_json" }, 400); }
    const r = checkSecurityEvent(body);
    return r.ok ? c.json({ ok: true }) : c.json({ error: "invalid", path: r.path, rule: r.rule }, 400);
  });

  app.notFound((c) => c.json({ error: "not_found" }, 404));
  app.onError((_e, c) => c.json({ error: "internal" }, 500)); // причина ни в ответ, ни в журнал не идёт

  return app;
}
