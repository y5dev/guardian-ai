import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { routePath } from "hono/route";
import { checkSecurityEvent } from "./validate.js";
import { agentVersion, newToken, requireDevice, sha256Hex, tokenHash, TOKEN_TTL_SEC } from "./auth.js";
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
    const token = newToken();
    return { token, hash: await tokenHash(config.tokenHashKey, token), expiresAt: now() + TOKEN_TTL_SEC };
  };

  // Регистрация без аккаунта (ADR 0004): лимит на адрес; адрес — только хешем в ключе лимита, не в базе и журнале.
  app.post("/v1/devices/register", limited, version, async (c) => {
    const ip = c.req.header("cf-connecting-ip") ?? "none";
    if (!(await limit.register(`reg:${await sha256Hex(ip)}`))) return c.json({ error: "rate_limited" }, 429);
    await store.purgeExpired(now());
    const t = await issue();
    await store.add(t.hash, t.expiresAt);
    c.header("cache-control", "no-store");
    return c.json({ token: t.token, expiresAt: t.expiresAt }, 201);
  });

  app.post("/v1/devices/rotate", limited, version, device, async (c) => {
    const t = await issue();
    if (!(await store.replace(c.get("tokenHash"), t.hash, t.expiresAt, now()))) return c.json({ error: "unauthorized" }, 401);
    c.header("cache-control", "no-store");
    return c.json({ token: t.token, expiresAt: t.expiresAt });
  });

  app.post("/v1/devices/revoke", limited, version, device, async (c) => {
    await store.remove(c.get("tokenHash"));
    return c.body(null, 204);
  });

  // Проверка события по общей схеме. Событие живёт только в памяти этого запроса: не сохраняется и не логируется.
  app.post("/v1/events/check", limited, version, device, async (c) => {
    let body: unknown;
    try { body = await c.req.json(); } catch { return c.json({ error: "bad_json" }, 400); }
    const r = checkSecurityEvent(body);
    return r.ok ? c.json({ ok: true }) : c.json({ error: "invalid", path: r.path, rule: r.rule }, 400);
  });

  app.notFound((c) => c.json({ error: "not_found" }, 404));
  app.onError((_e, c) => c.json({ error: "internal" }, 500)); // причина ни в ответ, ни в журнал не идёт

  return app;
}
