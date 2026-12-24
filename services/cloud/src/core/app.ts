import { Hono } from "hono";
import { bodyLimit } from "hono/body-limit";
import { routePath } from "hono/route";
import { checkSecurityEvent } from "./validate.js";
import type { Config, LogSink, Store } from "./types.js";

export interface Deps { store: Store; config: Config; log: LogSink }

export function createApp({ config, log }: Deps) {
  const app = new Hono();

  // Журнал: маршрут-шаблон, код, длительность, id запроса. Путь, заголовки, тело, IP и cf не читаются вовсе.
  app.use(async (c, next) => {
    const t0 = Date.now();
    const requestId = crypto.randomUUID();
    await next();
    c.header("x-request-id", requestId);
    log({ route: ["/*", "*"].includes(routePath(c, -1)) ? "unmatched" : routePath(c, -1), status: c.res.status, durationMs: Date.now() - t0, requestId });
  });

  app.get("/healthz", (c) => c.json({ ok: true }));

  // Проверка события по общей схеме. Событие живёт только в памяти этого запроса: не сохраняется и не логируется.
  app.post(
    "/v1/events/check",
    bodyLimit({ maxSize: config.maxBodyBytes, onError: (c) => c.json({ error: "too_large" }, 413) }),
    async (c) => {
      let body: unknown;
      try { body = await c.req.json(); } catch { return c.json({ error: "bad_json" }, 400); }
      const r = checkSecurityEvent(body);
      return r.ok ? c.json({ ok: true }) : c.json({ error: "invalid", path: r.path, rule: r.rule }, 400);
    },
  );

  app.notFound((c) => c.json({ error: "not_found" }, 404));
  app.onError((_e, c) => c.json({ error: "internal" }, 500)); // причина ни в ответ, ни в журнал не идёт

  return app;
}
