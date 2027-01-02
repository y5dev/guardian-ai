// Единственный слой привязок платформы: D1, ограничение частоты, переменные и секрет, console как приёмник журнала.
import { createApp, purge } from "../core/app.js";
import { parseVersion } from "../core/auth.js";
import { GRANT_KEYS, RFC8032_TEST_SEEDS } from "../core/access.js";
import type { LogLine } from "../core/types.js";
import { d1Store } from "./store.js";

export interface Env {
  DB: D1Database;
  MAX_BODY_BYTES: string;
  MIN_AGENT_VERSION: string;
  /** Секрет Workers (wrangler secret put), в репо и конфиге его нет. */
  TOKEN_HASH_KEY: string;
  /** Секрет Workers: seed Ed25519 подписи статуса доступа, 64 hex (T-0043). Нужен только /v1/access. */
  STATUS_SIGNING_KEY?: string;
  REG_LIMITER: RateLimit;
  TOKEN_LIMITER: RateLimit;
  REPORT_LIMITER: RateLimit;
  REPORT_ADDR_LIMITER: RateLimit;
  /** Вызовы модели: 20 в 60 с в каждой точке сети (один ключ; счёт в каждой точке отдельно). */
  REPORT_TOTAL_LIMITER: RateLimit;
}

const sink = (line: LogLine) => console.log(JSON.stringify(line));
const limiter = (rl: RateLimit) => async (key: string) => (await rl.limit({ key })).success;

export default {
  fetch(request: Request, env: Env): Response | Promise<Response> {
    const maxBodyBytes = Number(env.MAX_BODY_BYTES);
    if (!Number.isInteger(maxBodyBytes) || maxBodyBytes <= 0) return new Response("config", { status: 500 });
    if (typeof env.TOKEN_HASH_KEY !== "string" || env.TOKEN_HASH_KEY.length < 32) return new Response("config", { status: 500 });
    if (!parseVersion(env.MIN_AGENT_VERSION)) return new Response("config", { status: 500 });
    // Ключ статуса нужен только /v1/access (core/app.ts): без него или с тестовым seed RFC 8032 остальное работает.
    const sk = env.STATUS_SIGNING_KEY;
    const statusKey = typeof sk === "string" && /^[0-9a-f]{64}$/.test(sk) && !RFC8032_TEST_SEEDS.includes(sk) ? sk : null;
    return createApp({
      config: { maxBodyBytes, tokenHashKey: env.TOKEN_HASH_KEY, minAgentVersion: env.MIN_AGENT_VERSION, statusKey, grantKeys: GRANT_KEYS },
      log: sink,
      store: d1Store(env.DB),
      limit: { register: limiter(env.REG_LIMITER), token: limiter(env.TOKEN_LIMITER), report: limiter(env.REPORT_LIMITER),
        reportAddress: limiter(env.REPORT_ADDR_LIMITER), reportTotal: limiter(env.REPORT_TOTAL_LIMITER) },
      // model не задан: провайдер модели не выбран владельцем (T-0032), /v1/report отвечает 503.
      now: () => Math.floor(Date.now() / 1000),
    }).fetch(request);
  },
  scheduled(_c: ScheduledController, env: Env, ctx: ExecutionContext) {
    ctx.waitUntil(purge(d1Store(env.DB), Math.floor(Date.now() / 1000)));
  },
} satisfies ExportedHandler<Env>;
