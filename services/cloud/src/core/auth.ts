// Аутентификация устройства (ADR 0004). Только Web Crypto — без API Workers.
import type { MiddlewareHandler } from "hono";
import type { Deps } from "./app.js";

export const TOKEN_TTL_SEC = 3600; // короткий срок: устройство ротирует токен до истечения, иначе регистрируется заново
export const REPLAY_WINDOW_SEC = 60; // окно отметки времени; одноразовые значения живут в D1 столько же

const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const HEX = (n: number) => new RegExp(`^[0-9a-f]{${n}}$`);
const IS_TOKEN = HEX(64), IS_NONCE = HEX(32), IS_SIG = HEX(64), IS_TS = /^\d{1,12}$/;

const hmacKey = (raw: string, use: "sign" | "verify") => crypto.subtle.importKey("raw", enc.encode(raw), { name: "HMAC", hash: "SHA-256" }, false, [use]);
export const sha256Hex = async (data: ArrayBuffer | Uint8Array | string) =>
  hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));

/** 256 бит случайности: подобрать токен по хешу нельзя. */
export const newToken = () => hex(crypto.getRandomValues(new Uint8Array(32)).buffer);

/**
 * В D1 хранится HMAC токена ключом сервера TOKEN_HASH_KEY (секрет Workers), а не сам токен. Смена ключа делает
 * все хеши в базе недействительными — так отзываются все токены разом (порядок после восстановления D1).
 */
export async function tokenHash(key: string, token: string) {
  return hex(await crypto.subtle.sign("HMAC", await hmacKey(key, "sign"), enc.encode(token)));
}

/** "1.2.3" → [1,2,3]; другое — null. */
export function parseVersion(v: string | undefined): number[] | null {
  const m = v?.match(/^(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/);
  return m ? m.slice(1).map(Number) : null;
}
const older = (a: number[], b: number[]) => { for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };

export const agentVersion = (min: string): MiddlewareHandler => async (c, next) => {
  const v = parseVersion(c.req.header("x-guardian-agent-version"));
  if (!v) return c.json({ error: "bad_version" }, 400);
  if (older(v, parseVersion(min)!)) return c.json({ error: "upgrade_required", minVersion: min }, 426);
  await next();
};

/**
 * Подпись: HMAC-SHA256 ключом-токеном над `method\npath\ntimestamp\nnonce\nsha256(body)`. Порядок проверок: формат →
 * окно времени → лимит на токен → токен в D1 → подпись → одноразовое значение. Значение тратится только после
 * верной подписи: поддельный запрос не «сжигает» чужой nonce и не пишет в базу.
 */
export const requireDevice = ({ config, store, limit, now }: Deps): MiddlewareHandler<{ Variables: { tokenHash: string } }> => async (c, next) => {
  const unauthorized = () => c.json({ error: "unauthorized" }, 401);
  const token = c.req.header("authorization")?.match(/^Bearer ([0-9a-f]{64})$/)?.[1];
  const ts = c.req.header("x-guardian-timestamp") ?? "";
  const nonce = c.req.header("x-guardian-nonce") ?? "";
  const sig = c.req.header("x-guardian-signature") ?? "";
  if (!token || !IS_TOKEN.test(token) || !IS_TS.test(ts) || !IS_NONCE.test(nonce) || !IS_SIG.test(sig)) return unauthorized();

  const t = now();
  if (Math.abs(t - Number(ts)) > REPLAY_WINDOW_SEC) return c.json({ error: "stale_timestamp", serverTime: t }, 401);

  const hash = await tokenHash(config.tokenHashKey, token);
  if (!(await limit.token(`tok:${hash}`))) return c.json({ error: "rate_limited" }, 429);
  if (!(await store.isValid(hash, t))) return unauthorized();

  const body = await c.req.arrayBuffer(); // размер уже ограничен bodyLimit; Hono кеширует тело для обработчика
  const data = [c.req.method, new URL(c.req.url).pathname, ts, nonce, await sha256Hex(body)].join("\n");
  const sigBytes = new Uint8Array(sig.match(/../g)!.map((h) => parseInt(h, 16)));
  if (!(await crypto.subtle.verify("HMAC", await hmacKey(token, "verify"), sigBytes, enc.encode(data)))) return unauthorized();

  if (!(await store.useNonce(nonce, Number(ts), t - REPLAY_WINDOW_SEC))) return c.json({ error: "replay" }, 401);
  c.set("tokenHash", hash);
  await next();
};
