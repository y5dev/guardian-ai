// Аутентификация устройства (ADR 0004). Только Web Crypto — без API Workers.
import type { MiddlewareHandler } from "hono";
import type { Deps } from "./app.js";

export const TOKEN_TTL_SEC = 3600; // короткий срок: устройство ротирует учётные данные до истечения, иначе регистрируется заново
export const REPLAY_WINDOW_SEC = 60; // окно отметки времени
export const NONCE_KEEP_SEC = 2 * REPLAY_WINDOW_SEC; // одноразовые значения живут дольше окна — запас на медленный запрос

const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const IS_ID = /^[0-9a-f]{32}$/, IS_NONCE = /^[0-9a-f]{32}$/, IS_SIG = /^[0-9a-f]{64}$/, IS_TS = /^\d{1,12}$/;

const hmacKey = (raw: string, use: "sign" | "verify") => crypto.subtle.importKey("raw", enc.encode(raw), { name: "HMAC", hash: "SHA-256" }, false, [use]);
const hmacHex = async (key: string, data: string) => hex(await crypto.subtle.sign("HMAC", await hmacKey(key, "sign"), enc.encode(data)));
export const sha256Hex = async (data: ArrayBuffer | Uint8Array | string) =>
  hex(await crypto.subtle.digest("SHA-256", typeof data === "string" ? enc.encode(data) : data));

/** Открытый идентификатор учётных данных устройства: 128 бит случайности. */
export const newKeyId = () => hex(crypto.getRandomValues(new Uint8Array(16)).buffer);

/**
 * Секрет устройства выводится из keyId ключом сервера TOKEN_HASH_KEY (секрет Workers) и нигде не хранится: облако
 * отдаёт его один раз при выдаче, дальше по сети идут только keyId и подпись. Смена ключа сервера меняет все секреты
 * и все хеши — так отзываются все учётные данные разом (порядок после восстановления D1).
 */
export const deriveSecret = (key: string, keyId: string) => hmacHex(key, `secret\n${keyId}`);
/** Что лежит в D1 (`token_hash`): HMAC keyId с другой меткой — из хеша не вывести ни keyId, ни секрет. */
export const tokenHash = (key: string, keyId: string) => hmacHex(key, `id\n${keyId}`);

/**
 * Ключ лимита по адресу: HMAC ключом сервера с меткой назначения (addr — регистрация и ротация, radr — ИИ-отчёт).
 * Голый sha256 IPv4 или префикса /64 восстанавливается перебором; без TOKEN_HASH_KEY HMAC не вычислить.
 */
export const addressHash = (key: string, label: "addr" | "radr", ip: string) => hmacHex(key, `${label}\n${addressKey(ip)}`);

/** Адрес для ключа лимита: IPv4 целиком, IPv6 — префикс /64 (иначе один клиент обходит лимит сменой адреса в своей сети). */
export function addressKey(ip: string): string {
  const v4 = ip.match(/^(?:::ffff:)?(\d{1,3}(?:\.\d{1,3}){3})$/i);
  if (v4) return v4[1];
  if (!ip.includes(":")) return ip;
  const [head, tail] = ip.toLowerCase().split("::");
  const h = head ? head.split(":") : [];
  const t = tail === undefined ? [] : tail ? tail.split(":") : [];
  const groups = tail === undefined ? h : [...h, ...Array(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
  return `${groups.slice(0, 4).map((g) => (parseInt(g, 16) || 0).toString(16)).join(":")}::/64`;
}

/** "1.2.3" → [1,2,3]; другое — null. */
export function parseVersion(v: string | undefined): number[] | null {
  const m = v?.match(/^(\d{1,5})\.(\d{1,5})\.(\d{1,5})$/);
  return m ? m.slice(1).map(Number) : null;
}
const older = (a: number[], b: number[]) => { for (let i = 0; i < 3; i++) if (a[i] !== b[i]) return a[i] < b[i]; return false; };

/** Маршруты устройства query не принимают: подпись покрывает путь без query, неподписанные параметры не нужны. */
export const noQuery: MiddlewareHandler = async (c, next) => {
  if (c.req.url.includes("?")) return c.json({ error: "query_not_allowed" }, 400);
  await next();
};

export const agentVersion = (min: string): MiddlewareHandler => async (c, next) => {
  const v = parseVersion(c.req.header("x-guardian-agent-version"));
  if (!v) return c.json({ error: "bad_version" }, 400);
  if (older(v, parseVersion(min)!)) return c.json({ error: "upgrade_required", minVersion: min }, 426);
  await next();
};

/**
 * Заголовки: x-guardian-key-id, x-guardian-timestamp, x-guardian-nonce, x-guardian-signature. Подпись — HMAC-SHA256
 * секретом устройства над `method\npath\ntimestamp\nnonce\nsha256(body)`. Порядок: формат → окно → подпись (без базы:
 * секрет выводится) → лимит на keyId → окно ещё раз (тело могли тянуть долго) → действует ли в D1 → одноразовое
 * значение. Лимит — после подписи: зная чужой keyId, без секрета его счётчик не израсходовать. Поддельный запрос не
 * читает и не пишет базу и не «сжигает» значение настоящего запроса.
 */
export const requireDevice = ({ config, store, limit, now }: Deps): MiddlewareHandler<{ Variables: { tokenHash: string } }> => async (c, next) => {
  const unauthorized = () => c.json({ error: "unauthorized" }, 401);
  const stale = (t: number) => c.json({ error: "stale_timestamp", serverTime: t }, 401);
  const keyId = c.req.header("x-guardian-key-id") ?? "";
  const ts = c.req.header("x-guardian-timestamp") ?? "";
  const nonce = c.req.header("x-guardian-nonce") ?? "";
  const sig = c.req.header("x-guardian-signature") ?? "";
  if (!IS_ID.test(keyId) || !IS_TS.test(ts) || !IS_NONCE.test(nonce) || !IS_SIG.test(sig)) return unauthorized();

  const t1 = now();
  if (Math.abs(t1 - Number(ts)) > REPLAY_WINDOW_SEC) return stale(t1);


  const body = await c.req.arrayBuffer(); // размер ограничен bodyLimit; Hono кеширует тело для обработчика
  const data = [c.req.method, new URL(c.req.url).pathname, ts, nonce, await sha256Hex(body)].join("\n");
  const sigBytes = new Uint8Array(sig.match(/../g)!.map((h) => parseInt(h, 16)));
  const secret = await deriveSecret(config.tokenHashKey, keyId);
  if (!(await crypto.subtle.verify("HMAC", await hmacKey(secret, "verify"), sigBytes, enc.encode(data)))) return unauthorized();

  const hash = await tokenHash(config.tokenHashKey, keyId);
  if (!(await limit.token(`tok:${hash}`))) return c.json({ error: "rate_limited" }, 429);

  const t2 = now();
  if (Math.abs(t2 - Number(ts)) > REPLAY_WINDOW_SEC) return stale(t2);
  if (!(await store.isValid(hash, t2))) return unauthorized();
  if (!(await store.useNonce(nonce, Number(ts), t2 - NONCE_KEEP_SEC))) return c.json({ error: "replay" }, 401);
  c.set("tokenHash", hash);
  await next();
};
