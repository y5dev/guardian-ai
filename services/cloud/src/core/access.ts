// Статус доступа устройства (T-0043, вариант А — решение владельца). Ключ доступа владелец подписывает вне облака
// (Ed25519, GRANT_KEYS); служба предъявляет его в /v1/access, облако проверяет и выдаёт короткоживущий статус,
// подписанный своим ключом и привязанный к keyId запроса. Облако ничего из этого не хранит. Служба проверяет статус
// вшитым открытым ключом и без сети живёт по нему ещё 14 дней льготы (agent/src/access.rs).
// Только Web Crypto — без API Workers.

/** Срок статуса: служба обновляет его раньше; без сети — ещё льгота на стороне службы, потом базовый уровень. */
export const ACCESS_TTL_SEC = 7 * 86400;

/**
 * Предел срока ключа доступа (ADR 0005): ключ, который действует дольше 400 дней от текущего момента, отклоняется.
 * Отозвать ключ до срока нельзя (облако его не хранит), поэтому срок — единственное, что ограничивает утёкший ключ.
 */
export const MAX_GRANT_SEC = 400 * 86400;

export type Access = "basic" | "extended";

/**
 * Открытые ключи владельца для ключей доступа (Ed25519, 32 байта hex). Пусто, пока владелец не завёл ключ: тогда
 * любой ключ доступа отклоняется и все получают базовый уровень.
 */
export const GRANT_KEYS: string[] = [];

/** Seed из RFC 8032 (тесты 1 и 2) — ими подписаны контрольные примеры; как боевые ключи не принимаются. */
export const RFC8032_TEST_SEEDS = [
  "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
  "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
];

// PKCS#8 для Ed25519 — постоянный префикс и 32 байта seed (RFC 8410): секрет хранится как hex seed.
const PKCS8_PREFIX = "302e020100300506032b657004220420";
const IS_KEY = /^[0-9a-f]{64}$/, IS_SIG = /^[0-9a-f]{128}$/;
const enc = new TextEncoder();
const bytes = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

async function verifiedBy(keys: string[], text: string, sig: string) {
  if (!IS_SIG.test(sig)) return false;
  for (const k of keys.filter((k) => IS_KEY.test(k))) {
    const key = await crypto.subtle.importKey("raw", bytes(k), { name: "Ed25519" }, false, ["verify"]);
    if (await crypto.subtle.verify("Ed25519", key, bytes(sig), enc.encode(text))) return true;
  }
  return false;
}

/**
 * Тело запроса: пусто — базовый уровень; `{grant, signature}` — ключ доступа. `grant` — строка JSON
 * `{purpose:"guardian-access-grant", v:1, access:"extended", expiresAt}`, подпись Ed25519 ключом владельца над её
 * байтами. Число — до какого времени (секунды Unix) действует расширенный доступ; null — ключ не принят (в том числе
 * истёк или действует дольше MAX_GRANT_SEC).
 */
export async function grantUntil(body: string, keys: string[], now: number): Promise<number | null> {
  let req: unknown, g: unknown;
  try { req = JSON.parse(body); } catch { return null; }
  if (!req || typeof req !== "object" || Object.keys(req).sort().join() !== "grant,signature") return null;
  const { grant, signature } = req as Record<string, unknown>;
  if (typeof grant !== "string" || typeof signature !== "string" || !(await verifiedBy(keys, grant, signature))) return null;
  try { g = JSON.parse(grant); } catch { return null; }
  if (!g || typeof g !== "object" || Object.keys(g).sort().join() !== "access,expiresAt,purpose,v") return null;
  const { purpose, v, access, expiresAt } = g as Record<string, unknown>;
  if (purpose !== "guardian-access-grant" || v !== 1 || access !== "extended" || !Number.isSafeInteger(expiresAt)) return null;
  const until = expiresAt as number;
  return until > now && until - now <= MAX_GRANT_SEC ? until : null;
}

/** status — точная строка JSON, которую подписали; служба проверяет подпись над её байтами, потом разбирает. */
export async function signStatus(seedHex: string, keyId: string, now: number, grantExpiresAt: number | null = null) {
  // Статус «из будущего» служба не примет и не сохранит; миллисекунды вместо секунд — ошибка облака, а не ответ.
  if (!Number.isSafeInteger(now) || now <= 0 || now >= 1e11) throw new Error("now: нужны целые секунды Unix");
  const access: Access = grantExpiresAt ? "extended" : "basic";
  const expiresAt = Math.min(now + ACCESS_TTL_SEC, grantExpiresAt ?? Infinity); // статус не переживает ключ доступа
  const status = JSON.stringify({ purpose: "guardian-access-status", v: 1, keyId, access, issuedAt: now, expiresAt });
  const key = await crypto.subtle.importKey("pkcs8", bytes(PKCS8_PREFIX + seedHex), { name: "Ed25519" }, false, ["sign"]);
  return { status, signature: hex(await crypto.subtle.sign("Ed25519", key, enc.encode(status))) };
}
