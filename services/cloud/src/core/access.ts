// Статус доступа устройства (T-0043): решает сервер, подписывает Ed25519, облако его не хранит. Служба проверяет
// подпись встроенным открытым ключом и без сети живёт по последнему статусу до expiresAt (agent/src/access.rs).
// Только Web Crypto — без API Workers.

/** Сколько действует статус без обновления: столько служба работает офлайн, потом откатывается к базовому. */
export const ACCESS_TTL_SEC = 14 * 86400;

export type Access = "basic" | "extended";

/** Seed из RFC 8032 (тест 1) — им подписан контрольный пример; как боевой ключ не принимается (platform/index.ts). */
export const RFC8032_TEST_SEED = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60";

// PKCS#8 для Ed25519 — постоянный префикс и 32 байта seed (RFC 8410): секрет хранится как hex seed.
const PKCS8_PREFIX = "302e020100300506032b657004220420";
const bytes = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");

/**
 * Какой доступ у устройства. Источника расширенного доступа (оплата, выдача владельцем) пока нет — решение владельца,
 * поэтому все получают базовый; облако для этого ничего сверх минимума (ADR 0002) не хранит.
 */
export const accessFor = (): Access => "basic";

/** status — точная строка JSON, которую подписали; служба проверяет подпись над её байтами, потом разбирает. */
export async function signStatus(seedHex: string, keyId: string, now: number) {
  const status = JSON.stringify({ purpose: "guardian-access-status", v: 1, keyId, access: accessFor(), issuedAt: now, expiresAt: now + ACCESS_TTL_SEC });
  const key = await crypto.subtle.importKey("pkcs8", bytes(PKCS8_PREFIX + seedHex), { name: "Ed25519" }, false, ["sign"]);
  return { status, signature: hex(await crypto.subtle.sign("Ed25519", key, new TextEncoder().encode(status))) };
}
