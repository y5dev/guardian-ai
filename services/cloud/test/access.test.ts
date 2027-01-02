import { beforeAll, describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import vector from "./vectors/access-status.json";
import { ACCESS_TTL_SEC, GRANT_KEYS, MAX_GRANT_SEC, RFC8032_TEST_SEEDS, signStatus } from "../src/core/access";
import { deriveSecret, tokenHash } from "../src/core/auth";
import { KEY_A, VERSION, makeApp, register, send, signed, type Cred } from "./helpers";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

const enc = new TextEncoder();
const hexBytes = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
const verify = async (status: string, signature: string) => {
  const key = await crypto.subtle.importKey("raw", hexBytes(vector.publicKey), { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, hexBytes(signature), enc.encode(status));
};
/** Подпись Ed25519 тестовым seed — так владелец подписывает ключ доступа вне облака. */
const signEd = async (seed: string, text: string) => {
  const key = await crypto.subtle.importKey("pkcs8", hexBytes("302e020100300506032b657004220420" + seed), { name: "Ed25519" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("Ed25519", key, enc.encode(text)));
};
const grantBody = async (g: Record<string, unknown>, seed = vector.grantSeed) => {
  const grant = JSON.stringify(g);
  return JSON.stringify({ grant, signature: await signEd(seed, grant) });
};
const GRANT = { purpose: "guardian-access-grant", v: 1, access: "extended" };
const tokens = () => env.DB.prepare("SELECT * FROM device_tokens").all().then((r) => JSON.stringify(r.results));

async function access(body: string, o: { now?: number; grantKeys?: string[] } = {}) {
  const now = o.now ?? Math.floor(Date.now() / 1000);
  const app = makeApp({ now, grantKeys: o.grantKeys });
  const { cred } = await register(app);
  const res = await send(app, await signed(cred, "/v1/access", body, now));
  return { res, cred, now };
}
const parsed = async (res: Response) => {
  const body = (await res.json()) as { status: string; signature: string };
  expect(await verify(body.status, body.signature)).toBe(true);
  return JSON.parse(body.status);
};

describe("статус доступа: решает и подписывает сервер (T-0043, вариант А)", () => {
  it("вектор целиком: ключ доступа из вектора → ответ облака байт в байт как у node:crypto (его проверяет служба)", async () => {
    const s = JSON.parse(vector.status);
    await env.DB.prepare("INSERT INTO device_tokens (token_hash, expires_at) VALUES (?, ?)").bind(await tokenHash(KEY_A, s.keyId), s.issuedAt + 60).run();
    const cred: Cred = { keyId: s.keyId, secret: await deriveSecret(KEY_A, s.keyId) };
    const res = await send(makeApp({ now: s.issuedAt }), await signed(cred, "/v1/access", vector.request, s.issuedAt));
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ status: vector.status, signature: vector.signature });
    expect(s.expiresAt - s.issuedAt).toBe(ACCESS_TTL_SEC);
    expect(ACCESS_TTL_SEC).toBe(7 * 86400);
  });

  it("без ключа доступа — базовый статус на 7 дней, привязанный к keyId; в D1 ничего не добавилось", async () => {
    const before = await tokens();
    const now = Math.floor(Date.now() / 1000);
    const app = makeApp({ now });
    const { cred } = await register(app);
    const afterRegister = await tokens();
    expect(afterRegister).not.toBe(before);
    const res = await send(app, await signed(cred, "/v1/access", "", now));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await parsed(res)).toEqual({ purpose: "guardian-access-status", v: 1, keyId: cred.keyId, access: "basic", issuedAt: now, expiresAt: now + ACCESS_TTL_SEC });
    expect(await tokens()).toBe(afterRegister); // ни ключ доступа, ни статус не сохраняются
  });

  it("ключ доступа истекает раньше 7 дней — статус не переживает его", async () => {
    const now = Math.floor(Date.now() / 1000);
    const { res, cred } = await access(await grantBody({ ...GRANT, expiresAt: now + 3600 }), { now });
    expect(res.status).toBe(200);
    expect(await parsed(res)).toEqual({ purpose: "guardian-access-status", v: 1, keyId: cred.keyId, access: "extended", issuedAt: now, expiresAt: now + 3600 });
  });

  it.each<[string, (now: number) => Promise<string> | string, string[]?]>([
    ["истёк", (now) => grantBody({ ...GRANT, expiresAt: now })],
    ["действует дольше 400 дней", (now) => grantBody({ ...GRANT, expiresAt: now + MAX_GRANT_SEC + 1 })],
    ["подписан не ключом владельца", (now) => grantBody({ ...GRANT, expiresAt: now + 86400 }, vector.seed)],
    ["ключей владельца нет (по умолчанию)", (now) => grantBody({ ...GRANT, expiresAt: now + 86400 }), []],
    ["изменён после подписи", async (now) => {
      const b = JSON.parse(await grantBody({ ...GRANT, expiresAt: now + 86400 }));
      return JSON.stringify({ ...b, grant: b.grant.replace(/"expiresAt":\d+/, `"expiresAt":${now + 9e8}`) });
    }],
    ["другое назначение", (now) => grantBody({ ...GRANT, purpose: "guardian-access-status", expiresAt: now + 86400 })],
    ["уровень не extended", (now) => grantBody({ ...GRANT, access: "basic", expiresAt: now + 86400 })],
    ["лишнее поле в ключе", (now) => grantBody({ ...GRANT, expiresAt: now + 86400, devices: 100 })],
    ["лишнее поле в теле", async (now) => JSON.stringify({ ...JSON.parse(await grantBody({ ...GRANT, expiresAt: now + 86400 })), x: 1 })],
    ["не JSON", () => "не json"],
    ["подпись не hex", () => JSON.stringify({ grant: "{}", signature: "zz" })],
  ])("ключ доступа %s → 400 invalid_grant, статуса нет", async (_n, body, grantKeys) => {
    const now = Math.floor(Date.now() / 1000);
    const { res } = await access(await body(now), { now, grantKeys });
    expect([res.status, await res.json()]).toEqual([400, { error: "invalid_grant" }]);
  });

  it("ключ доступа ровно на 400 дней принимается; предел записан в ADR 0005", async () => {
    expect(MAX_GRANT_SEC).toBe(400 * 86400);
    const now = Math.floor(Date.now() / 1000);
    const { res } = await access(await grantBody({ ...GRANT, expiresAt: now + MAX_GRANT_SEC }), { now });
    expect(res.status).toBe(200);
    expect(await parsed(res)).toMatchObject({ access: "extended", expiresAt: now + ACCESS_TTL_SEC });
  });

  it("без подписи устройства статуса нет", async () => {
    const res = await makeApp().request("/v1/access", { method: "POST", headers: VERSION, body: vector.request });
    expect(res.status).toBe(401);
  });

  it("тестовых ключей RFC 8032 нет среди ключей владельца", () => {
    expect(GRANT_KEYS).not.toContain(vector.grantPublicKey);
    expect(GRANT_KEYS).not.toContain(vector.publicKey);
  });

  it("signStatus не подписывает время в миллисекундах или не целое", async () => {
    for (const bad of [Date.now(), 1.5, 0, -1, NaN]) {
      await expect(signStatus(vector.seed, "a".repeat(32), bad)).rejects.toThrow("now");
    }
  });

  it("signStatus без ключа доступа = базовый", async () => {
    expect(JSON.parse((await signStatus(vector.seed, "a".repeat(32), 100)).status)).toMatchObject({ access: "basic", expiresAt: 100 + ACCESS_TTL_SEC });
  });
});

describe("настоящий Worker: ключ статуса нужен только /v1/access", () => {
  const call = async (path: string, key: string | undefined, ip: string) => {
    const { default: worker } = await import("../src/platform/index");
    return worker.fetch(new Request(`https://x.test${path}`, { method: "POST", headers: { ...VERSION, "cf-connecting-ip": ip } }), { ...env, STATUS_SIGNING_KEY: key });
  };
  it.each([["не задан", undefined], ["тестовый seed RFC 8032 (1)", RFC8032_TEST_SEEDS[0]], ["тестовый seed RFC 8032 (2)", RFC8032_TEST_SEEDS[1]], ["не 64 hex", "abc"]])("%s: регистрация работает, /v1/access — 500 config", async (_n, key) => {
    expect(RFC8032_TEST_SEEDS).toEqual([vector.seed, vector.grantSeed]);
    expect((await call("/v1/devices/register", key, "198.51.100.61")).status).toBe(201);
    const res = await call("/v1/access", key, "198.51.100.61");
    expect([res.status, await res.json()]).toEqual([500, { error: "config" }]);
  });
  it("с годным ключом /v1/access доходит до проверки устройства (401 без подписи)", async () => {
    expect((await call("/v1/access", "ab".repeat(32), "198.51.100.62")).status).toBe(401);
  });
});
