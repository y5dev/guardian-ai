import { beforeAll, describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import vector from "./vectors/access-status.json";
import { ACCESS_TTL_SEC, signStatus } from "../src/core/access";
import { makeApp, register, send, signed } from "./helpers";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

const hexBytes = (h: string) => new Uint8Array(h.match(/../g)!.map((x) => parseInt(x, 16)));
const verify = async (status: string, signature: string) => {
  const key = await crypto.subtle.importKey("raw", hexBytes(vector.publicKey), { name: "Ed25519" }, false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, hexBytes(signature), new TextEncoder().encode(status));
};
const dump = async () => JSON.stringify([await env.DB.prepare("SELECT * FROM device_tokens").all(), await env.DB.prepare("SELECT * FROM request_nonces").all()]);

describe("статус доступа: решает и подписывает сервер (T-0043)", () => {
  it("подпись совпадает с независимым вектором node:crypto (его же проверяет служба)", async () => {
    const s = JSON.parse(vector.status);
    expect(await signStatus(vector.seed, s.keyId, s.issuedAt)).toEqual({ status: vector.status, signature: vector.signature });
    expect(s.expiresAt - s.issuedAt).toBe(ACCESS_TTL_SEC);
  });

  it("устройство получает подписанный статус, привязанный к своему keyId; в D1 ничего не добавилось", async () => {
    const now = Math.floor(Date.now() / 1000);
    const app = makeApp({ now });
    const { cred } = await register(app);
    const before = await dump();
    const res = await send(app, await signed(cred, "/v1/access", "", now));
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const body = (await res.json()) as { status: string; signature: string };
    expect(Object.keys(body).sort()).toEqual(["signature", "status"]);
    expect(await verify(body.status, body.signature)).toBe(true);
    expect(JSON.parse(body.status)).toEqual({ purpose: "guardian-access-status", v: 1, keyId: cred.keyId, access: "basic", issuedAt: now, expiresAt: now + ACCESS_TTL_SEC });
    // Строки D1 меняются только одноразовым значением запроса — статус не хранится.
    const after = JSON.parse(await dump());
    expect(after[0]).toEqual(JSON.parse(before)[0]);
  });

  it("без подписи устройства статуса нет", async () => {
    const res = await makeApp().request("/v1/access", { method: "POST", headers: { "x-guardian-agent-version": "1.2.3" } });
    expect(res.status).toBe(401);
  });
});
