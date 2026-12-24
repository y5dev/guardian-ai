import { beforeAll, describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { D1Store } from "../src/platform/d1-store";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

describe("схема D1: только минимум", () => {
  it("ровно две таблицы, без событий, отчётов, аккаунтов, IP", async () => {
    const t = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name <> 'd1_migrations' ORDER BY name").all<{ name: string }>();
    expect(t.results.map((r) => r.name)).toEqual(["device_tokens", "used_nonces"]);
    const cols = (await env.DB.prepare("SELECT m.name AS t, p.name AS c FROM sqlite_master m, pragma_table_info(m.name) p WHERE m.type='table' AND m.name IN ('device_tokens','used_nonces')").all<{ t: string; c: string }>()).results.map((r) => `${r.t}.${r.c}`);
    expect(cols.sort()).toEqual(["device_tokens.created_at", "device_tokens.token_hash", "used_nonces.expires_at", "used_nonces.nonce_hash"]);
  });
});

describe("одноразовые значения против повтора", () => {
  const store = new D1Store(env.DB);
  it("повтор отклоняется, истёкшее можно использовать снова", async () => {
    expect(await store.consumeNonce("aa", 100, 200)).toBe(true);
    expect(await store.consumeNonce("aa", 150, 250)).toBe(false);
    expect(await store.consumeNonce("aa", 200, 300)).toBe(true);
  });
});
