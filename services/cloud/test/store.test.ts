import { beforeAll, describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { PURGE_NONCES, PURGE_TOKENS } from "../src/platform/store";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

describe("схема D1: ровно утверждённый минимум (ADR 0002, решение владельца в #35)", () => {
  const cols = async (t: string) => (await env.DB.prepare(`SELECT name FROM pragma_table_info('${t}') ORDER BY cid`).all<{ name: string }>()).results.map((r) => r.name);
  it("две таблицы: хеш токена + срок; одноразовое значение + отметка. Больше ничего", async () => {
    const t = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name <> 'd1_migrations' ORDER BY name").all<{ name: string }>();
    expect(t.results.map((r) => r.name)).toEqual(["device_tokens", "request_nonces"]);
    expect(await cols("device_tokens")).toEqual(["token_hash", "expires_at"]);
    expect(await cols("request_nonces")).toEqual(["nonce", "ts"]);
  });
  it("очистка истёкших идёт по индексам, без полного прохода (EXPLAIN QUERY PLAN)", async () => {
    const plan = async (sql: string) => (await env.DB.prepare(`EXPLAIN QUERY PLAN ${sql}`).bind(0).all<{ detail: string }>()).results.map((r) => r.detail).join("; ");
    expect(await plan(PURGE_TOKENS)).toMatch(/USING (COVERING )?INDEX device_tokens_expires_at/);
    expect(await plan(PURGE_NONCES)).toMatch(/USING (COVERING )?INDEX request_nonces_ts/);
  });
});
