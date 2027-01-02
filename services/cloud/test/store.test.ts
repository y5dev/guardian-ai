import { beforeAll, describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import { d1Store, PURGE_NONCES, PURGE_TOKENS } from "../src/platform/store";
import { purge } from "../src/core/app";
import { NONCE_KEEP_SEC } from "../src/core/auth";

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

describe("плановая очистка (cron, T-0044): срок удаления не зависит от новых запросов", () => {
  it("удаляет истёкшие хеши и одноразовые значения старше NONCE_KEEP_SEC, свежее оставляет", async () => {
    await env.DB.exec("DELETE FROM device_tokens; DELETE FROM request_nonces;");
    const now = 1_000_000;
    const s = d1Store(env.DB);
    await s.add("a".repeat(64), now - 1);
    await s.add("b".repeat(64), now + 60);
    await env.DB.prepare("INSERT INTO request_nonces (nonce, ts) VALUES (?, ?), (?, ?)").bind("1".repeat(32), now - NONCE_KEEP_SEC - 1, "2".repeat(32), now - 10).run();
    await purge(s, now);
    const rows = async (sql: string) => (await env.DB.prepare(sql).all<{ v: string }>()).results.map((r) => r.v);
    expect(await rows("SELECT token_hash AS v FROM device_tokens")).toEqual(["b".repeat(64)]);
    expect(await rows("SELECT nonce AS v FROM request_nonces")).toEqual(["2".repeat(32)]);
  });
});
