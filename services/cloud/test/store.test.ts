import { beforeAll, describe, expect, it } from "vitest";
import { env } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

describe("схема D1: ровно утверждённый минимум (ADR 0002)", () => {
  it("одна таблица device_tokens с одной колонкой token_hash", async () => {
    const t = await env.DB.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name <> 'd1_migrations' ORDER BY name").all<{ name: string }>();
    expect(t.results.map((r) => r.name)).toEqual(["device_tokens"]);
    const c = await env.DB.prepare("SELECT name FROM pragma_table_info('device_tokens')").all<{ name: string }>();
    expect(c.results.map((r) => r.name)).toEqual(["token_hash"]);
  });
});
