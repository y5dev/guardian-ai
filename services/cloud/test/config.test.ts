import { describe, expect, it } from "vitest";
import raw from "../wrangler.jsonc?raw";

const cfg = JSON.parse(raw);
// eslint-disable-next-line @typescript-eslint/no-explicit-any
const envs: [string, any][] = [["top", cfg], ["staging", cfg.env.staging], ["production", cfg.env.production]];

describe.each(envs)("wrangler.jsonc: %s", (_n, e) => {
  it("лимит CPU и размера тела заданы явно", () => {
    expect(e.limits.cpu_ms).toBeGreaterThan(0);
    expect(e.limits.cpu_ms).toBeLessThanOrEqual(50);
    expect(Number(e.vars.MAX_BODY_BYTES)).toBeGreaterThan(0);
  });
  it("хранение журналов платформы не включено (решение владельца)", () => expect(e.observability.enabled).toBe(false));
  it("нет R2 и прочих привязок сверх D1", () => {
    for (const k of ["r2_buckets", "kv_namespaces", "durable_objects", "queues", "analytics_engine_datasets", "logpush"]) expect(e[k]).toBeUndefined();
  });
});

it("в репо нет идентификатора аккаунта и настоящих баз", () => {
  expect(raw).not.toMatch(/account_id/);
  expect(raw.match(/"database_id": "([^"]+)"/g)!.every((m) => /0{8}-|REPLACE_AFTER/.test(m))).toBe(true);
});
