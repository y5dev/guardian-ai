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
  it("лимиты частоты регистрации, токена и ИИ-отчёта заданы (ADR 0004, T-0032, T-0158)", () => {
    const rl = Object.fromEntries(e.ratelimits.map((r: { name: string; simple: { limit: number; period: number } }) => [r.name, r.simple]));
    expect(Object.keys(rl).sort()).toEqual(["REG_LIMITER", "REPORT_ADDR_LIMITER", "REPORT_LIMITER", "REPORT_TOTAL_LIMITER", "TOKEN_LIMITER"]);
    for (const s of Object.values(rl) as { limit: number; period: number }[]) expect(s.limit).toBeGreaterThan(0);
    expect(rl.REG_LIMITER.limit).toBeLessThanOrEqual(10);
    // Вызовы модели — главная статья расходов (ADR 0002, п. 5): учётные данные, адрес и 20 в 60 с в каждой точке сети.
    expect(rl.REPORT_LIMITER).toEqual({ limit: 2, period: 60 });
    expect(rl.REPORT_ADDR_LIMITER).toEqual({ limit: 10, period: 60 });
    expect(rl.REPORT_TOTAL_LIMITER).toEqual({ limit: 20, period: 60 });
  });
  it("секрет хеширования токенов не в конфиге; минимальная версия агента задана", () => {
    expect(Object.keys(e.vars).sort()).toEqual(["MAX_BODY_BYTES", "MIN_AGENT_VERSION"]);
    expect(e.vars.MIN_AGENT_VERSION).toMatch(/^\d+\.\d+\.\d+$/);
  });
  it("нет R2, кэша и прочих привязок сверх D1 и лимитов частоты; секрета модели в конфиге нет", () => {
    for (const k of ["ai", "r2_buckets", "kv_namespaces", "durable_objects", "queues", "analytics_engine_datasets", "logpush"]) expect(e[k]).toBeUndefined();
  });
});

it("staging и production не делят счётчики лимитов", () => {
  const ids = (e: { ratelimits: { namespace_id: string }[] }) => e.ratelimits.map((r) => r.namespace_id);
  expect(ids(cfg.env.staging).some((id: string) => ids(cfg.env.production).includes(id))).toBe(false);
});

it("в репо нет идентификатора аккаунта и настоящих баз", () => {
  expect(raw).not.toMatch(/account_id/);
  expect(raw.match(/"database_id": "([^"]+)"/g)!.every((m) => /0{8}-|REPLACE_AFTER/.test(m))).toBe(true);
});

it.each(envs)("wrangler.jsonc: %s — плановая очистка D1 каждые 15 минут (срок удаления данных устройства, T-0044)", (_n, e) => {
  expect(e.triggers?.crons).toEqual(["*/15 * * * *"]);
});
