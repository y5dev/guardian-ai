import { describe, expect, it, vi } from "vitest";
import { exports } from "cloudflare:workers";
import { createApp } from "../src/core/app";
import type { LogLine } from "../src/core/types";

// Общие примеры схемы — без копий: читаем прямо из packages/shared-types.
const examples = import.meta.glob("../../../packages/shared-types/examples/{valid,invalid}/{event-*,sem-event-*}.json", { eager: true, query: "?raw", import: "default" }) as Record<string, string>;
const noStore = { consumeNonce: async () => true };
const app = (maxBodyBytes = 65536, log: (l: LogLine) => void = () => {}) => createApp({ store: noStore, config: { maxBodyBytes }, log });
const post = (a: ReturnType<typeof app>, body: BodyInit, headers: Record<string, string> = {}) =>
  a.request("/v1/events/check", { method: "POST", body, headers: { "content-type": "application/json", ...headers } });

describe("вход по общей схеме", () => {
  const cases = Object.entries(examples);
  it("примеры найдены", () => expect(cases.length).toBeGreaterThan(10));
  for (const [path, raw] of cases) {
    const valid = path.includes("/valid/");
    it(`${path.split("/examples/")[1]} → ${valid ? 200 : 400}`, async () => {
      const res = await post(app(), raw);
      expect(res.status).toBe(valid ? 200 : 400);
    });
  }
  it("неизвестное поле отклоняется", async () => {
    const ev = JSON.parse(Object.entries(examples).find(([p]) => p.endsWith("valid/event-minimal.json"))![1]);
    const res = await post(app(), JSON.stringify({ ...ev, extra: 1 }));
    expect(res.status).toBe(400);
    expect(await res.json()).toMatchObject({ error: "invalid", rule: "additionalProperties" });
  });
  it("не JSON → 400", async () => expect((await post(app(), "{")).status).toBe(400));
});

describe("лимит размера тела", () => {
  it("тело больше лимита → 413 (Content-Length)", async () => {
    const res = await post(app(100), JSON.stringify({ pad: "x".repeat(500) }));
    expect(res.status).toBe(413);
  });
  it("тело больше лимита без Content-Length (поток) → 413", async () => {
    const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("x".repeat(500))); c.close(); } });
    const res = await app(100).request("/v1/events/check", { method: "POST", body: stream, duplex: "half" } as RequestInit);
    expect(res.status).toBe(413);
  });
});

describe("журналы без чувствительного", () => {
  const SECRET = "SECRET-BODY-9f3a";
  const hit = (s: string) => [SECRET, "Bearer", "tok-abcdef", "secret-path", "203.0.113.7", "colo", "country", "Authorization"].filter((x) => s.includes(x));

  it("строка журнала — только разрешённые поля", async () => {
    const lines: LogLine[] = [];
    await post(app(65536, (l) => lines.push(l)), JSON.stringify({ x: SECRET }), { authorization: "Bearer tok-abcdef", "cf-connecting-ip": "203.0.113.7" });
    await app(65536, (l) => lines.push(l)).request("/secret-path/tok-abcdef");
    expect(lines).toHaveLength(2);
    for (const l of lines) expect(Object.keys(l).sort()).toEqual(["durationMs", "requestId", "route", "status"]);
    expect(hit(JSON.stringify(lines))).toEqual([]);
    expect(lines[1].route).toBe("unmatched");
  });

  it("реальный Worker: в console нет тела, Authorization, токена, пути, IP, cf", async () => {
    const spies = (["log", "info", "warn", "error", "debug"] as const).map((m) => vi.spyOn(console, m));
    const headers = { authorization: "Bearer tok-abcdef", "cf-connecting-ip": "203.0.113.7", "content-type": "application/json" };
    await exports.default.fetch(new Request("https://x.test/v1/events/check", { method: "POST", headers, body: JSON.stringify({ x: SECRET }) }));
    await exports.default.fetch(new Request("https://x.test/secret-path/tok-abcdef", { headers }));
    const out = spies.flatMap((s) => s.mock.calls).map((a) => a.map(String).join(" ")).join("\n");
    spies.forEach((s) => s.mockRestore());
    expect(out).toContain("requestId"); // журнал вообще пишется
    expect(hit(out)).toEqual([]);
  });

  it("ошибка 500 не раскрывает причину", async () => {
    const lines: LogLine[] = [];
    const b = createApp({ store: noStore, config: { maxBodyBytes: 1 }, log: (l) => lines.push(l) });
    b.get("/boom", () => { throw new Error(SECRET); });
    const res = await b.request("/boom");
    expect(res.status).toBe(500);
    expect(await res.text() + JSON.stringify(lines)).not.toContain(SECRET);
  });
});
