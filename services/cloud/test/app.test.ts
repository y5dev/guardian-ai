import { beforeAll, describe, expect, it, vi } from "vitest";
import { env, exports } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import type { LogLine } from "../src/core/types";
import { VERSION, makeApp } from "./helpers";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

const app = (maxBodyBytes = 65536, log: (l: LogLine) => void = () => {}) => makeApp({ maxBodyBytes, log });
const post = (a: ReturnType<typeof app>, body: BodyInit, headers: Record<string, string> = {}) =>
  a.request("/v1/events/batch", { method: "POST", body, headers: { "content-type": "application/json", ...headers } });

describe("маршруты приёма", () => {
  // Удалённый T-0143 маршрут проверял событие без anonymized и каталога данных.
  it("/v1/events/check → 404", async () => {
    expect((await app().request("/v1/events/check", { method: "POST", body: "{}", headers: VERSION })).status).toBe(404);
  });
  it("события принимает только /v1/events/batch", () => {
    const posts = app().routes.filter((r) => r.method === "POST").map((r) => r.path);
    // /v1/report (T-0032) принимает только находки ReportRequest, не события: пакет событий там — 400 (report.test.ts).
    expect([...new Set(posts)].sort()).toEqual(["/v1/access", "/v1/devices/register", "/v1/devices/revoke", "/v1/devices/rotate", "/v1/events/batch", "/v1/report"]);
  });
  it("без подписи устройства → 401", async () => expect((await post(app(), "{}", VERSION)).status).toBe(401));
});

describe("лимит размера тела", () => {
  it("тело больше лимита → 413 (Content-Length)", async () => {
    const res = await post(app(100), JSON.stringify({ pad: "x".repeat(500) }));
    expect(res.status).toBe(413);
  });
  it("тело больше лимита без Content-Length (поток) → 413", async () => {
    const stream = new ReadableStream({ start(c) { c.enqueue(new TextEncoder().encode("x".repeat(500))); c.close(); } });
    const res = await app(100).request("/v1/events/batch", { method: "POST", body: stream, duplex: "half" } as RequestInit);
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
    await exports.default.fetch(new Request("https://x.test/v1/events/batch", { method: "POST", headers, body: JSON.stringify({ x: SECRET }) }));
    await exports.default.fetch(new Request("https://x.test/secret-path/tok-abcdef", { headers }));
    const out = spies.flatMap((s) => s.mock.calls).map((a) => a.map(String).join(" ")).join("\n");
    spies.forEach((s) => s.mockRestore());
    expect(out).toContain("requestId"); // журнал вообще пишется
    expect(hit(out)).toEqual([]);
  });

  it("ошибка 500 не раскрывает причину", async () => {
    const lines: LogLine[] = [];
    const b = app(1, (l) => lines.push(l));
    b.get("/boom", () => { throw new Error(SECRET); });
    const res = await b.request("/boom");
    expect(res.status).toBe(500);
    expect(await res.text() + JSON.stringify(lines)).not.toContain(SECRET);
  });
});
