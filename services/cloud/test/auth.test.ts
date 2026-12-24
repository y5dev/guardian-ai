import { beforeAll, describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import vector from "./vectors/signature.json";
import { tokenHash, TOKEN_TTL_SEC, REPLAY_WINDOW_SEC } from "../src/core/auth";
import { KEY_A, KEY_B, VERSION, makeApp, randHex, register, send, sign, signed } from "./helpers";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

const EVENT = JSON.stringify(JSON.parse(Object.values(import.meta.glob("../../../packages/shared-types/examples/valid/event-minimal.json", { eager: true, query: "?raw", import: "default" }))[0] as string));
const row = (hash: string) => env.DB.prepare("SELECT * FROM device_tokens WHERE token_hash = ?").bind(hash).first<Record<string, unknown>>();
const err = async (r: Response) => ((await r.json()) as { error: string }).error;

describe("протокол совпадает с независимым вектором (для клиента в службе)", () => {
  it("подпись теста = вектор node:crypto", async () => {
    expect(await sign(vector.token, vector.method, vector.path, vector.timestamp, vector.nonce, vector.body)).toBe(vector.signature);
  });
  it("сервер принимает запрос из вектора", async () => {
    await env.DB.prepare("INSERT INTO device_tokens (token_hash, expires_at) VALUES (?, ?)").bind(await tokenHash(KEY_A, vector.token), Number(vector.timestamp) + 60).run();
    const app = makeApp({ now: Number(vector.timestamp) });
    const s = { path: vector.path, body: vector.body, ts: vector.timestamp, nonce: vector.nonce, sig: vector.signature, token: vector.token };
    const res = await send(app, s);
    expect(res.status).toBe(400); // аутентификация пройдена, дальше — проверка схемы
    expect(await err(res)).toBe("invalid");
  });
});

describe("регистрация: свои учётные данные у каждого устройства", () => {
  it("выдаёт случайный токен со сроком; в D1 только хеш и срок", async () => {
    const now = 1_800_000_000;
    const { res, body } = await register(makeApp({ now }));
    expect(res.status).toBe(201);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(body.token).toMatch(/^[0-9a-f]{64}$/);
    expect(body.expiresAt).toBe(now + TOKEN_TTL_SEC);
    expect(Object.keys(body).sort()).toEqual(["expiresAt", "token"]);
    const r = await row(await tokenHash(KEY_A, body.token));
    expect(r).toEqual({ token_hash: await tokenHash(KEY_A, body.token), expires_at: now + TOKEN_TTL_SEC });
    expect(JSON.stringify(await env.DB.prepare("SELECT * FROM device_tokens").all())).not.toContain(body.token);
  });
  it("два устройства — разные токены (общего ключа нет)", async () => {
    const app = makeApp();
    const a = (await register(app)).body.token;
    const b = (await register(app)).body.token;
    expect(a).not.toBe(b);
  });
  it("лимит частоты регистрации: 429 и ничего не записано; в ключе лимита нет IP", async () => {
    const keys: string[] = [];
    const before = await env.DB.prepare("SELECT count(*) AS n FROM device_tokens").first<{ n: number }>();
    const { res } = await register(makeApp({ allowRegister: false, limiterKeys: keys }), { "cf-connecting-ip": "203.0.113.7" });
    expect(res.status).toBe(429);
    expect(await env.DB.prepare("SELECT count(*) AS n FROM device_tokens").first<{ n: number }>()).toEqual(before);
    expect(keys).toHaveLength(1);
    expect(keys[0]).not.toContain("203.0.113.7");
  });
  it("версия агента: нет → 400, ниже минимальной → 426, равна → 201", async () => {
    const app = makeApp({ minAgentVersion: "1.2.3" });
    const r0 = await app.request("/v1/devices/register", { method: "POST" });
    expect([r0.status, await err(r0)]).toEqual([400, "bad_version"]);
    const r1 = await app.request("/v1/devices/register", { method: "POST", headers: { "x-guardian-agent-version": "1.2.2" } });
    expect([r1.status, await err(r1)]).toEqual([426, "upgrade_required"]);
    const r2 = await app.request("/v1/devices/register", { method: "POST", headers: { "x-guardian-agent-version": "1.10.0" } });
    expect(r2.status).toBe(201);
  });
});

describe("аутентифицированный запрос", () => {
  it("подписанный запрос проходит", async () => {
    const app = makeApp();
    const { token } = (await register(app)).body;
    expect((await send(app, await signed(token, "/v1/events/check", EVENT))).status).toBe(200);
  });
  it("без токена, с выдуманным токеном, с неверным форматом → 401", async () => {
    const app = makeApp();
    expect((await app.request("/v1/events/check", { method: "POST", headers: VERSION, body: EVENT })).status).toBe(401);
    expect((await send(app, await signed(randHex(32), "/v1/events/check", EVENT))).status).toBe(401);
    expect((await send(app, await signed("not-a-token", "/v1/events/check", EVENT))).status).toBe(401);
  });
  it("лимит частоты на токен → 429; ключ лимита — хеш, а не токен", async () => {
    const keys: string[] = [];
    const app = makeApp({ allowToken: false, limiterKeys: keys });
    const { token } = (await register(app)).body;
    const res = await send(app, await signed(token, "/v1/events/check", EVENT));
    expect(res.status).toBe(429);
    expect(keys.join()).not.toContain(token);
  });
  it("старая версия агента не проходит и с действующим токеном", async () => {
    const { token } = (await register(makeApp())).body;
    const res = await send(makeApp({ minAgentVersion: "2.0.0" }), await signed(token, "/v1/events/check", EVENT));
    expect(res.status).toBe(426);
  });
});

describe("повтор запроса отклоняется", () => {
  it("тот же запрос второй раз → 401 replay", async () => {
    const app = makeApp();
    const { token } = (await register(app)).body;
    const s = await signed(token, "/v1/events/check", EVENT);
    expect((await send(app, s)).status).toBe(200);
    const again = await send(app, s);
    expect([again.status, await err(again)]).toEqual([401, "replay"]);
  });
  it("отметка вне окна → 401 stale_timestamp с временем сервера (клиент поправит сдвиг часов)", async () => {
    const now = 1_800_000_000;
    const app = makeApp({ now });
    const { token } = (await register(app)).body;
    for (const ts of [now - REPLAY_WINDOW_SEC - 1, now + REPLAY_WINDOW_SEC + 1]) {
      const res = await send(app, await signed(token, "/v1/events/check", EVENT, ts));
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "stale_timestamp", serverTime: now });
    }
    expect((await send(app, await signed(token, "/v1/events/check", EVENT, now - REPLAY_WINDOW_SEC))).status).toBe(200);
  });
  it("одноразовые значения старше окна удаляются; в строке только значение и отметка", async () => {
    const now = 1_810_000_000;
    const app = makeApp({ now });
    const { token } = (await register(app)).body;
    const s = await signed(token, "/v1/events/check", EVENT, now);
    await send(app, s);
    expect(await env.DB.prepare("SELECT * FROM request_nonces WHERE nonce = ?").bind(s.nonce).first()).toEqual({ nonce: s.nonce, ts: now });
    const later = makeApp({ now: now + REPLAY_WINDOW_SEC + 1 });
    await send(later, await signed(token, "/v1/events/check", EVENT, now + REPLAY_WINDOW_SEC + 1));
    expect(await env.DB.prepare("SELECT * FROM request_nonces WHERE nonce = ?").bind(s.nonce).first()).toBeNull();
  });
});

describe("подмена запроса", () => {
  const cases: [string, (s: Awaited<ReturnType<typeof signed>>) => Record<string, string>][] = [
    ["тело", () => ({ body: EVENT.replace("}", ',"x":1}') })],
    ["путь", () => ({ path: "/v1/devices/revoke" })],
    ["отметка времени", (s) => ({ ts: String(Number(s.ts) - 1) })],
    ["одноразовое значение", () => ({ nonce: randHex(16) })],
    ["подпись чужим токеном", () => ({ sig: "0".repeat(64) })],
  ];
  for (const [what, patch] of cases) {
    it(`изменено: ${what} → 401, значение не тратится`, async () => {
      const app = makeApp();
      const { token } = (await register(app)).body;
      const s = await signed(token, "/v1/events/check", EVENT);
      const res = await send(app, s, patch(s));
      expect([res.status, await err(res)]).toEqual([401, "unauthorized"]);
      expect((await send(app, s)).status).toBe(200); // поддельный запрос не «сжёг» настоящий nonce
    });
  }
});

describe("ротация, отзыв, срок действия, компрометация токена", () => {
  it("ротация: новый токен работает, старый — нет, повторная ротация старым — 401", async () => {
    const app = makeApp();
    const old = (await register(app)).body.token;
    const r = await send(app, await signed(old, "/v1/devices/rotate"));
    expect(r.status).toBe(200);
    const { token } = (await r.json()) as { token: string };
    expect(token).not.toBe(old);
    expect((await send(app, await signed(token, "/v1/events/check", EVENT))).status).toBe(200);
    expect((await send(app, await signed(old, "/v1/events/check", EVENT))).status).toBe(401);
    expect((await send(app, await signed(old, "/v1/devices/rotate"))).status).toBe(401);
  });
  it("отзыв: 204, затем токен не работает", async () => {
    const app = makeApp();
    const { token } = (await register(app)).body;
    expect((await send(app, await signed(token, "/v1/devices/revoke"))).status).toBe(204);
    expect(await row(await tokenHash(KEY_A, token))).toBeNull();
    expect((await send(app, await signed(token, "/v1/events/check", EVENT))).status).toBe(401);
  });
  it("истёкший токен → 401; истёкшие строки удаляются при регистрации", async () => {
    const now = 1_820_000_000;
    const { token } = (await register(makeApp({ now }))).body;
    const late = now + TOKEN_TTL_SEC;
    expect((await send(makeApp({ now: late }), await signed(token, "/v1/events/check", EVENT, late))).status).toBe(401);
    await register(makeApp({ now: late }));
    expect(await row(await tokenHash(KEY_A, token))).toBeNull();
  });
  it("украденный токен: после ротации владельцем вор получает 401", async () => {
    const app = makeApp();
    const stolen = (await register(app)).body.token;
    await send(app, await signed(stolen, "/v1/devices/rotate"));
    expect((await send(app, await signed(stolen, "/v1/events/check", EVENT))).status).toBe(401);
  });
  it("утечка базы: хеш из D1 не годится как токен", async () => {
    const app = makeApp();
    const { token } = (await register(app)).body;
    const leaked = await tokenHash(KEY_A, token);
    expect((await send(app, await signed(leaked, "/v1/events/check", EVENT))).status).toBe(401);
  });
  it("перехваченный подписанный запрос нельзя переиграть на другой маршрут или с другим телом", async () => {
    const app = makeApp();
    const { token } = (await register(app)).body;
    const s = await signed(token, "/v1/events/check", EVENT);
    expect((await send(app, s, { path: "/v1/devices/rotate", body: "" })).status).toBe(401);
  });
});

describe("восстановление D1 на прошлый момент (ADR 0004, «Порядок после восстановления»)", () => {
  it("без смены ключа восстановление воскрешает отозванный токен; со сменой TOKEN_HASH_KEY отозваны все, устройства регистрируются заново", async () => {
    const appA = makeApp({ key: KEY_A });
    const { token } = (await register(appA)).body;
    const hash = await tokenHash(KEY_A, token);
    const snapshot = await row(hash); // состояние базы «на прошлый момент»
    const captured = await signed(token, "/v1/events/check", EVENT);
    expect((await send(appA, captured)).status).toBe(200);
    expect((await send(appA, await signed(token, "/v1/devices/revoke"))).status).toBe(204);

    // Восстановление: строка токена вернулась, использованные одноразовые значения пропали.
    await env.DB.prepare("INSERT INTO device_tokens (token_hash, expires_at) VALUES (?, ?)").bind(snapshot!.token_hash, snapshot!.expires_at).run();
    await env.DB.prepare("DELETE FROM request_nonces WHERE nonce = ?").bind(captured.nonce).run();
    expect((await send(appA, await signed(token, "/v1/events/check", EVENT))).status).toBe(200); // опасность
    expect((await send(appA, captured)).status).toBe(200); // и повтор старого запроса проходит

    // Порядок: новый TOKEN_HASH_KEY → ни один старый хеш не совпадает.
    const appB = makeApp({ key: KEY_B });
    const replay = await signed(token, "/v1/events/check", EVENT);
    expect((await send(appB, replay)).status).toBe(401);
    expect((await send(appB, await signed(token, "/v1/devices/rotate"))).status).toBe(401); // ротация старым тоже нет
    const fresh = (await register(appB)).body.token;
    expect((await send(appB, await signed(fresh, "/v1/events/check", EVENT))).status).toBe(200);
  });
});

describe("настоящий Worker: привязки лимитов и секрета", () => {
  it("регистрация через Worker и 429 после лимита на адрес", async () => {
    const ip = "198.51.100.23";
    const req = () => exports.default.fetch(new Request("https://x.test/v1/devices/register", { method: "POST", headers: { ...VERSION, "cf-connecting-ip": ip } }));
    const first = await req();
    expect(first.status).toBe(201);
    const statuses = [];
    for (let i = 0; i < 10; i++) statuses.push((await req()).status);
    expect(statuses).toContain(429);
  });
  it("без TOKEN_HASH_KEY или с коротким ключом Worker не работает (500 config)", async () => {
    const { default: worker } = await import("../src/platform/index");
    const res = await worker.fetch(new Request("https://x.test/healthz"), { ...env, TOKEN_HASH_KEY: "short" });
    expect(res.status).toBe(500);
  });
});
