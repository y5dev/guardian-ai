import { beforeAll, describe, expect, it } from "vitest";
import { env, exports } from "cloudflare:workers";
import { applyD1Migrations } from "cloudflare:test";
import vector from "./vectors/signature.json";
import { addressKey, deriveSecret, tokenHash, NONCE_KEEP_SEC, REPLAY_WINDOW_SEC, TOKEN_TTL_SEC } from "../src/core/auth";
import { KEY_A, KEY_B, VERSION, makeApp, randHex, register, send, sign, signed, type Cred } from "./helpers";

beforeAll(() => applyD1Migrations(env.DB, env.TEST_MIGRATIONS));

const example = Object.values(import.meta.glob("../../../packages/shared-types/examples/valid/event-minimal.json", { eager: true, query: "?raw", import: "default" }))[0] as string;
const EVENT = JSON.stringify({ schema_version: "2.0", events: [{ ...JSON.parse(example), anonymized: true }] });
const row = (hash: string) => env.DB.prepare("SELECT * FROM device_tokens WHERE token_hash = ?").bind(hash).first<Record<string, unknown>>();
const err = async (r: Response) => ((await r.json()) as { error: string }).error;
const dump = async () => JSON.stringify([await env.DB.prepare("SELECT * FROM device_tokens").all(), await env.DB.prepare("SELECT * FROM request_nonces").all()]);
const check = (cred: Cred, ts?: number) => signed(cred, "/v1/events/batch", EVENT, ts);

describe("протокол совпадает с независимым вектором (для клиента в службе)", () => {
  it("секрет и подпись = вектор node:crypto", async () => {
    expect(await deriveSecret(vector.serverKey, vector.keyId)).toBe(vector.secret);
    expect(await sign(vector.secret, vector.method, vector.path, vector.timestamp, vector.nonce, vector.body)).toBe(vector.signature);
  });
  it("сервер принимает запрос из вектора", async () => {
    expect(vector.serverKey).toBe(KEY_A);
    await env.DB.prepare("INSERT INTO device_tokens (token_hash, expires_at) VALUES (?, ?)").bind(await tokenHash(KEY_A, vector.keyId), Number(vector.timestamp) + 60).run();
    const s = { path: vector.path, body: vector.body, ts: vector.timestamp, nonce: vector.nonce, sig: vector.signature, keyId: vector.keyId };
    const res = await send(makeApp({ now: Number(vector.timestamp) }), s);
    expect([res.status, await err(res)]).toEqual([400, "invalid"]); // аутентификация пройдена, дальше — проверка схемы
  });
});

describe("регистрация: свои учётные данные у каждого устройства", () => {
  it("выдаёт keyId и секрет со сроком; в D1 только хеш и срок, ни keyId, ни секрета", async () => {
    const now = 1_800_000_000;
    const { res, body, cred } = await register(makeApp({ now }));
    expect(res.status).toBe(201);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(Object.keys(body).sort()).toEqual(["expiresAt", "keyId", "secret"]);
    expect(cred.keyId).toMatch(/^[0-9a-f]{32}$/);
    expect(cred.secret).toMatch(/^[0-9a-f]{64}$/);
    expect(body.expiresAt).toBe(now + TOKEN_TTL_SEC);
    const hash = await tokenHash(KEY_A, cred.keyId);
    expect(await row(hash)).toEqual({ token_hash: hash, expires_at: now + TOKEN_TTL_SEC });
    const all = await dump();
    expect(all).not.toContain(cred.keyId);
    expect(all).not.toContain(cred.secret);
  });
  it("два устройства — разные учётные данные (общего ключа нет)", async () => {
    const app = makeApp();
    const a = (await register(app)).cred;
    const b = (await register(app)).cred;
    expect(a.keyId).not.toBe(b.keyId);
    expect(a.secret).not.toBe(b.secret);
  });
  it("лимит частоты регистрации: 429 и ничего не записано; в ключе лимита нет адреса", async () => {
    const keys: string[] = [];
    const before = await env.DB.prepare("SELECT count(*) AS n FROM device_tokens").first<{ n: number }>();
    const { res } = await register(makeApp({ allowRegister: false, limiterKeys: keys }), { "cf-connecting-ip": "203.0.113.7" });
    expect(res.status).toBe(429);
    expect(await env.DB.prepare("SELECT count(*) AS n FROM device_tokens").first<{ n: number }>()).toEqual(before);
    expect(keys).toHaveLength(1);
    expect(keys[0]).not.toContain("203.0.113.7");
  });
  it("ключ лимита по адресу: IPv6 — префикс /64, IPv4-mapped = IPv4", () => {
    expect(addressKey("2001:db8:1:2::1")).toBe(addressKey("2001:0db8:0001:0002:ffff:eeee:dddd:cccc"));
    expect(addressKey("2001:db8:1:2::1")).not.toBe(addressKey("2001:db8:1:3::1"));
    expect(addressKey("::ffff:198.51.100.7")).toBe(addressKey("198.51.100.7"));
    expect(addressKey("198.51.100.7")).not.toBe(addressKey("198.51.100.8"));
    expect(addressKey("2001:db8::")).toBe("2001:db8:0:0::/64");
  });
  it("версия агента: нет → 400, ниже минимальной → 426, выше → 201", async () => {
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
  it("подписанный запрос проходит; секрет в запросе не передаётся", async () => {
    const app = makeApp();
    const { cred } = await register(app);
    const s = await check(cred);
    expect(JSON.stringify(s)).not.toContain(cred.secret);
    expect((await send(app, s)).status).toBe(200);
  });
  it("без учётных данных, с выдуманным keyId, с неверным форматом → 401", async () => {
    const app = makeApp();
    expect((await app.request("/v1/events/batch", { method: "POST", headers: VERSION, body: EVENT })).status).toBe(401);
    expect((await send(app, await check({ keyId: randHex(16), secret: randHex(32) }))).status).toBe(401);
    expect((await send(app, await check({ keyId: "not-an-id", secret: randHex(32) }))).status).toBe(401);
  });
  it("лимит частоты на учётные данные → 429; ключ лимита — хеш, а не keyId", async () => {
    const keys: string[] = [];
    const app = makeApp({ allowToken: false, limiterKeys: keys });
    const { cred } = await register(app);
    expect((await send(app, await check(cred))).status).toBe(429);
    expect(keys.join()).not.toContain(cred.keyId);
  });
  it("подделка с чужим keyId не расходует его лимит (лимит — после подписи)", async () => {
    const keys: string[] = [];
    const app = makeApp({ limiterKeys: keys });
    const { cred } = await register(app);
    keys.length = 0;
    const res = await send(app, await check({ keyId: cred.keyId, secret: randHex(32) }));
    expect(res.status).toBe(401);
    expect(keys).toEqual([]);
  });
  it("query-параметры на маршрутах устройства отклоняются", async () => {
    const app = makeApp();
    for (const q of ["?x=1", "?"]) {
      const r = await app.request(`/v1/devices/register${q}`, { method: "POST", headers: VERSION });
      expect([r.status, await err(r)]).toEqual([400, "query_not_allowed"]);
    }
    const { cred } = await register(app);
    const s = await check(cred);
    const res = await send(app, s, { path: `${s.path}?a=1` });
    expect([res.status, await err(res)]).toEqual([400, "query_not_allowed"]);
    expect((await send(app, s)).status).toBe(200); // значение не потрачено
  });
  it("старая версия агента не проходит и с действующими учётными данными", async () => {
    const { cred } = await register(makeApp());
    expect((await send(makeApp({ minAgentVersion: "2.0.0" }), await check(cred))).status).toBe(426);
  });
  it("отозвать себя может и старая версия агента, но только со своей подписью (T-0159)", async () => {
    const { cred } = await register(makeApp());
    const app = makeApp({ minAgentVersion: "2.0.0" });
    const forged = await send(app, await signed({ keyId: cred.keyId, secret: randHex(32) }, "/v1/devices/revoke"));
    expect([forged.status, await err(forged)]).toEqual([401, "unauthorized"]);
    expect((await send(app, await signed(cred, "/v1/devices/revoke"))).status).toBe(204);
    const again = await send(app, await signed(cred, "/v1/devices/revoke"));
    expect([again.status, await err(again)]).toEqual([401, "unauthorized"]); // этот код служба и засчитывает как отзыв
    expect((await send(app, await signed(cred, "/v1/devices/rotate"))).status).toBe(426);
  });
});

describe("повтор запроса отклоняется", () => {
  it("тот же запрос второй раз → 401 replay", async () => {
    const app = makeApp();
    const { cred } = await register(app);
    const s = await check(cred);
    expect((await send(app, s)).status).toBe(200);
    const again = await send(app, s);
    expect([again.status, await err(again)]).toEqual([401, "replay"]);
  });
  it("отметка вне окна → 401 stale_timestamp с временем сервера (клиент поправит сдвиг часов)", async () => {
    const now = 1_800_000_000;
    const app = makeApp({ now });
    const { cred } = await register(app);
    for (const ts of [now - REPLAY_WINDOW_SEC - 1, now + REPLAY_WINDOW_SEC + 1]) {
      const res = await send(app, await check(cred, ts));
      expect(res.status).toBe(401);
      expect(await res.json()).toEqual({ error: "stale_timestamp", serverTime: now });
    }
    expect((await send(app, await check(cred, now - REPLAY_WINDOW_SEC))).status).toBe(200);
  });
  it("медленный запрос: окно проверяется ещё раз после чтения тела, значение не записывается", async () => {
    const t = 1_805_000_000;
    const { cred } = await register(makeApp({ now: t }));
    let calls = 0;
    const app = makeApp({ now: () => (calls++ === 0 ? t : t + REPLAY_WINDOW_SEC + 1) });
    const s = await check(cred, t);
    const res = await send(app, s);
    expect([res.status, await err(res)]).toEqual([401, "stale_timestamp"]);
    expect(await env.DB.prepare("SELECT 1 FROM request_nonces WHERE nonce = ?").bind(s.nonce).first()).toBeNull();
  });
  it("одноразовые значения хранятся два окна, потом удаляются; в строке только значение и отметка", async () => {
    const now = 1_810_000_000;
    const { cred } = await register(makeApp({ now }));
    const s = await check(cred, now);
    await send(makeApp({ now }), s);
    const get = () => env.DB.prepare("SELECT * FROM request_nonces WHERE nonce = ?").bind(s.nonce).first();
    expect(await get()).toEqual({ nonce: s.nonce, ts: now });
    const t1 = now + NONCE_KEEP_SEC;
    await send(makeApp({ now: t1 }), await check(cred, t1));
    expect(await get()).not.toBeNull();
    const t2 = now + NONCE_KEEP_SEC + 1;
    await send(makeApp({ now: t2 }), await check(cred, t2));
    expect(await get()).toBeNull();
  });
});

describe("подмена запроса", () => {
  const cases: [string, (s: Awaited<ReturnType<typeof check>>) => Record<string, string>][] = [
    ["тело", () => ({ body: EVENT.replace("}", ',"x":1}') })],
    ["путь", () => ({ path: "/v1/devices/revoke" })],
    ["отметка времени", (s) => ({ ts: String(Number(s.ts) - 1) })],
    ["одноразовое значение", () => ({ nonce: randHex(16) })],
    ["подпись", () => ({ sig: "0".repeat(64) })],
    ["keyId другого устройства", () => ({ keyId: randHex(16) })],
  ];
  for (const [what, patch] of cases) {
    it(`изменено: ${what} → 401, значение не тратится`, async () => {
      const app = makeApp();
      const { cred } = await register(app);
      const s = await check(cred);
      const res = await send(app, s, patch(s));
      expect([res.status, await err(res)]).toEqual([401, "unauthorized"]);
      expect((await send(app, s)).status).toBe(200); // поддельный запрос не «сжёг» настоящий nonce
    });
  }
});

describe("ротация, отзыв, срок действия, компрометация", () => {
  it("ротация: новые данные работают, старые — нет, повторная ротация старыми — 401", async () => {
    const app = makeApp();
    const old = (await register(app)).cred;
    const r = await send(app, await signed(old, "/v1/devices/rotate"));
    expect(r.status).toBe(200);
    const fresh = (await r.json()) as Cred;
    expect(fresh.keyId).not.toBe(old.keyId);
    expect((await send(app, await check(fresh))).status).toBe(200);
    expect((await send(app, await check(old))).status).toBe(401);
    expect((await send(app, await signed(old, "/v1/devices/rotate"))).status).toBe(401);
  });
  it("ротация расходует лимит на адрес (иначе каждая ротация давала бы свежий лимит на токен)", async () => {
    const { cred } = await register(makeApp());
    const res = await send(makeApp({ allowRegister: false }), await signed(cred, "/v1/devices/rotate"));
    expect(res.status).toBe(429);
    expect((await send(makeApp(), await check(cred))).status).toBe(200); // старые данные не тронуты
  });
  it("отзыв: 204, затем данные не работают", async () => {
    const app = makeApp();
    const { cred } = await register(app);
    expect((await send(app, await signed(cred, "/v1/devices/revoke"))).status).toBe(204);
    expect(await row(await tokenHash(KEY_A, cred.keyId))).toBeNull();
    expect((await send(app, await check(cred))).status).toBe(401);
  });
  it("истёкшие данные → 401; истёкшие строки удаляются при регистрации", async () => {
    const now = 1_820_000_000;
    const { cred } = await register(makeApp({ now }));
    const late = now + TOKEN_TTL_SEC;
    expect((await send(makeApp({ now: late }), await check(cred, late))).status).toBe(401);
    await register(makeApp({ now: late }));
    expect(await row(await tokenHash(KEY_A, cred.keyId))).toBeNull();
  });
  it("украденные данные: после ротации владельцем вор получает 401", async () => {
    const app = makeApp();
    const stolen = (await register(app)).cred;
    await send(app, await signed(stolen, "/v1/devices/rotate"));
    expect((await send(app, await check(stolen))).status).toBe(401);
  });
  it("утечка базы: по хешу из D1 запрос не подписать", async () => {
    const app = makeApp();
    const { cred } = await register(app);
    const leaked = await tokenHash(KEY_A, cred.keyId);
    expect((await send(app, await check({ keyId: cred.keyId, secret: leaked }))).status).toBe(401);
  });
  it("перехват запроса: заголовки не дают подписать новый запрос, а сам запрос не повторить и не перенести", async () => {
    const app = makeApp();
    const { cred } = await register(app);
    const captured = await check(cred);
    expect((await send(app, captured)).status).toBe(200);
    for (const guess of [captured.keyId, captured.sig, captured.nonce]) {
      expect((await send(app, await check({ keyId: captured.keyId, secret: guess }))).status).toBe(401);
    }
    expect((await send(app, captured)).status).toBe(401);
    expect((await send(app, captured, { path: "/v1/devices/rotate", body: "" })).status).toBe(401);
  });
});

describe("восстановление D1 на прошлый момент (ADR 0004, «Порядок после восстановления»)", () => {
  it("без смены ключа восстановление воскрешает отозванное; со сменой TOKEN_HASH_KEY отозвано всё, устройство регистрируется заново", async () => {
    const appA = makeApp({ key: KEY_A });
    const { cred } = await register(appA);
    const snapshot = await row(await tokenHash(KEY_A, cred.keyId)); // состояние базы «на прошлый момент»
    const captured = await check(cred);
    expect((await send(appA, captured)).status).toBe(200);
    expect((await send(appA, await signed(cred, "/v1/devices/revoke"))).status).toBe(204);

    // Восстановление: строка вернулась, использованные одноразовые значения пропали.
    await env.DB.prepare("INSERT INTO device_tokens (token_hash, expires_at) VALUES (?, ?)").bind(snapshot!.token_hash, snapshot!.expires_at).run();
    await env.DB.prepare("DELETE FROM request_nonces WHERE nonce = ?").bind(captured.nonce).run();
    expect((await send(appA, await check(cred))).status).toBe(200); // опасность: отозванное снова действует
    expect((await send(appA, captured)).status).toBe(200); // и повтор старого запроса проходит

    // Порядок: новый TOKEN_HASH_KEY → ни один старый хеш не совпадает, старые секреты недействительны.
    const appB = makeApp({ key: KEY_B });
    expect((await send(appB, await check(cred))).status).toBe(401);
    expect((await send(appB, await signed(cred, "/v1/devices/rotate"))).status).toBe(401);
    const fresh = (await register(appB)).cred;
    expect((await send(appB, await check(fresh))).status).toBe(200);
  });

  it("порядок ADR: сначала новый ключ, потом восстановление — отозванное не действует ни минуты", async () => {
    const appA = makeApp({ key: KEY_A });
    const { cred } = await register(appA);
    const snapshot = await row(await tokenHash(KEY_A, cred.keyId));
    expect((await send(appA, await signed(cred, "/v1/devices/revoke"))).status).toBe(204);

    const appB = makeApp({ key: KEY_B }); // шаг 1: новый TOKEN_HASH_KEY
    const between = (await register(appB)).cred; // устройство успело зарегистрироваться до восстановления
    const betweenHash = await tokenHash(KEY_B, between.keyId);
    // шаг 2: восстановление — вернулась старая строка, пропала строка, выданная после момента восстановления
    await env.DB.prepare("INSERT INTO device_tokens (token_hash, expires_at) VALUES (?, ?)").bind(snapshot!.token_hash, snapshot!.expires_at).run();
    await env.DB.prepare("DELETE FROM device_tokens WHERE token_hash = ?").bind(betweenHash).run();
    expect((await send(appB, await check(cred))).status).toBe(401);
    expect((await send(appB, await check(between))).status).toBe(401);
    const again = (await register(appB)).cred; // шаг 3: служба регистрируется заново
    expect((await send(appB, await check(again))).status).toBe(200);
  });
});

describe("настоящий Worker: привязки лимитов и секрета", () => {
  it("регистрация через Worker и 429 после лимита на адрес", async () => {
    const req = () => exports.default.fetch(new Request("https://x.test/v1/devices/register", { method: "POST", headers: { ...VERSION, "cf-connecting-ip": "198.51.100.23" } }));
    expect((await req()).status).toBe(201);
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
