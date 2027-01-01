// Клиент протокола для тестов — написан отдельно от ядра, чтобы тест ловил расхождение с ADR 0004, а не
// проверял код сам собой. Совпадение с независимым вектором — test/auth.test.ts.
import { env } from "cloudflare:workers";
import { createApp, type Deps } from "../src/core/app";
import { d1Store } from "../src/platform/store";
import type { LogLine, ModelProvider, TokenStore } from "../src/core/types";
import statusVector from "./vectors/access-status.json";

export const KEY_A = "test-only-hash-key-A-0123456789abcdef";
export const KEY_B = "test-only-hash-key-B-0123456789abcdef";
export const VERSION = { "x-guardian-agent-version": "1.2.3" };

const enc = new TextEncoder();
const hex = (b: ArrayBuffer) => [...new Uint8Array(b)].map((x) => x.toString(16).padStart(2, "0")).join("");
export const randHex = (bytes: number) => hex(crypto.getRandomValues(new Uint8Array(bytes)).buffer);

export async function sign(secret: string, method: string, path: string, ts: string, nonce: string, body: string) {
  const key = await crypto.subtle.importKey("raw", enc.encode(secret), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const bodyHash = hex(await crypto.subtle.digest("SHA-256", enc.encode(body)));
  return hex(await crypto.subtle.sign("HMAC", key, enc.encode([method, path, ts, nonce, bodyHash].join("\n"))));
}

export interface Opts {
  grantKeys?: string[];
  key?: string;
  now?: number | (() => number);
  allowRegister?: boolean;
  allowToken?: boolean;
  allowReport?: boolean;
  allowReportAddress?: boolean;
  allowReportTotal?: boolean;
  model?: ModelProvider;
  modelLimits?: Deps["modelLimits"];
  log?: (l: LogLine) => void;
  limiterKeys?: string[];
  minAgentVersion?: string;
  maxBodyBytes?: number;
  store?: TokenStore;
}

/** Ядро с настоящим хранилищем D1 (локальная база тестов) и подставными часами и лимитами. */
export function makeApp(o: Opts = {}) {
  const deps: Deps = {
    config: { maxBodyBytes: o.maxBodyBytes ?? 65536, tokenHashKey: o.key ?? KEY_A, minAgentVersion: o.minAgentVersion ?? "1.0.0", statusKey: statusVector.seed, grantKeys: o.grantKeys ?? [statusVector.grantPublicKey] },
    log: o.log ?? (() => {}),
    store: o.store ?? d1Store(env.DB),
    limit: {
      register: async (k) => (o.limiterKeys?.push(k), o.allowRegister ?? true),
      token: async (k) => (o.limiterKeys?.push(k), o.allowToken ?? true),
      report: async (k) => (o.limiterKeys?.push(k), o.allowReport ?? true),
      reportAddress: async (k) => (o.limiterKeys?.push(k), o.allowReportAddress ?? true),
      reportTotal: async (k) => (o.limiterKeys?.push(k), o.allowReportTotal ?? true),
    },
    model: o.model,
    modelLimits: o.modelLimits,
    now: typeof o.now === "function" ? o.now : () => (o.now as number | undefined) ?? Math.floor(Date.now() / 1000),
  };
  return createApp(deps);
}

type App = ReturnType<typeof makeApp>;
export interface Cred { keyId: string; secret: string }

export async function register(app: App, headers: Record<string, string> = {}) {
  const res = await app.request("/v1/devices/register", { method: "POST", headers: { ...VERSION, ...headers } });
  const body = (await res.json()) as Cred & { expiresAt: number; error?: string };
  return { res, body, cred: { keyId: body.keyId, secret: body.secret } as Cred };
}

export interface Signed { path: string; body: string; ts: string; nonce: string; sig: string; keyId: string }

export async function signed(cred: Cred, path: string, body = "", ts?: number): Promise<Signed> {
  const t = String(ts ?? Math.floor(Date.now() / 1000));
  const nonce = randHex(16);
  return { path, body, ts: t, nonce, sig: await sign(cred.secret, "POST", path, t, nonce, body), keyId: cred.keyId };
}

export function send(app: App, s: Signed, patch: Partial<Signed> = {}, extra: Record<string, string> = {}) {
  const r = { ...s, ...patch };
  return app.request(r.path, {
    method: "POST",
    body: r.body || undefined,
    headers: {
      ...VERSION,
      "content-type": "application/json",
      "x-guardian-key-id": r.keyId,
      "x-guardian-timestamp": r.ts,
      "x-guardian-nonce": r.nonce,
      "x-guardian-signature": r.sig,
      ...extra,
    },
  });
}
