// Единственный слой привязок платформы: D1, переменные окружения, console как приёмник журнала.
import { createApp } from "../core/app.js";
import { D1Store } from "./d1-store.js";
import type { LogLine } from "../core/types.js";

export interface Env { DB: D1Database; MAX_BODY_BYTES: string }

const sink = (line: LogLine) => console.log(JSON.stringify(line));

export default {
  fetch(request: Request, env: Env): Response | Promise<Response> {
    const maxBodyBytes = Number(env.MAX_BODY_BYTES);
    if (!Number.isInteger(maxBodyBytes) || maxBodyBytes <= 0) return new Response("config", { status: 500 });
    return createApp({ store: new D1Store(env.DB), config: { maxBodyBytes }, log: sink }).fetch(request);
  },
} satisfies ExportedHandler<Env>;
