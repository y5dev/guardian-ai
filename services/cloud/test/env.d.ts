declare namespace Cloudflare {
  interface GlobalProps { mainModule: typeof import("../src/platform/index") }
  interface Env {
    DB: D1Database;
    MAX_BODY_BYTES: string;
    TEST_MIGRATIONS: import("@cloudflare/vitest-plugin").D1Migration[];
  }
}
