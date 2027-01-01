declare namespace Cloudflare {
  interface GlobalProps { mainModule: typeof import("../src/platform/index") }
  interface Env {
    DB: D1Database;
    MAX_BODY_BYTES: string;
    MIN_AGENT_VERSION: string;
    TOKEN_HASH_KEY: string;
    STATUS_SIGNING_KEY?: string;
    REG_LIMITER: RateLimit;
    TOKEN_LIMITER: RateLimit;
    REPORT_LIMITER: RateLimit;
    REPORT_ADDR_LIMITER: RateLimit;
    REPORT_TOTAL_LIMITER: RateLimit;
    TEST_MIGRATIONS: import("@cloudflare/vitest-plugin").D1Migration[];
  }
}
