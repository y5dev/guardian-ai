import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("migrations");
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        // Значение только для тестов, не секрет: настоящий TOKEN_HASH_KEY задаёт владелец секретом Workers. STATUS_SIGNING_KEY
        // нет намеренно: Worker без него работает, кроме /v1/access (test/access.test.ts).
        miniflare: { bindings: { TEST_MIGRATIONS: migrations, TOKEN_HASH_KEY: "test-only-not-a-secret-0123456789abcdef" } },
      }),
    ],
    server: { fs: { allow: [".", "../../packages/shared-types", "../../docs/data-inventory.json"] } },
  };
});
