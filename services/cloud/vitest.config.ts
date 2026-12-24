import { defineConfig } from "vitest/config";
import { cloudflareTest, readD1Migrations } from "@cloudflare/vitest-plugin";

export default defineConfig(async () => {
  const migrations = await readD1Migrations("migrations");
  return {
    plugins: [
      cloudflareTest({
        wrangler: { configPath: "./wrangler.jsonc" },
        // Значения только для тестов, не секреты (STATUS_SIGNING_KEY — тестовый ключ RFC 8032): настоящие TOKEN_HASH_KEY и
        // STATUS_SIGNING_KEY задаёт владелец секретами Workers.
        miniflare: { bindings: { TEST_MIGRATIONS: migrations, TOKEN_HASH_KEY: "test-only-not-a-secret-0123456789abcdef", STATUS_SIGNING_KEY: "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60" } },
      }),
    ],
    server: { fs: { allow: [".", "../../packages/shared-types"] } },
  };
});
