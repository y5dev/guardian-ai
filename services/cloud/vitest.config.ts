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
    // Только против зависания, не проверка скорости (T-0216). На windows-latest тесты с D1 обычно занимают до секунды,
    // но изредка весь раннер замедляется в разы: самый долгий тест тогда шёл 7,7 с и не укладывался в 5 с по умолчанию.
    // 30 с — запас около 4×. Пределы самого продукта (ответ модели, частота) задаются не здесь.
    test: { testTimeout: 30_000, hookTimeout: 30_000 },
  };
});
