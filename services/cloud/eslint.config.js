import js from "@eslint/js";
import globals from "globals";
import tseslint from "typescript-eslint";

export default tseslint.config(
  { ignores: ["node_modules", ".wrangler", "src/generated"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  { languageOptions: { globals: { ...globals.node, ...globals.worker } } },
  {
    // Ядро переносимо: без API Workers и без слоя platform.
    files: ["src/core/**"],
    rules: {
      "no-restricted-imports": ["error", { patterns: ["cloudflare:*", "**/platform/*", "wrangler", "@cloudflare/*"] }],
      "no-restricted-globals": ["error", "D1Database", "ExecutionContext", "KVNamespace", "R2Bucket", "caches"],
    },
  },
);
