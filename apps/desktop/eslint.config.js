import js from "@eslint/js";
import globals from "globals";
import react from "eslint-plugin-react";
import tseslint from "typescript-eslint";

// УГ-18: вставка HTML запрещена линтером (ошибка, ломает CI).
export default tseslint.config(
  { ignores: ["dist", "src-tauri"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    files: ["src/**/*.{ts,tsx}"],
    plugins: { react },
    languageOptions: { globals: globals.browser },
    rules: {
      "react/no-danger": "error",
      "react/no-danger-with-children": "error",
      "no-restricted-properties": [
        "error",
        { property: "innerHTML" },
        { property: "outerHTML" },
        { property: "insertAdjacentHTML" },
        { property: "createContextualFragment" },
        { object: "document", property: "write" },
        { object: "document", property: "writeln" },
      ],
      "no-eval": "error",
      "no-new-func": "error",
    },
  },
  { files: ["isolation/**/*.js"], languageOptions: { globals: globals.browser, sourceType: "script" } },
);
