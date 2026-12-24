import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";
import pkg from "./package.json" with { type: "json" };

// Только локальная сборка: во фронтенде нет удалённых источников (CSP в src-tauri/tauri.conf.json).
export default defineConfig({
  plugins: [react()],
  define: { __APP_VERSION__: JSON.stringify(pkg.version) },
  clearScreen: false,
  // Экран «Приватность» строится по каталогу данных (docs/data-inventory.json) — только этот файл вне каталога.
  server: { port: 1420, strictPort: true, fs: { allow: [".", "../../docs/data-inventory.json"] } },
  build: { target: "es2022" },
});
