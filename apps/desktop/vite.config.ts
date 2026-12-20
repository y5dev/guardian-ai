import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

// Только локальная сборка: во фронтенде нет удалённых источников (CSP в src-tauri/tauri.conf.json).
export default defineConfig({
  plugins: [react()],
  clearScreen: false,
  server: { port: 1420, strictPort: true },
  build: { target: "es2022" },
});
