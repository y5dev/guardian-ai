#!/usr/bin/env bash
# Единый гейт Guardian AI: локально перед PR и в CI. Код != 0 — сначала чинить базу, новую работу не начинать.
# Когда появится стек приложения, его install/lint/type-check/тесты/сборка добавляются сюда.
set -euo pipefail
cd "$(dirname "$0")"
echo "== repo: $(pwd)"

echo "== тесты хука и гейта фабрики"
node --test ".claude/hooks/*.test.js" "tools/*.test.mjs"

echo "== гейт фабрики"
node tools/check-harness.mjs

echo "== shared-types: типы актуальны, примеры схемы"
node packages/shared-types/gen.mjs --check
(cd packages/shared-types && npm ci --ignore-scripts --no-audit --no-fund --silent && npm test)

echo "== каталог данных: каждый сборщик ссылается на docs/data-inventory.json"
node tools/check-data-inventory.mjs

echo "== агент (Rust): fmt, clippy, тесты"
if command -v cargo >/dev/null 2>&1; then
  cargo fmt --all --check
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo test --workspace --locked
elif [ -n "${CI:-}" ]; then
  echo "ERROR: в CI нет cargo" >&2; exit 1
else
  echo "WARN: cargo не найден — Rust-проверки пропущены локально (в CI обязательны)"
fi

echo "== облако (Hono + Workers + D1): валидаторы, lint, type-check, тесты в рантайме Workers с локальной D1"
(
  cd services/cloud
  npm ci --ignore-scripts --no-audit --no-fund --silent
  npm run lint
  npm run typecheck
  npm test
)

echo "== десктоп (Tauri + React): фронтенд"
(
  cd apps/desktop
  npm ci --ignore-scripts
  npm run lint
  npm run build
  npm test
)

echo "== десктоп: Rust (Tauri — только Windows с MSVC: в CI всегда, локально GUARDIAN_DESKTOP_RUST=1)"
if [ "${OS:-}" = "Windows_NT" ] && { [ -n "${CI:-}" ] || [ "${GUARDIAN_DESKTOP_RUST:-}" = "1" ]; }; then
  (
    cd apps/desktop/src-tauri
    cargo fmt --check
    cargo clippy --locked --all-targets -- -D warnings
    cargo test --locked
  )
else
  echo "WARN: сборка Tauri пропущена (не Windows или не CI) — обязательна в CI в job agent-windows"
fi

echo "== baseline OK"
