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

echo "== baseline OK"
