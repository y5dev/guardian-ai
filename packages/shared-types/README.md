# shared-types — контракты данных

Единый источник истины — [`schema/guardian.schema.json`](schema/guardian.schema.json) (JSON Schema 2020-12):
`SecurityEvent`, `ScanReport`, `ModelAdvice`. Из неё генерируются типы:

- TypeScript — `src/generated.ts`;
- Rust (serde, `deny_unknown_fields`) — `rust/src/generated.rs`, крейт `guardian-shared-types`.

Менять схему: правка JSON → `node packages/shared-types/gen.mjs` → коммит схемы и сгенерированных файлов. CI (`bash init.sh`)
запускает `gen.mjs --check` и падает, если сгенерированное устарело.

## Правила контракта

- `schema_version` обязателен; неизвестная версия отклоняется. Несовместимое изменение — новое значение версии.
- Неизвестные поля отклоняются на всех уровнях (`additionalProperties: false`).
- `event_id` / `report_id` — UUID для дедупликации.
- Обезличивание перед отправкой в облако: в `Subject.path` нельзя `C:\Users\<имя>\…` и UNC-пути — только метки
  (`%USERPROFILE%`, `<COMPUTER>`, `<DOMAIN>`); `anonymized: true` ставит тот, кто нормализовал. Саму нормализацию выполняет
  служба (отдельная задача); схема лишь не пропускает очевидно необезличенный путь.
- `ModelAdvice` — ответ модели, **недоверенный ввод**: только `explanation` и `action_id` из перечня, без параметров и команд.
  Принадлежность `action_id` перечню и `event_id` наблюдённым событиям проверяет служба.

## Проверка

`npm test` (ajv, примеры из `examples/valid` и `examples/invalid`) и `cargo test -p guardian-shared-types` (те же примеры).
Serde ловит структуру; длины, шаблоны и диапазоны (примеры `sem-*`) — на границе приёма по той же схеме (JSON Schema).
