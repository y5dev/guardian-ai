# shared-types — контракты данных

Единый источник истины — [`schema/guardian.schema.json`](schema/guardian.schema.json) (JSON Schema 2020-12):
`SecurityEvent`, `ScanReport`, `ModelAdvice` и сообщения IPC десктоп ↔ служба `IpcHello`, `IpcRequest`, `IpcResponse`
(протокол — [packages/ipc](../ipc/README.md)). Из неё генерируются типы:

- TypeScript — `src/generated.ts`;
- Rust (serde, `deny_unknown_fields`) — `rust/src/generated.rs`, крейт `guardian-shared-types`.

Менять схему: правка JSON → `node packages/shared-types/gen.mjs` → коммит схемы и сгенерированных файлов. CI (`bash init.sh`)
запускает `gen.mjs --check` и падает, если сгенерированное устарело.

## Правила контракта

- `schema_version` обязателен; неизвестная версия отклоняется. Несовместимое изменение — новое значение версии.
- Неизвестные поля отклоняются на всех уровнях (`additionalProperties: false`).
- `event_id` / `report_id` — UUID для дедупликации.
- Обезличивание перед отправкой в облако: в `Subject.path` нельзя (без учёта регистра) `…\Users\…` и
  `…\Documents and Settings\…` (с диском и без, любой разделитель), UNC и любые повторные разделители, префиксы
  `\??\` и `file:`; только метки (`%USERPROFILE%`, `<COMPUTER>`, `<DOMAIN>`). Нормализацию выполняет служба
  ([`agent/src/anonymize.rs`](../../agent/README.md#обезличивание-путей)); схема лишь не пропускает очевидно
  необезличенный путь.
  **Служба не доверяет входящему `anonymized: true`**: флаг выставляется только её собственным нормализатором, а не
  берётся из чужого документа.
- Управляющие и невидимые/двунаправленные символы (`\p{Cc}`, U+200B–200F, U+202A–202E, U+2066–2069) запрещены в `explanation`,
  `Subject.name`, `Subject.publisher`, `Subject.path`.
- `ModelAdvice` — ответ модели, **недоверенный ввод**: только `explanation` и `action_id` из перечня, без параметров и команд.
  Принадлежность `action_id` перечню и `event_id` наблюдённым событиям проверяет служба.

## Проверка

- `npm test` (ajv, 2020-12): все примеры из `examples/valid` проходят, из `examples/invalid` отклоняются.
- `cargo test -p guardian-shared-types`: те же примеры через `parse_*`. Rust проверяет и структуру (serde), и ограничения
  (длины, диапазоны, шаблоны — ручные проверки без regex, сгенерированные из схемы; `gen.mjs` падает, если у шаблона нет
  ручной проверки). Поля структур приватны: собрать непроверенный объект нельзя (`parse_*`, `new()`, serde).
- Шаблоны в схеме и ручные проверки в `gen.mjs` (`RUST_CHECKS`) нужно менять вместе; расхождение ловят примеры `sem-*`.
