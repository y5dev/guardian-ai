Closes #235

## Что и зачем
По ревью PR #196 (T-0033): десктоп запускал `guardian-fix.exe` из своего каталога без проверок. Теперь перед окном UAC
десктоп проверяет помощника (`guardian_ipc::fix::trusted_helper`), иначе — `not_started`, окно UAC не появляется:

- **Путь** — под `%ProgramFiles%`, папка берётся по `SHGetKnownFolderPath(FOLDERID_ProgramFiles)`, не из переменной
  среды. Сравнение по компонентам без учёта регистра, после корня — только обычные имена (без `..`); 8.3, UNC, другой
  диск — отказ.
- **Подпись** — действительная Authenticode тем же сертификатом, что у самого десктопа. Переиспользован
  `pipe::signer` — тот же механизм, которым служба проверяет десктоп; новой проверки подписи нет. Неподписанный
  десктоп не запускает помощника вообще (fail closed, без режима «разрешить неподписанное»).
- Подменить файл между проверкой и запуском нельзя: запись в `%ProgramFiles%` — только администраторам.
- **Процесс выпуска** (ADR 0003, шаг 4): перечислены подписываемые exe — `guardian-agent.exe`, `guardian-desktop.exe`,
  `guardian-fix.exe`. Подписывает только владелец; ключей у агентов и CI нет. Также обновлены `installer/README.md`,
  `docs/THREAT_MODEL.md`, `agent/README.md` и заметка F005 в `feature_list.json`.

## Проверка
- [x] `bash init.sh` — зелёный локально (см. ниже: Rust-шаги — те же команды из PowerShell)
- [x] Затронут Windows-код (`packages/ipc`, используется десктопом) — проверено локально на Windows 10 x64, команда и результат ниже
- [x] Новые тесты падают до изменения (функций `trusted_helper`/`is_under`/`program_files` не было) и проходят после
- [x] `feature_list.json` обновлён (заметка F005; статус не меняется — F005 ещё in_progress)

Тесты (`packages/ipc`, `fix::tests::helper`, только Windows):
- `path_must_be_under_root` — правила пути (регистр, `Program Files (x86)`, `Program FilesX`, `..`, 8.3, другой диск, UNC, относительные).
- `helper_outside_program_files_is_refused` — копия подписанного exe с подписью «десктопа» вне `%ProgramFiles%` — отказ.
- `helper_without_product_signature_is_refused` — без подписи; **подписан тестовым самоподписанным сертификатом**
  (создаётся `New-SelfSignedCertificate` в хранилище пользователя на время подписи и сразу удаляется вместе с ключом);
  десктоп и помощник оба на тестовом сертификате; изменён после подписи; неподписанный десктоп; нет файла — отказ.
- `program_files_is_the_known_folder`.

Локально на Windows (Git Bash на этой машине подставляет свой `link.exe`, поэтому Rust-шаги `init.sh` выполнены теми же
командами из PowerShell, остальное — `init.sh` без cargo в PATH):

```
cargo fmt --all --check; cargo clippy --workspace --all-targets --locked -- -D warnings; cargo test --workspace --locked
  guardian-agent 266 passed (+ интеграционные), guardian-ipc 42 passed (в т. ч. fix::tests::helper — 4 новых), rules-engine, shared-types, cli — 0 failed
cd apps/desktop/src-tauri; cargo fmt --check; cargo clippy --locked --all-targets -- -D warnings; cargo test --locked
  answer 5, config 3, nav 1, notify 3 — 0 failed
bash init.sh (без cargo в PATH: хук, гейт фабрики, shared-types, каталог данных, облако, фронтенд десктопа)
  == baseline OK, exit=0
```

## Безопасность и приватность
- Данные: ничего нового не читается и не сохраняется; читаются только подписи двух exe (десктоп и помощник), без сети (`WTD_CACHE_ONLY_URL_RETRIEVAL`).
- Права и изменения системы: прав не добавляет, только сужает — помощник с окном UAC запускается лишь из `%ProgramFiles%` и с подписью продукта; подтверждение пользователя прежнее (окно UAC).
- [x] Нет файлов и пересказа из `doc/`, нет секретов, ключей и личных данных (тестовый сертификат создаётся и удаляется в тесте, в репо его нет)
- [x] Встроенная защита Windows не отключается и не ослабляется

## Вне scope
- Сама подпись сборок и выбор сертификата — владелец (ADR 0003); пока сборки не подписаны, исправление в установленном продукте отвечает «помощник не запустился».
- Новый текст в UI для отказа проверки — используется прежний `not_started` («Помощник Guardian не запустился (возможно, установка повреждена)»).

🤖 Generated with [Claude Code](https://claude.com/claude-code)
