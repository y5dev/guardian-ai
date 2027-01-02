# Пакет для внешнего аудитора

Что проверять в Guardian AI, из чего он состоит и какие входы у него есть. Описан код ветки `develop` на 2027-01-02.
Продукт ещё не выпущен. Угрозы, меры и остаточный риск — в [модели угроз](THREAT_MODEL.md), чем проверена каждая угроза — в
[таблице тестов](SECURITY_TESTS.md), состав данных — в [каталоге данных](DATA_INVENTORY.md). Здесь они не повторяются.

Нашли уязвимость — сообщите закрыто, по [политике безопасности](../SECURITY.md), а не через issue или PR.

Формат: после ссылки на файл через двоеточие названы тесты из него. Документ проверяет
[audit.test.mjs](../packages/shared-types/test/audit.test.mjs): файлы и тесты существуют, команды IPC и маршруты облака
названы все.

## Компоненты и исполняемые файлы

| Компонент | Учётная запись и права | Что делает | Код |
|---|---|---|---|
| `guardian-agent.exe service` — служба `GuardianAI` | `NT AUTHORITY\LocalService`, токен write-restricted, единственное право — `SeChangeNotifyPrivilege` | Читает состояние Windows, строит отчёт, обслуживает IPC; с согласия пользователя загружает данные об уязвимостях. Систему не меняет | [main.rs](../agent/src/main.rs), [service.rs](../agent/src/service.rs), [threat_data.rs](../agent/src/threat_data.rs) |
| `guardian-agent.exe parse-threat-data` — процесс разбора | AppContainer без возможностей, низкая целостность, задание с пределами; запускает служба | Разбирает один скачанный файл: stdin → stdout. Ни сети, ни файлов службы | [threat_sandbox.rs](../agent/src/threat_sandbox.rs), [threat_parse.rs](../agent/src/threat_parse.rs) |
| `guardian-agent.exe update` — короткий запуск | Администратор, через окно UAC; манифест exe — `asInvoker` | Проверяет выпуск из каталога `updates` и запускает `msiexec`. Сейчас отвергает любой выпуск | [update.rs](../agent/src/update.rs), [update_manifest.rs](../agent/src/update_manifest.rs) |
| `guardian-fix.exe` — помощник | Администратор, через окно UAC; манифест `requireAdministrator` | Одно действие за запуск: включить брандмауэр, удалить историю, дать или отозвать согласие на загрузку данных об уязвимостях | [guardian-fix.rs](../agent/src/bin/guardian-fix.rs), [actions.rs](../agent/src/actions.rs) |
| `guardian-desktop.exe` — приложение (Tauri, WebView2) | Вошедший пользователь; повышения не просит (манифест `asInvoker`), с повышенными правами не работает — [elevation.rs](../packages/ipc/src/elevation.rs) | Показывает отчёт, шлёт уведомления, запускает помощника | [lib.rs](../apps/desktop/src-tauri/src/lib.rs) |
| `guardian` — консольный прототип, в MSI не входит | Пользователь; с повышенным токеном отказывается работать | Разовая диагностика, JSON в профиль пользователя | [main.rs](../apps/cli/src/main.rs): `elevated_token_is_refused_with_own_code` |
| MSI и скрипты службы | Установка — администратор; скрипты MSI запускает от SYSTEM | Раскладывают файлы, настраивают службу и права | [Package.wxs](../installer/Package.wxs), [install-service.ps1](../agent/scripts/install-service.ps1), [uninstall-service.ps1](../agent/scripts/uninstall-service.ps1) |
| Облако (Cloudflare Worker, D1) | Среда Workers; не развёрнуто, служба к нему не обращается | Учётные данные устройств, статус доступа, проверка событий, ИИ-отчёт | [app.ts](../services/cloud/src/core/app.ts), [index.ts](../services/cloud/src/platform/index.ts) |

Чем подтверждены права:

- Служба: учётная запись, `ImagePath`, sidtype, права, DACL службы и её раздела реестра —
  [service_lifecycle.rs](../agent/tests/service_lifecycle.rs): `install_start_stop_uninstall`, `service_dacl_gives_users_only_read`,
  `service_key_check_rejects_foreign_writers`.
- Права администратора просит только помощник — [fix_helper.rs](../agent/tests/fix_helper.rs): `only_the_helper_requires_administrator`.
- Библиотеки по имени служба, `update` и помощник берут только из System32 —
  [build.rs](../agent/build.rs), [update_exe.rs](../agent/tests/update_exe.rs): `exe_loads_dependencies_only_from_system32_and_has_embedded_manifest`.

## Границы доверия

Схема и описание границ Г1–Г7 — в разделе «Диаграмма границ доверия» [модели угроз](THREAT_MODEL.md), технологии — в
[архитектуре](ARCHITECTURE.md). Где граница проходит в коде:

| Граница | Где в коде |
|---|---|
| Г1. Пользователь и окно | [isolation/index.js](../apps/desktop/isolation/index.js), [capabilities/default.json](../apps/desktop/src-tauri/capabilities/default.json), запуск помощника через UAC — [fix.rs](../packages/ipc/src/fix.rs) |
| Г2. Десктоп и служба | [pipe.rs](../packages/ipc/src/pipe.rs) (канал, проверка сторон), [lib.rs](../packages/ipc/src/lib.rs) (протокол) |
| Г3. Windows и служба | Сборщики — раздел «Что читают служба и помощники»; обезличивание — [anonymize.rs](../agent/src/anonymize.rs) |
| Г4. Служба и облако | [cloud_client.rs](../agent/src/cloud_client.rs), [winhttp.rs](../agent/src/winhttp.rs), [auth.ts](../services/cloud/src/core/auth.ts) |
| Г5. Ответ модели | [report.ts](../services/cloud/src/core/report.ts), показ — [ai.tsx](../apps/desktop/src/ai.tsx) |
| Г6. Обновления и данные об уязвимостях | [update_manifest.rs](../agent/src/update_manifest.rs), [update_download.rs](../agent/src/update_download.rs), [update.rs](../agent/src/update.rs), [threat_data.rs](../agent/src/threat_data.rs) |
| Г7. Разработка и поставка | [ci.yml](../.github/workflows/ci.yml), [check-harness.mjs](../tools/check-harness.mjs), [DEPENDENCIES](DEPENDENCIES.md) |

## Входы

### Команды IPC

Канал `\\.\pipe\GuardianAI.ipc.v1`, одно соединение — одна команда. Перечень закрыт
[схемой](../packages/shared-types/schema/guardian.schema.json) (`IpcCommand`), описание протокола —
[packages/ipc](../packages/ipc/README.md).

| Команда | Параметр | Что делает служба |
|---|---|---|
| `service_status` | — | Отвечает, что работает |
| `latest_report` | — | Отдаёт последний отчёт и состояние проверки; данные пользователя — только его учётной записи |
| `rescan` | — | Запускает проверку: одна за раз, не раньше 60 с после прошлой |
| `cancel_scan` | — | Просит остановить идущую проверку |
| `action_log` | — | Отдаёт до 20 последних записей журнала действий; это данные компьютера, учётной записи в них нет |
| `history` | — | Отдаёт историю находок по сохранённым отчётам службы; находки пользователя — только его учётной записи |
| `export_history` | `offset`, целое 0–5000 | Отдаёт страницу сохранённых отчётов службы; данные пользователя в них — только его учётной записи |
| `forget_device` | — | Удаляет файл учётных данных облака; сети нет |
| `threat_data` | — | Отвечает, дано ли согласие на загрузку данных об уязвимостях; изменить его через IPC нельзя |
| `update_status` | — | Отвечает, разрешена ли проверка обновлений и что служба о них знает, без файлов и адресов; изменить согласие через IPC нельзя |
| `notifications` | — | Отвечает, какие уведомления выключены у учётной записи подключения и с какого времени |
| `set_notifications` | `notifications`: категория из перечня или `all` и «включить или выключить» | Единственная команда, меняющая настройку службы: сначала запись в `notifications.log`, затем настройка этой учётной записи. Не больше 5 выключений в час |

- Канал открыт SYSTEM и пользователю консольной сессии, экземпляр один, клиент проверяется до первого сообщения —
  [pipe.rs](../packages/ipc/src/pipe.rs): `sddl_has_only_system_and_user`, `second_server_instance_is_refused`,
  `server_checks_session_and_installed_path`, `server_checks_user_from_client_token`.
- Запрос — до 4 КБ, ответ с отчётом — до 8 МиБ, на чтение и запись по 3 с —
  [pipe.rs](../packages/ipc/src/pipe.rs): `garbage_oversize_and_silence_do_not_stop_server`.
- Одноразовый токен и снимок; команд, меняющих систему, нет — [lib.rs](../packages/ipc/src/lib.rs):
  `replay_from_another_connection_is_rejected`, `stale_or_foreign_snapshot_is_rejected`, `service_executes_no_actions_over_ipc`,
  `offset_is_accepted_only_with_export_history`.
- Данные компьютера видят все проверенные клиенты, данные пользователя — только их учётная запись; её SID служба берёт из
  токена клиента, в запросе такого поля нет. О скрытом говорит только пометка `other_account_data` —
  [user_data.rs](../agent/tests/user_data.rs): `user_data_goes_only_to_its_account_in_every_command`,
  `sid_or_name_in_the_request_is_rejected`, `report_without_owner_gives_machine_data_only`,
  `notifications_belong_to_the_connected_account`.
- Уведомления: запись в журнал — до изменения, не записалась — не изменено; команды, которая удаляет или правит журнал, нет —
  [notifications.rs](../agent/src/notifications.rs): `nothing_changes_when_the_record_is_not_written`, `record_comes_before_the_change`;
  [lib.rs](../packages/ipc/src/lib.rs): `only_set_notifications_changes_them_and_takes_no_account`, `no_command_deletes_or_edits_the_journal`.
- Десктоп проверяет, что сервер канала — процесс службы — [pipe.rs](../packages/ipc/src/pipe.rs): `client_rejects_foreign_server`.

### Команды окна ядру десктопа

`service_status`, `latest_report`, `rescan`, `cancel_scan`, `action_log`, `history`, `forget_device`, `enable_firewall`,
`clear_history`, `export_data`, `threat_data`, `threat_data_on`, `threat_data_off`, `notifications` — без аргументов. `notify_prefs` — с одним: тихие часы, частота и отметки
заданной формы. `notifications_off` и `notifications_on` — ровно с одним: категория из перечня.

- Перечень один в хуке изоляции, `build.rs` и capabilities; остальное отклоняется —
  [isolation.test.ts](../apps/desktop/src/isolation.test.ts): `перечень совпадает с build.rs и capabilities`,
  `неизвестные, внутренние и плагинные команды отклоняются`, `аргументы к команде отклоняются`.
- Выключение уведомлений подтверждает системное окно ядра; без согласия служба не вызывается, аргумента «подтверждено» нет —
  [wiring.rs](../apps/desktop/src-tauri/tests/wiring.rs): `notifications_are_turned_off_only_after_the_core_dialog`;
  [answer.rs](../apps/desktop/src-tauri/tests/answer.rs): `notification_commands_take_a_category_and_nothing_else`, `refusal_never_reaches_the_service`;
  [confirm.rs](../apps/desktop/src-tauri/tests/confirm.rs): `only_ok_turns_notifications_off_and_cancel_is_the_default`.
- CSP, права окна, единственный плагин (уведомления, вызывает его ядро) —
  [config.rs](../apps/desktop/src-tauri/tests/config.rs): `config_is_locked_down`, `no_devtools_and_single_plugin`.
- Внешняя навигация и новые окна закрыты — [wiring.rs](../apps/desktop/src-tauri/tests/wiring.rs):
  `main_window_blocks_navigation_and_new_windows`.

### Аргументы и переменные среды

| Кто | Что принимает |
|---|---|
| `guardian-agent.exe` | `service`; `update` (других аргументов быть не должно); `parse-threat-data kev` или `nvd` — для процесса разбора; иначе печатает версию. В отладочной сборке служба понимает ещё `--dev-any-client` и `--dev-check-threat-parser`, в выпуске этого кода нет |
| `guardian-fix.exe` | Ровно один аргумент: `enable_firewall`, `clear_history`, `threat_data_on`, `threat_data_off`, `update_checks_on` или `update_checks_off`; остальное — код 50 без обращения к системе |
| `guardian` (CLI) | `--out <каталог>`, `--threat-data <каталог>`, `--help`; переменная `LOCALAPPDATA` |
| `install-service.ps1` | `-Exe`, `-Start`, `-KeepData`, `-KeepFiles` |
| `uninstall-service.ps1` | `-PurgeLogs`, `-KeepFiles`, `-OnlyIfInstalled`, `-KeepService` |
| Сборка | `SOURCE_DATE_EPOCH`; `--cfg guardian_lab` — только лабораторная сборка |

- Помощник: [actions.rs](../agent/src/actions.rs): `helper_accepts_one_listed_id_and_nothing_else`, `target_comes_from_a_fresh_read_and_the_rules`.
- Каталоги службы берутся у Windows, а не из переменных среды — [service.rs](../agent/src/service.rs): `program_data_variable_is_ignored`.
- `update` работает только из каталога установки, среду для `msiexec` собирает заново —
  [update.rs](../agent/src/update.rs): `not_from_install_dir_is_refused`, `environment_is_built_from_scratch`.
- Сборка выпуска с отладочным кодом не компилируется — [release_guard.rs](../packages/ipc/tests/release_guard.rs):
  `release_with_debug_code_fails_to_build`.

### Что читают служба и помощники

Строки из этих источников — недоверенный ввод. Все чтения — без изменения системы.

| Источник | Что именно | Код |
|---|---|---|
| WMI | `ROOT\Microsoft\Windows\Defender`, `ROOT\SecurityCenter2`, `ROOT\StandardCimv2` | [defender.rs](../agent/src/defender.rs), [security_center.rs](../agent/src/security_center.rs), [firewall.rs](../agent/src/firewall.rs) |
| Реестр HKLM: обновления Windows | Политики и настройки `WindowsUpdate`, `Component Based Servicing`, разделы служб обновления, `Tcpip\Parameters`, правила брандмауэра | [windows_update.rs](../agent/src/windows_update.rs) |
| Реестр HKLM: SmartScreen | Политика `EnableSmartScreen`, параметр компьютера `Explorer\SmartScreenEnabled`, политика Edge `SmartScreenEnabled` | [smartscreen.rs](../agent/src/smartscreen.rs) |
| Служба лицензирования Windows | Только на Windows 10 22H2: активированы ли три лицензии расширенных обновлений (ESU); ключ продукта не читается | [windows_update.rs](../agent/src/windows_update.rs) |
| Реестр HKLM: программы и автозагрузка | `...\CurrentVersion\Uninstall`, `Run`, `RunOnce` (64 и 32 бита) | [programs.rs](../agent/src/programs.rs), [autostart.rs](../agent/src/autostart.rs) |
| Реестр: учётные записи | HKLM `ProfileList`; `User Shell Folders` и список загруженных кустов в `HKEY_USERS` | [identity.rs](../agent/src/identity.rs), [pipe.rs](../packages/ipc/src/pipe.rs) |
| Файлы Windows | Общая папка «Автозагрузка» (имена), `System32\Tasks` (XML задач) | [autostart.rs](../agent/src/autostart.rs) |
| Исполняемые файлы | SHA-256 и подпись; только локальные диски, с пределом размера и времени | [signature.rs](../agent/src/signature.rs) |
| Процессы, службы, соединения | Снимок процессов и пути к exe, перечень служб, таблицы TCP и UDP | [process.rs](../agent/src/process.rs), [security_center.rs](../agent/src/security_center.rs), [network.rs](../agent/src/network.rs) |
| Сети | Отпечаток подключённых сетей (Network List Manager) | [network_watch.rs](../agent/src/network_watch.rs) |
| Свои файлы службы | Отчёты, `baseline.json`, `notifications.json`, `actions.log`, `notifications.log`, учётные данные облака (только при включённом облаке) | [report_store.rs](../agent/src/report_store.rs), [baseline.rs](../agent/src/baseline.rs), [journal.rs](../agent/src/journal.rs), [notifications.rs](../agent/src/notifications.rs), [cloud_auth.rs](../agent/src/cloud_auth.rs) |
| Данные об уязвимостях | Ответы `www.cisa.gov` и `nvd.nist.gov` (gzip, JSON, `.meta`); в `threats` — согласие, индекс и наборы | [threat_data.rs](../agent/src/threat_data.rs): `bad_file_is_dropped_and_previous_set_stays`, `damaged_store_gives_no_source` |
| Обновления (служба) | Ответы сервера выпусков (адрес — заглушка): `release-v1.json`, подписи, MSI; в `updates` — согласие, `state.json` и скачанное | [update_download.rs](../agent/src/update_download.rs) |
| Вход `update` | `release-v1.json`, подписи `.minisig` и MSI из `updates`; запись в HKLM | [update.rs](../agent/src/update.rs): `links_in_updates_are_refused`, `package_copy_is_bound_to_manifest_hash` |
| Помощник | Профили брандмауэра, `ROOT\SecurityCenter2`, `actions.log`; при удалении истории — каталог отчётов | [actions.rs](../agent/src/actions.rs): `clear_history_fails_when_reports_or_data_dir_is_a_link` |
| CLI | Те же источники, что у службы, но под пользователем; файлы CISA KEV и NVD из `--threat-data` | [main.rs](../apps/cli/src/main.rs) |

- Враждебные имена не меняют итог и не попадают в находки — [hostile_input.rs](../packages/rules-engine/tests/hostile_input.rs):
  `hostile_strings_do_not_change_status_score_or_findings`, `hostile_strings_never_reach_findings`.
- Входящие вызовы COM разрешены только SYSTEM — [com.rs](../agent/src/com.rs): `init_once_and_first`.
- Сбой чтения даёт «не проверено», а не «в порядке» — [scan_service.rs](../agent/tests/scan_service.rs):
  `collector_errors_never_give_checked`.
- Новый сборщик без записи в каталоге данных не проходит проверку —
  [check-data-inventory.test.mjs](../tools/check-data-inventory.test.mjs): `collectors: system read APIs anywhere need a marker`.

### Маршруты облака

Тело — до 64 КиБ. Маршруты `/v1/*` требуют версию агента; все, кроме регистрации, — ещё и подпись запроса секретом
устройства ([ADR 0004](adr/0004-device-auth.md)).

| Маршрут | Назначение | Сейчас |
|---|---|---|
| `GET /healthz` | Проверка, что Worker отвечает | Без данных |
| `POST /v1/devices/register` | Выдать учётные данные; лимит на адрес | В службе есть клиент, выключен |
| `POST /v1/devices/rotate` | Заменить учётные данные | То же |
| `POST /v1/devices/revoke` | Отозвать учётные данные | Клиент есть, служба его не вызывает |
| `POST /v1/access` | Подписанный статус доступа | Служба не запрашивает; ключей нет |
| `POST /v1/events/batch` | Проверить события по схеме; не хранит | Служба не отправляет |
| `POST /v1/report` | Объяснение находок моделью | 503: поставщик модели не подключён |

- Без подписи, с чужим ключом, повтором или изменённым запросом — 401 — [auth.test.ts](../services/cloud/test/auth.test.ts):
  `без учётных данных, с выдуманным keyId, с неверным форматом → 401`, `тот же запрос второй раз → 401 replay`.
- События не остаются ни в базе, ни в журнале, ни в ответе — [events.test.ts](../services/cloud/test/events.test.ts):
  `после пакета в D1, журнале и ответе нет данных события; ответ не кешируется`.
- Модели уходят только перечисленные поля, её ответ проверяется целиком —
  [report.test.ts](../services/cloud/test/report.test.ts): `в данных модели — только поля ModelFinding`,
  `${what} → 502 model_rejected, текст модели не возвращается`.
- В журнале приложения нет тела, путей, токена и адреса — [app.test.ts](../services/cloud/test/app.test.ts):
  `строка журнала — только разрешённые поля`, `ошибка 500 не раскрывает причину`.

### Сетевые адреса

| Кто | Куда | Когда |
|---|---|---|
| Служба | `https://cloud.guardian.invalid` — заглушка в зоне, которой не существует | Никогда: облако выключено константой `CONFIG` в [cloud_client.rs](../agent/src/cloud_client.rs) |
| Служба | `https://www.cisa.gov` и `https://nvd.nist.gov`: `GET` адресов из кода, без параметров, cookies и своих заголовков | Только с согласия пользователя (по умолчанию его нет), раз в сутки, после сбоя — повтор через час и реже; годовые файлы — когда изменились |
| Служба | `https://updates.guardian.invalid` — заглушка: `GET` постоянных имён, без версии, параметров и cookies | Никогда: ключей выпуска в сборке нет. С ключами — только с согласия пользователя (по умолчанию его нет), раз в сутки |
| `guardian-agent.exe update` | Списки отзыва по адресам из сертификата MSI | Только после проверки подписи манифеста; сейчас до этого шага не доходит — ключей нет |
| Помощник, CLI, код десктопа | — | Сетевых запросов нет |

- Выключенное облако не создаёт ни одного запроса — [cloud_client.rs](../agent/src/cloud_client.rs):
  `config_is_off_by_default_with_placeholder_address`, `disabled_cloud_makes_no_requests`, `endpoint_accepts_only_https_host`.
- Загрузка данных об уязвимостях: без согласия и после отзыва запросов нет, адреса фиксированы — [threat_data.rs](../agent/src/threat_data.rs):
  `no_consent_or_withdrawn_consent_means_no_requests_and_no_data`, `full_update_asks_only_fixed_addresses_and_gives_matches`.
  Процесс разбора без сети и прав — [threat_sandbox.rs](../agent/tests/threat_sandbox.rs): `container_has_no_network_and_no_rights`.
  Вход на прокси выключен — [winhttp.rs](../agent/src/winhttp.rs): `proxy_asking_for_login_means_no_connection_and_no_credentials`.
- Клиент (общий для облака и этой загрузки): системная проверка сертификата, без перенаправлений, с пределом ответа —
  [winhttp.rs](../agent/src/winhttp.rs): `untrusted_expired_or_wrong_name_certificate_is_rejected`, `redirect_is_not_followed`,
  `large_response_is_cut_off`. Прокси — системный. Ключ сервера не закреплён ([ADR 0004](adr/0004-device-auth.md)).
- Проверка подписи файлов службой берёт данные об отзыве только из кэша Windows — [trust_ffi.rs](../agent/src/trust_ffi.rs).
- Сборка выпуска (фича `tauri/custom-protocol`, её включает [build.ps1](../installer/build.ps1)) грузит только упакованный
  `frontendDist`; обработчик навигации в выпуске разрешает только `tauri.localhost` и внутреннюю схему `tauri:` —
  [nav.rs](../apps/desktop/src-tauri/tests/nav.rs): `navigation_is_local_only`.
- Собственные запросы среды WebView2 и Windows этот репозиторий не задаёт и не проверяет.

## Что лежит на диске

| Место | Содержимое | Права |
|---|---|---|
| `%ProgramFiles%\GuardianAI` | Exe и скрипты | SYSTEM и администраторы — полный доступ; LocalService и пользователи — чтение и запуск |
| `%ProgramFiles%\GuardianAI\staging` | Копия MSI, `update.log`, журнал `msiexec` | Только SYSTEM и администраторы |
| `%ProgramData%\GuardianAI\logs` | `agent.log`, `actions.log`, `notifications.log` (выключение и включение уведомлений, без учётной записи), их `.old` | Права каталога данных — ниже |
| `%ProgramData%\GuardianAI\reports` | `report-<uuid>.json` до 90 дней (рядом с отчётом — SID учётной записи, в сеансе которой шла проверка), `baseline.json`, `notifications.json` (SID учётной записи — что у неё выключено и с какого времени) | То же |
| `%ProgramData%\GuardianAI\updates` | Входящие обновления; сейчас пусто | То же |
| `%ProgramData%\GuardianAI\threats` | Согласие, `index.json`, наборы CISA KEV и NVD; без согласия набор не загружается; после отзыва согласия данные удаляются в течение минуты, если служба работает ([DI-026](DATA_INVENTORY.md)) | То же |
| `%ProgramData%\GuardianAI\cloud-device.bin`, `access-status.bin` | Секрет устройства и статус доступа; сейчас не создаются | То же, плюс шифрование DPAPI |
| `HKLM\SOFTWARE\GuardianAI\Update` | Номер принятого манифеста; сейчас не создаётся | Ключ и его родитель — только SYSTEM и администраторы |
| `HKLM\...\EventLog\Application\GuardianAI` | Источник событий: служба пишет туда, если нет каталога журналов | Записи журнала Application видят все пользователи, поэтому текст — фиксированный |
| `%LOCALAPPDATA%\dev.y5.guardian-ai` | `notify.json` (тихие часы, частота, отметки, состояние показов), данные окна (отметки «это нормально», настройки) | Профиль пользователя; содержимое считается недоверенным |
| `%LOCALAPPDATA%\GuardianAI\cli` | Отчёты CLI | Профиль пользователя |
| Файл, который выбрал пользователь | Выгрузка истории, журнала и настроек | Права выбранной папки |
| D1 (облако, не развёрнуто) | Хеш учётных данных и срок; одноразовое значение и отметка времени | Доступ Worker и владельца аккаунта |

**Права каталога данных:** полный доступ — SYSTEM и администраторы, изменение — SID службы, остальным доступа нет. Их задаёт
только [install-service.ps1](../agent/scripts/install-service.ps1).

- Права каталогов и отказ от ссылок — [install_data_acl.rs](../agent/tests/install_data_acl.rs): `data_dir_acl_follows_no_links`,
  `purge_removes_leftovers_not_link_targets`.
- Журнал, который оказался ссылкой, не пишется — [log.rs](../agent/src/log.rs): `refuses_symlinked_log_and_old`,
  `refuses_hardlinked_log`.
- В журнале службы только фиксированный текст и коды — [service.rs](../agent/src/service.rs): `fatal_logs_only_fixed_text_and_code`.
- DPAPI — машинной области: от чтения другими пользователями файл защищают права каталога, а не шифрование —
  [cloud_auth.rs](../agent/src/cloud_auth.rs): `dpapi_blob_is_machine_scope`, `store_rejects_tampered_file_and_missing_dir`.
- Настройки окна проверяет ядро — [notify.rs](../packages/notify/tests/notify.rs): `prefs_from_the_window_are_strict`.
- В базе облака две таблицы и ничего больше — [store.test.ts](../services/cloud/test/store.test.ts):
  `две таблицы: хеш токена + срок; одноразовое значение + отметка. Больше ничего`.

## Сборка и проверки

Нужны Rust из [rust-toolchain.toml](../rust-toolchain.toml), Node.js 22 и bash; для Windows-части — Windows x64 с MSVC, для
MSI — ещё .NET SDK 8 или новее. Подробно — «Среда сборки» в [TEST_LAB](TEST_LAB.md).

| Что | Команда |
|---|---|
| Все проверки, что идут в CI | `bash init.sh` ([init.sh](../init.sh)) |
| То же с Rust-частью десктопа (Windows) | `GUARDIAN_DESKTOP_RUST=1 bash init.sh` |
| Неподписанный MSI | `pwsh installer/build.ps1 -WithDesktop` ([описание](../installer/README.md)) |
| Установка и удаление на ВМ | Сценарии S3, S5, S12 и S13 в [TEST_LAB](TEST_LAB.md) |

- На Linux Windows-код не собирается и его тесты не идут: для аудита нужен прогон на Windows.
- `GUARDIAN_SERVICE_IT=1` ставит настоящую службу. Тест сам отказывается работать вне одноразового раннера GitHub —
  [service_lifecycle.rs](../agent/tests/service_lifecycle.rs): `service_test_refuses_outside_runner`. Другие правила — в
  [TEST_POLICY](TEST_POLICY.md).
- Служба без подписи в сборке выпуска не принимает ни одного клиента — [pipe.rs](../packages/ipc/src/pipe.rs):
  `unsigned_service_rejects_installed_desktop`. Чтобы проверить связку на ВМ, нужна отладочная служба с `--dev-any-client`
  или подпись тестовым сертификатом.
- Две сборки MSI побайтно не совпадают; причины — в [installer/README](../installer/README.md), «Сборка».

## Не сделано или выключено

| Что | Состояние | Где видно |
|---|---|---|
| Подпись exe и MSI | Нет сертификата (#47). Из-за этого в сборке выпуска десктоп не подключается к службе, а помощник не запускается | [installer/README](../installer/README.md) |
| Обновления | Списки ключей выпуска и издатель пусты, отвергается любой выпуск (#46). Скачивания службой (#229) и вопроса в приложении нет | [update_manifest.rs](../agent/src/update_manifest.rs), [release_pins.rs](../agent/src/release_pins.rs) |
| Облако | Выключено в сборке, не развёрнуто, адрес и базы — заглушки. Согласие и отзыв устройства — #372, #330 | [cloud_client.rs](../agent/src/cloud_client.rs), [wrangler.jsonc](../services/cloud/wrangler.jsonc), [config.test.ts](../services/cloud/test/config.test.ts): `в репо нет идентификатора аккаунта и настоящих баз` |
| Отправка событий и ИИ-отчёт | Служба событий не отправляет и ответа модели не получает; поставщик модели не выбран | [index.ts](../services/cloud/src/platform/index.ts) |
| Статус доступа | Проверка и хранение есть, запроса к облаку нет (#351), ключей нет | [access.rs](../agent/src/access.rs) |
| Данные пользователя из HKCU | Программы и автозагрузку пользователя не читает никто, в отчёте — «не проверено» (#120) | [autostart.rs](../agent/src/autostart.rs), [programs.rs](../agent/src/programs.rs) |
| Меры УГ-13 (доступ к хранилищу) | Реализованы частично (#401) | [THREAT_MODEL](THREAT_MODEL.md) |
| Меры УГ-21 (запуск обновления, права десктопа) | Реализовано (частично: обновление не проверено на ВМ). С повышенными правами окно не работает (PR #405); отказ на настоящем повышенном токене на ВМ тоже не проверен | [THREAT_MODEL](THREAT_MODEL.md), [TEST_LAB](TEST_LAB.md) S2 часть Д и S5 |
| SmartScreen | Проверяются только настройки для всего компьютера; личные настройки и Microsoft Store (#120), а также настройки, заданные через управление устройством (MDM, `PolicyManager`), — нет, поэтому в отчёте всегда «проверено не полностью» | [smartscreen.rs](../agent/src/smartscreen.rs): `without_user_settings_it_is_never_checked` |
| Откат исправления по просьбе пользователя | Нет | [actions.rs](../agent/src/actions.rs) |
| Прогоны на ВМ | Установка MSI (#170), чтение под токеном службы (#95), `update` (S5), подписанная сборка (S12), два пользователя (S13) — результатов нет | [TEST_LAB](TEST_LAB.md) |
| Закрепление действий CI по SHA | Не все (#239) | [ci.yml](../.github/workflows/ci.yml) |
