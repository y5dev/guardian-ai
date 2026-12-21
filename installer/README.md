# installer — установщик Guardian AI v0

Один неподписанный MSI на компьютер (`GuardianAI-<версия>.msi`): служба `GuardianAI` и, если собран, десктоп
`guardian-desktop.exe`. Исходник — [Package.wxs](Package.wxs), сборка — [build.ps1](build.ps1).

## Почему WiX v4 + MSI

- **MSI** — штатный для Windows формат: откат при сбое, корректное обновление (`MajorUpgrade`), удаление из «Приложений»,
  развёртывание политиками. Для службы с правами SYSTEM это важнее мастера с картинками.
- **WiX v4** ставится одной командой `dotnet tool install wix --version 4.0.6` (версия закреплена в `build.ps1`): без
  секретов, без установки в систему, без оговорок о платной поддержке более новых WiX (с v5 нужен OSMF EULA для
  коммерческого использования; 4.0.6 — MS-RL). .NET SDK есть на `windows-latest`.
- **Логики в MSI почти нет**: единственный источник правды — скрипты [agent/scripts/](../agent/scripts)
  (`install-service.ps1`, `uninstall-service.ps1`). Их уже проверяет интеграционный тест
  `agent/tests/service_lifecycle.rs` на настоящей службе. MSI кладёт файлы и вызывает скрипты от SYSTEM, поэтому ACL,
  sidtype и пр. не дублируются ни в WiX, ни в службе.

## Подписи нет

Установщик **не подписан**: у воркеров нет сертификата и не будет. Следствия:

- SmartScreen покажет предупреждение «неизвестный издатель» — для v0 ожидаемо.
- Служба в релизной сборке пускает по IPC только `guardian-desktop.exe`, подписанный тем же сертификатом, что и
  `guardian-agent.exe` (`packages/ipc`). Без подписи служба пишет `ipc: client rejected: service unsigned`, и десктоп к
  ней не подключится. MSI v0 проверяет установку и удаление службы, а не связку с десктопом. Подпись и рабочий IPC в
  релизе — отдельное решение владельца.

## Что делает установка

1. Кладёт `guardian-agent.exe` (и `guardian-desktop.exe`, если собран) и скрипты в `%ProgramFiles%\GuardianAI`.
2. `install-service.ps1` (от SYSTEM): закрывает ACL каталога установки; регистрирует службу под
   `NT AUTHORITY\LocalService` с recovery «только перезапуск»; ставит `sidtype restricted` и **проверяет его через
   `sc qsidtype` — не `RESTRICTED` значит установка прерывается** и откатывается (служба, источник событий, файлы);
   задаёт DACL службы; создаёт `%ProgramData%\GuardianAI\{logs,reports}` сразу с защищённым ACL (SYSTEM и
   администраторы — полный доступ, служба — изменение, остальным доступа нет); регистрирует источник событий
   **`GuardianAI`** в журнале Application; запускает службу.
3. ACL каталогов данных задаёт **только установщик** (как сказано в `agent/src/report_store.rs`): служба каталоги не
   создаёт и ACL не меняет. Если `%ProgramData%\GuardianAI` уже есть (мог создать обычный пользователь), чистая
   установка отказывает.

**Обновление** (MSI с более высокой версией): старая версия удаляется без очистки данных, новая ставится с
`-KeepData` — отчёты и журнал остаются; каталог принимается, только если его владелец SYSTEM/администраторы и это не ссылка.

## Что делает удаление

Удаляет службу, `%ProgramFiles%\GuardianAI`, **источник событий `GuardianAI`**, значения `GuardianAI` в `Run`/`RunOnce`
(машина и загруженные профили; v0 автозапуск не создаёт — очистка на будущее) и **данные службы**
`%ProgramData%\GuardianAI`: только свои файлы (`agent.log*`, `report-<uuid>.json[.tmp]`), затем пустые каталоги; ссылки не
разыменовываются.

### Что остаётся у пользователя

`%LOCALAPPDATA%\GuardianAI\cli` — JSON-отчёты консольного прототипа (`apps/cli`), которые человек запускал сам.
**Установщик их не удаляет** — осознанное решение:

- файлы лежат в профилях пользователей; удалять их из-под SYSTEM значит лезть в чужие каталоги (подмена ссылкой,
  потеря файлов, которые человек сохранил намеренно);
- CLI не входит в MSI и ставится отдельно, значит, деинсталляция не «его»;
- срок 90 дней (решение владельца) CLI соблюдает сам: чистит старые отчёты после каждого запуска. После удаления
  Guardian запускать CLI некому, и файлы останутся до ручного удаления. Это отклонение от «90 дней» на стороне
  пользователя — вынесено владельцу как спорное.

Удалить вручную, от своей учётной записи: `Remove-Item -Recurse "$env:LOCALAPPDATA\GuardianAI"`.

## Сборка

```powershell
pwsh installer\build.ps1 [-Version 0.1.0] [-WithDesktop]   # результат: installer\out\GuardianAI-<версия>.msi
```

Нужны Rust (MSVC) и .NET SDK 8+. Сборка в CI — отдельный job в `.github/workflows`: правки «фабрики» идут отдельным PR и
сливаются после явного «да» владельца.

## Проверка на чистых ВМ (владелец, #95)

Автоматически проверяется то, что покрывает `service_lifecycle.rs` (скрипты на настоящей службе в CI) и сборка MSI.
Установку самого MSI на ВМ делает владелец ([docs/TEST_LAB.md](../docs/TEST_LAB.md)) на строках матрицы L01–L04
(снимок «чистая» → откат после прогона; MSI на ВМ — по правилам TEST_POLICY, не через буфер RDP).

1. `msiexec /i GuardianAI-0.1.0.msi /l*v install.log` от администратора. Ожидание: код 0; `sc qc GuardianAI` — ImagePath в
   кавычках, `NT AUTHORITY\LocalService`; `sc qsidtype GuardianAI` — `RESTRICTED`; служба `RUNNING`.
2. `reg query HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI` — ключ есть.
3. `icacls C:\ProgramData\GuardianAI` — только SYSTEM, Администраторы, `NT SERVICE\GuardianAI`; обычный пользователь не
   может открыть `...\reports`.
4. Откат: создайте `C:\ProgramData\GuardianAI` обычным пользователем и запустите установку — отказ, службы нет, нет
   `%ProgramFiles%\GuardianAI`. Каталог потом удалите вручную.
5. Обновление: `build.ps1 -Version 0.2.0`, положите `report-<uuid>.json` в `...\reports` (от администратора), установите
   поверх — служба `RUNNING`, файл на месте.
6. `msiexec /x GuardianAI-0.2.0.msi /l*v remove.log`: `sc query GuardianAI` — 1060; нет `%ProgramFiles%\GuardianAI`,
   `%ProgramData%\GuardianAI`, ключа источника событий и значений `GuardianAI` в `HKLM\...\Run`.
7. Приложите к #95: `install.log`, `remove.log`, вывод команд, версию и сборку Windows.
