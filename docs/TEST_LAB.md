# Тестовая лаборатория

Изолированные ВМ для проверки Guardian на разных конфигурациях Windows. Правила — в
[политике безопасных тестов](TEST_POLICY.md). Хост — Windows 10/11 Pro/Enterprise с включённым Hyper-V.

## Матрица окружений

Измерения: редакция Windows × поддержка версии × права пользователя × сторонний антивирус; отсутствие интернета, сон и
обновление/восстановление приложения — отдельные сценарии (S8–S10). Полный перебор не нужен — набор ниже покрывает
ветвления логики; «базовая» ВМ — первая строка.

| ID | Windows | Пользователь | Антивирус | Зачем |
|---|---|---|---|---|
| L01 | 11 Pro (актуальная) | администратор | только Defender | базовый сценарий |
| L02 | 11 Pro | обычный (без прав админа) | только Defender | чтение состояния без повышения прав |
| L03 | 10 Enterprise LTSC 2021 (обычная поддержка до 2027-01-12, дальше — LTSC 2019) | администратор | только Defender | поддерживаемая Windows 10, старые API центра безопасности |
| L04 | 11 Home | обычный | только Defender | отличия редакции (нет политик домена и т. п.) |
| L05 | 11 Pro | администратор | сторонний АВ (Defender в пассивном режиме) | защита зарегистрирована не Defender |
| L06 | 11 Pro | администратор | Defender выключен вручную в ВМ, брандмауэр и SmartScreen выключены | сценарии «защита выключена» |
| L07 | 11 Enterprise | обычный, под управлением политик | только Defender | состояние задано политикой |
| L08 | 10 Pro 22H2 (без поддержки с 2025-10-14) | обычный | только Defender | режим диагностики с предупреждением (S11) |

Сторонний АВ для L05 — бесплатная или пробная версия любого крупного вендора; фиксируйте название и версию в
журнале прогона. Новую строку добавляйте, когда в продукте появляется ветвление по новому признаку.

## Среда сборки

Сборка идёт **на хосте** (не в ВМ), в обычном PowerShell, от обычного пользователя. Нужен выход в интернет: Cargo скачивает
зависимости; из лабораторной сети (`GuardianLab`) этого делать нельзя. Здесь собирается только то, что потом попадёт в ISO.
Сборка установщика (MSI) описана отдельно — [installer/README.md](../installer/README.md); для лаборатории она не нужна.

1. **Visual Studio Build Tools 2022** с рабочей нагрузкой «Разработка классических приложений на C++»
   (`Microsoft.VisualStudio.Workload.VCTools`; в ней нужны MSVC v143 x64 и Windows SDK — берутся вместе с «рекомендуемыми»
   компонентами). Целая Visual Studio не нужна:
   ```powershell
   winget install --id Microsoft.VisualStudio.2022.BuildTools --override "--quiet --wait --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended"
   ```
2. **Rust через rustup**: `winget install --id Rustlang.Rustup`, затем новое окно PowerShell. Версию компилятора задаёт
   [rust-toolchain.toml](../rust-toolchain.toml) в корне репозитория (сейчас `1.100.1` + `rustfmt`, `clippy`): `rustup`
   сам доустановит её при первой команде `cargo` в каталоге репозитория. Проверка: `rustc -V` в корне репозитория
   выводит версию из файла.
3. **Сборка службы** (из корня репозитория; **в PowerShell, не в Git Bash**: `link` из Git Bash перекрывает компоновщик MSVC):
   ```powershell
   cargo build --release --locked -p guardian-agent
   ```
   Результат — `target\release\guardian-agent.exe`. `--locked` обязателен: сборка должна идти ровно по `Cargo.lock`.
4. **Windows ADK** (нужен только для ISO, см. ниже): достаточно компонента «Deployment Tools» —
   `winget install --id Microsoft.WindowsADK --override "/quiet /features OptionId.DeploymentTools"` (если
   `--override` не сработал — установщик с GUI и один отмеченный компонент «Deployment Tools»).

### VC++ Redistributable не нужен

`guardian-agent.exe` собирается со **статической CRT**: [.cargo/config.toml](../.cargo/config.toml) включает
`target-feature=+crt-static` для `x86_64-pc-windows-msvc`. Поэтому на чистой Windows не требуется ни VC++ Redistributable,
ни `VCRUNTIME140.dll`; в лабораторную ВМ его ставить **не надо** (иначе прогон не докажет отсутствие зависимости).
Проверки:

- Автоматически: тест `agent/tests/static_crt.rs` читает собранный exe и падает, если в нём есть импорт `VCRUNTIME*`,
  `MSVCP*`, `api-ms-win-crt-*` или `ucrtbase`. Он входит в `cargo test --workspace` (CI, job `agent-windows`);
  отдельно: `cargo test --locked -p guardian-agent --test static_crt`.
- Вручную, в «Developer PowerShell for VS 2022»: `dumpbin /dependents target\release\guardian-agent.exe` — в списке только
  системные DLL Windows (`KERNEL32.dll`, `ADVAPI32.dll` и т. п.), без `VCRUNTIME140*.dll`, `MSVCP140*.dll`,
  `api-ms-win-crt-*.dll`.
- В ВМ: шаг 2 сценария S1 запускает службу на образе без VC++ Redistributable.

Цена статической CRT: исправления CRT и UCRT больше не приходят в exe через Windows Update — они внутри файла. Правило:
релиз собирается актуальным MSVC (свежие Build Tools), а при исправлении уязвимости в CRT выпускается новая сборка.

Побочный эффект: `.cargo/config.toml` действует на весь репозиторий, поэтому десктоп (`apps/desktop/src-tauri`) тоже
собирается со статической CRT. Сборка и тесты десктопа в CI проходят; **запуск релизного окна со статической CRT не
проверялся** — проверить до первого релиза десктопа.

### ISO для ВМ

[tools/make-lab-iso.ps1](../tools/make-lab-iso.ps1) *(появится с PR #160 — скрипт лежит в `tools/` и ждёт «да» владельца; до
слияния шаг выполняют вручную командой `oscdimg -u2 -lGUARDIAN_LAB <каталог> <iso>` над каталогом с тремя файлами ниже)*
собирает ISO только из локальных файлов, без сети и без прав администратора:

```powershell
powershell -ExecutionPolicy Bypass -File tools\make-lab-iso.ps1 [-Exe <путь\к\guardian-agent.exe>] [-Out <каталог>] [-Label GUARDIAN_LAB] [-Oscdimg <путь\к\oscdimg.exe>] [-Force]
```

- В ISO: `guardian-agent.exe`, `install-service.ps1`, `uninstall-service.ps1` (корень диска). По умолчанию exe берётся из
  `target\release`, результат — `target\lab-iso\guardian-lab.iso` (каталог `target` в `.gitignore`).
- `oscdimg` ищется в установленном ADK (реестр, затем `PATH`); если ADK нет, скрипт останавливается с понятной ошибкой.
- **Метка тома** по умолчанию `GUARDIAN_LAB` — по ней гость находит DVD (буква диска в ВМ может быть любой).
- Рядом с ISO создаётся `guardian-lab.iso.sha256` — SHA-256 каждого файла внутри и самого ISO, плюс HEAD репозитория на момент сборки (с пометкой о незакоммиченных изменениях). Манифест
  остаётся на хосте. Сверяйте хеш exe в госте с ним вручную (S1, шаг 2), результат вносите в журнал прогона.
- Подключить к ВМ: `Set-VMDvdDrive -VMName $n -Path <iso>` (только на выключенной или снятой с «golden» ВМ; ISO лежит на
  хосте и смонтирован гостю только на чтение).

## Развёртывание (воспроизводимо)

Всё выполняется на хосте в PowerShell от администратора. Используются официальные образы: ISO Windows
(Microsoft Evaluation Center / собственная лицензия владельца). Образы и ISO в репозиторий не кладутся.

1. **Коммутатор без выхода наружу** (один раз):
   ```powershell
   New-VMSwitch -Name GuardianLab -SwitchType Private
   ```
2. **Создание ВМ** (пример для L01; имя и путь к ISO меняются):
   ```powershell
   $n = 'lab-L01'; $iso = 'D:\iso\win11.iso'
   New-VM -Name $n -Generation 2 -MemoryStartupBytes 4GB -NewVHDPath "D:\vm\$n.vhdx" -NewVHDSizeBytes 64GB -SwitchName GuardianLab
   Set-VM -Name $n -ProcessorCount 2 -CheckpointType Standard
   Set-VMFirmware -VMName $n -EnableSecureBoot On
   Set-VMKeyProtector -VMName $n -NewLocalKeyProtector; Enable-VMTPM -VMName $n
   Add-VMDvdDrive -VMName $n -Path $iso
   # службы интеграции: без копирования файлов с хоста и обмена ключ-значение
   Disable-VMIntegrationService -VMName $n -Name 'Guest Service Interface','Key-Value Pair Exchange'
   # расширенный сеанс (RDP с буфером обмена и дисками хоста) выключается только на весь хост:
   # это затронет и другие ВМ на этой машине
   Set-VMHost -EnableEnhancedSessionMode $false
   ```
   Подключаться к ВМ **только через VMConnect в базовом режиме**; RDP к гостю не используется. Проверка: в окне
   VMConnect нет кнопки «Расширенный сеанс», буфер обмена и диски хоста в госте недоступны.
   Для Windows 10 TPM не нужен. Установите ОС вручную, создайте пользователя по строке матрицы
   (локальная учётная запись, пароль известен только лаборатории и не используется нигде больше).
3. **Подготовка гостя.** Сеть нужна только на этом шаге:
   ```powershell
   Connect-VMNetworkAdapter -VMName $n -SwitchName 'Default Switch'   # или внешний коммутатор
   # ...в госте: обновления Windows; для L05 — установка стороннего АВ...
   Connect-VMNetworkAdapter -VMName $n -SwitchName GuardianLab
   (Get-VMNetworkAdapter -VMName $n).SwitchName   # должно быть GuardianLab — проверить до снимка
   ```
   Сборку Guardian и EICAR в ВМ с подключённой внешней сетью **никогда** не запускают и не создают. Для L06 защита
   отключается **внутри ВМ** через настройки Windows уже после возврата на GuardianLab (только здесь это допустимо,
   см. правило 4 политики).
4. **Маркер лаборатории.** В госте задайте имя машины `lab-<ID>` (например `lab-L01`) и создайте маркер, который
   есть только в золотом образе: файл в каталоге, где запись и чтение разрешены только группе «Администраторы»
   (`icacls` с отключённым наследованием). Тесты, меняющие систему, сами проверяют его
   (см. [политику](TEST_POLICY.md), правило 5). Маркер читают только администраторы, поэтому в L02, L04 и L07 с
   обычным пользователем меняющие систему тесты запускаются из повышенного сеанса — так и задумано.
5. **Золотой снимок:** выключить ВМ, затем
   ```powershell
   Checkpoint-VM -Name $n -SnapshotName 'golden'
   ```
6. **Прогон:** вернуть снимок, запустить, выполнить проверки, откатить:
   ```powershell
   Restore-VMCheckpoint -VMName $n -Name 'golden' -Confirm:$false; Start-VM $n
   # ...прогон: лабораторные тесты сами проверяют, что идут внутри лабораторной ВМ...
   Stop-VM $n -TurnOff; Restore-VMCheckpoint -VMName $n -Name 'golden' -Confirm:$false
   ```
7. **Передача сборки в ВМ:** только ISO, созданный на хосте (`tools\make-lab-iso.ps1`, см. «Среда сборки») и подключённый
   к ВМ как DVD (носитель только для чтения по природе). Диск в госте ищут по метке тома `GUARDIAN_LAB`, не по букве. Общих папок и буфера обмена не включать. Если для передачи всё же используют VHDX:
   VHDX, подключённый к гостю, на хосте больше не монтировать. EICAR в ISO и VHDX, собираемые на хосте, не попадает.

## Журнал прогона

Для каждого прогона записывайте: ID ВМ, сборку Windows гостя (`winver`), версию АВ, коммит Guardian, результат.
Сборку хоста Hyper-V указывайте только если она нужна для разбора; имя хоста и пользователей не пишите. Журнал
хранится в описании PR или issue; личные данные и ключи в нём запрещены.

## Что проверяется в ВМ

- Чтение состояния Defender, брандмауэра и обновлений совпадает с тем, что показывает Windows (L01–L08). У
  SmartScreen Guardian читает только настройки для всего компьютера (DI-003).
- Совместимость со сторонним АВ: Guardian не конфликтует и показывает, кто защищает (L05).
- Реакция на «защита выключена» (L06) — только совет пользователю, без самостоятельного включения.
- По необходимости — EICAR по правилу 3 политики (строку набирают вручную в ВМ с GuardianLab): Guardian не мешает реакции антивируса.

## Прогон матрицы (T-0047, #52)

Прогоны делает **только владелец**. Пока в таблице нет результата, конфигурация **не проверена**: юнит-тесты и прогон на
компьютере разработчика её не заменяют. Заполненную таблицу и версии (по «Журналу прогона») владелец публикует
комментарием в #52; каждое расхождение — отдельный тикет через PM.

| ВМ | S6 состояние | S7 сторонний АВ | S8 без интернета | S9 сон | S10 обновление и восстановление | S11 без поддержки |
|---|---|---|---|---|---|---|
| L01 | | — | | | | — |
| L02 | | — | — | — | — | — |
| L03 | | — | | — | — | — |
| L04 | | — | — | — | — | — |
| L05 | | | — | — | — | — |
| L06 | | — | — | — | — | — |
| L07 | | — | — | — | — | — |
| L08 | | — | — | — | — | |

Пустая клетка — «не выполнялось», «—» — не требуется. S3 (установщик, L01–L04), S5 (подписанные обновления), S12 (подписанный выпуск), S13 (два пользователя) и S14 (SmartScreen) — ниже.
Чтение сборщиков под токеном службы, включая реальный сторонний антивирус, — сценарий S2 из #95; здесь не повторяется.

**Сборка для S6–S11 (хост).** Служба — как в «Среде сборки»; консольная диагностика —
`cargo build --release --locked -p guardian-cli` (`target\release\guardian.exe`). `make-lab-iso.ps1` кладёт в ISO только
службу, поэтому каталог с `guardian.exe`, `guardian-agent.exe` и двумя скриптами службы упакуйте вручную:
`oscdimg -u2 -lGUARDIAN_LAB <каталог> <iso>`.

### S6. Состояние защиты совпадает с Windows (L01–L08)

1. В госте в **обычном** (не повышенном) PowerShell: `guardian.exe --out "$env:USERPROFILE\guardian-lab"; $LASTEXITCODE`.
   CLI только читает; при повышенном токене отказывается (код 5).
2. Там же — что видит сама Windows (только чтение; `SecurityCenter2` есть лишь на клиентских редакциях):
   ```powershell
   Get-CimInstance Win32_OperatingSystem | Select-Object Caption, BuildNumber
   Get-MpComputerStatus | Select-Object AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected
   Get-NetFirewallProfile -PolicyStore ActiveStore | Select-Object Name, Enabled
   Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntiVirusProduct | Select-Object displayName, productState
   ```
3. **Ожидается:** то, что выключено по Windows, есть в находках CLI, и наоборот; то, что прочитать не удалось, названо
   «не проверено», а не «в порядке». L02, L04 — без запросов прав. L06 — находки по Defender и публичному профилю
   брандмауэра, Guardian сам ничего не включает (после прогона состояние то же). L07 — заданное политикой состояние
   читается так же. Коды возврата — [apps/cli/README.md](../apps/cli/README.md).
4. Установить службу (`install-service.ps1 -Exe … -Start` из повышенного окна): она `Running`, через несколько минут в
   `%ProgramData%\GuardianAI\reports` есть отчёт.

### S7. Сторонний антивирус: нет конфликта (L05)

1. До установки Guardian записать название и версию АВ и его состояние (`productState` из S6).
2. Выполнить S6, затем оставить службу работать не меньше часа (две фоновые проверки); перезагрузить ВМ.
3. **Ожидается:** находка «работает сторонний антивирус» (DEF-006) или «подтверждён частично» (DEF-007), без высокой
   находки «защита выключена»; брандмауэр антивируса, если есть, — FW-003/FW-006, кнопки исправления брандмауэра нет.
4. **Конфликты:** в журнале АВ нет блокировок, карантина и предупреждений о `guardian*.exe`; АВ по-прежнему активен
   (`productState` не изменился); Guardian не зависает и не падает (служба `Running`). Любое предупреждение АВ — не
   «пройдено»: записать текст без имён машины и пользователей (установщик и exe пока не подписаны) и завести тикет.

### S8. Без интернета (L01, L03)

Лабораторный коммутатор и так без выхода наружу; здесь сети нет вовсе: на хосте
`Disconnect-VMNetworkAdapter -VMName $n`, перезагрузить гостя, выполнить S6 и шаг 4. **Ожидается:** те же результаты и
коды, что с адаптером; служба стартует и пишет отчёт; ничего не ждёт сеть (проверка укладывается в те же минуты).
После прогона вернуть снимок.

### S9. Сон и пробуждение (L01)

Гость Hyper-V обычно не умеет спать: сначала `powercfg /a`. Если режима сна (S3 или «ожидание») нет, выполнить на
лабораторной ВМ гипервизора, который его даёт (например, VMware Workstation); `Save-VM`/приостановка с хоста — **не**
замена: гость не получает событий питания.

1. Служба установлена и `Running`; записать имя последнего отчёта.
2. Усыпить гостя (меню «Пуск» → «Спящий режим»), через 2–3 минуты разбудить, подождать 3 минуты.
3. **Ожидается:** в `%ProgramData%\GuardianAI\logs\agent.log` строки `power: suspend` и `power: resume`; служба
   `Running`; примерно через минуту после пробуждения — новый отчёт. Повторить 3 раза подряд: проверки не накапливаются.

### S10. Обновление и восстановление приложения (L01)

Обновление: S3 (MSI: чистая установка, откат, обновление, удаление) и S5 (подписанное обновление). Восстановление — после
S3, шаг 2 (служба установлена из MSI), из повышенного окна:
```powershell
& {
   $ErrorActionPreference = 'Stop'
   $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
   if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
   $old = (Get-Process guardian-agent).Id
   Stop-Process -Id $old -Force
   Start-Sleep 90
   "служба: $((Get-Service GuardianAI).Status); новый процесс: $((Get-Process guardian-agent).Id -ne $old)"
}
```
**Ожидается:** `Running`, новый процесс (SCM перезапускает через 60 с), отчёты и журнал на месте. Затем перезагрузить
гостя: служба стартует сама. Откатить на снимок.

### S11. Windows 10 без поддержки: режим диагностики (L08)

1. S6 на L08. **Ожидается:** CLI показывает «Версия Windows больше не поддерживается» (WU-004, высокая) с советом
   перейти на поддерживаемую версию, статус «под риском», код 4; остальные компоненты проверяются как обычно.
2. Выключить в госте брандмауэр для общедоступных сетей и повторить: находка FW-001 есть, система не меняется.
3. Десктоп на неподдерживаемой версии показывает предупреждение «режим диагностики» и не предлагает кнопку исправления.
   Неподписанную релизную сборку служба по IPC не пускает, поэтому до подписи это проверяется только тестом
   `apps/desktop/src/unsupported.test.tsx` и стендом `preview.html#unsupported`; в ВМ — когда будет подписанная сборка.
4. L03 (LTSC 2021): ожидаемый результат зависит от даты в госте.
   - По 12.01.2027 включительно: находок о поддержке (WU-004, WU-014) нет.
   - С 13.01.2027 без лицензии ESU: WU-004 при любой ревизии, статус «под риском».
   - С 13.01.2027 с лицензией ESU: WU-004, если ревизия не выше 19044.7943; с более новым обновлением — WU-014. Когда в
     Guardian впишут номер первого обновления ESU (#492): WU-015, WU-016 или WU-018 с датой, если оно установлено, иначе WU-004.
   - WU-014 без лицензии значит, что служба лицензирования не ответила: в журнале службы есть
     `windows_update: unknown EsuLicense`.
5. ESU (нужна лицензия или подключение к домашней программе). Корпоративная лицензия года 2 или 3: **ожидается** WU-012 или
   WU-013 с датой, WU-004 нет (до установки первого обновления ESU — WU-004). Домашняя ESU с установленными обновлениями: WU-014, статус не «под риском». Проверять
   именно отчёт **службы** (LocalService). Что служба лицензирования отвечает под этой учётной записью, проверяет тест
   `agent/tests/service_lifecycle.rs` на раннере Windows Server; ответ с настоящей лицензией ESU проверяется только здесь.
   Строка `windows_update: unknown EsuLicense` в журнале службы значит, что она не ответила: тогда **ожидается** WU-014,
   статус не «ok», CHK-101 для обновлений из-за этого нет, остальные находки и уведомления по обновлениям — как обычно.

## Ручные проверки службы

### S1. Запасной журнал службы (Event Log), ВМ L01

Каталога журналов нет → служба пишет события жизненного цикла в журнал Windows **Application**, источник `GuardianAI`.
Источник регистрирует установщик (`install-service.ps1`, он же в составе MSI) и убирает деинсталляция; файла сообщений с
текстами у него нет — текст события лежит во вставляемой строке. Тот же сценарий автоматически идёт в CI (`agent/tests/service_lifecycle.rs`, одноразовый
GitHub-hosted раннер); в ВМ его подтверждают один раз на чистом образе Windows 11. Сборка — по шагу 7 (ISO; метка
тома `GUARDIAN_LAB`), PowerShell в госте — от администратора. Букву DVD не угадывают: её определяют по метке тома (шаг 2).

1. Вернуть снимок `golden`, запустить ВМ, проверить коммутатор `GuardianLab`.
2. **Исходное состояние** (до установки службы): журнал Application не должен содержать старых событий источника
   `GuardianAI`, иначе их можно принять за результат прогона. Заодно найти DVD и проверить файлы:
   ```powershell
   try { @(Get-WinEvent -LogName Application -FilterXPath "*[System[Provider[@Name='GuardianAI']]]" -ErrorAction Stop).Count }
   catch { if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { 0 } else { throw } }   # ожидается 0
   Test-Path "$env:windir\System32\VCRUNTIME140.dll"     # ожидается False: образ без VC++ Redistributable
   $v = @(Get-Volume | Where-Object { $_.DriveType -eq 'CD-ROM' -and $_.FileSystemLabel -eq 'GUARDIAN_LAB' })
   if ($v.Count -ne 1) { throw 'DVD с меткой GUARDIAN_LAB не найден (или их несколько): проверьте ISO, подключённый к ВМ' }
   $d = "$($v[0].DriveLetter):\"
   (Get-FileHash -Algorithm SHA256 "${d}guardian-agent.exe").Hash.ToLower()   # сверить вручную с guardian-lab.iso.sha256 на хосте
   ```
   «События не найдены» (`NoMatchingEventsFound`) считается нулём независимо от языка Windows; любая другая ошибка чтения журнала
   показывается и прерывает шаг — это не «чисто». Если первая команда выводит не `0` — это не чистый образ: вернуть `golden` и начать шаг 1 заново (журнал руками не
   чистить). Если `VCRUNTIME140.dll` присутствует — прогон не доказывает отсутствие зависимости от VC++ (её
   проверяет тест `static_crt`, см. «Среда сборки»); отметьте это в журнале прогона. Хеш не совпал — ISO не использовать.
3. Установить и запустить службу, убедиться, что пишется файловый журнал (дальше все команды в том же окне PowerShell,
   где задана `$d`):
   ```powershell
   powershell -ExecutionPolicy Bypass -File "${d}install-service.ps1" -Exe "${d}guardian-agent.exe" -Start
   sc.exe qsidtype GuardianAI          # SERVICE_SID_TYPE:  RESTRICTED
   Stop-Service GuardianAI
   Get-Content C:\ProgramData\GuardianAI\logs\agent.log   # строки «service: started» и «service: stopped»
   ```
4. Удалить каталог журналов (только известные файлы и пустой каталог) и запустить службу снова:
   ```powershell
   $l = 'C:\ProgramData\GuardianAI\logs'
   Remove-Item "$l\agent.log", "$l\agent.log.old" -ErrorAction SilentlyContinue; Remove-Item $l
   $t = Get-Date
   Start-Service GuardianAI; Stop-Service GuardianAI
   Test-Path $l                        # False: служба каталог не создаёт
   ```
5. Найти события:
   ```powershell
   wevtutil qe Application "/q:*[System[Provider[@Name='GuardianAI']]]" /f:text /rd:true /c:4
   ```
   **Ожидается** (в любом порядке, время — после `$t`): ровно два события, журнал `Application`, источник `GuardianAI`,
   код события `0`, уровень «Сведения», текст (вставляемая строка) `service: started` и `service: stopped`. Просмотр
   событий покажет «Не найдено описание для события с кодом 0…» — это ожидаемо (источник зарегистрирован, но файла
   сообщений с текстами у него нет), строка сообщения идёт следом. Других данных в событии нет. Отсутствие событий, больше двух событий (значит, шаг 2 дал не 0) или ошибка запуска
службы — провал.
6. Удалить службу (`& "${d}uninstall-service.ps1" -PurgeLogs`), выключить ВМ, вернуть `golden`.

Результат записать в журнал прогона (issue или PR): ID ВМ, сборка Windows гостя, коммит Guardian, вывод шага 5 без
имени машины, «пройдено/не пройдено».

### S2. Чтение сборщиков под токеном службы, ВМ L01 (T-0069, #95)

Что служба (LocalService, sidtype `restricted`, только `SeChangeNotifyPrivilege`) читает без повышения прав. Прогон
делает **только владелец**; сценарий ещё не выполнялся, поэтому пробник ниже в ВМ не проверялся — ошибку самого пробника
заводите как расхождение, а вердикт по сборщикам берите из части А (это настоящая служба).

**Подготовка (хост).** Из одного коммита: `cargo build --release --locked -p guardian-agent -p guardian-cli` и
`cargo test --release --locked -p guardian-agent --test lab_signature --no-run` (cargo напечатает путь к
`lab_signature-<хеш>.exe`; скопируйте его как `lab_signature.exe`). В один каталог: три exe (`guardian-agent.exe`,
`guardian.exe`, `lab_signature.exe`), `install-service.ps1`, `uninstall-service.ps1`; ISO — `oscdimg -u2
-lGUARDIAN_LAB <каталог> <iso>`.

Все блоки — PowerShell **в госте**; «админ» — повышенное окно, «пользователь» — обычное. Блоки, меняющие гостя,
начинаются с проверки «это ВМ», как в S3. Часть А — с `golden`, дальше без отката, если не сказано иначе.

#### А. Настоящая служба: вердикт по сборщикам

```powershell
# админ
& {
   $ErrorActionPreference = 'Stop'
   $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
   if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
   $d = (Get-Volume -FileSystemLabel GUARDIAN_LAB).DriveLetter + ':'
   New-Item -ItemType Directory C:\lab-probe -Force | Out-Null
   Copy-Item "$d\*" C:\lab-probe -Force
   powershell -ExecutionPolicy Bypass -File C:\lab-probe\install-service.ps1 -Exe C:\lab-probe\guardian-agent.exe -Start
   Start-Sleep 240
   "служба: $((Get-Service GuardianAI).Status)"
   $r = Get-ChildItem C:\ProgramData\GuardianAI\reports\report-*.json | Sort-Object LastWriteTime | Select-Object -Last 1
   $j = Get-Content $r.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
   "checked: $($j.checked_components -join ', ')"
   "incomplete: $(($j.incomplete_reasons | ConvertTo-Json -Compress))"
   $j.findings | ForEach-Object { "$($_.rule_id) $($_.component) $($_.subject_label)" }
   # УГ-13: сеансы процессов под токеном службы (в журнале — только факт, без номеров)
   Select-String -Path C:\ProgramData\GuardianAI\logs\*.log -Pattern 'process: sessions' | ForEach-Object Line
}
```
```powershell
# пользователь: отчёты службы ему недоступны — обе команды должны дать отказ в доступе
Get-ChildItem C:\ProgramData\GuardianAI\reports
Get-Content C:\ProgramData\GuardianAI\reports\*.json
```

**Ожидается:** служба `Running` (значит, `com::init` прошёл); отчёт есть; `defender` и `firewall` — в `checked`, находок
`CHK-001`/`CHK-002` нет; процессы — в `incomplete` (пути чужого сеанса и части системных процессов службе не видны);
`CHK-003` по автозагрузке **возможна** — это `System32\Tasks` (часть Б покажет, отказ ли это). Последняя строка журнала о
сеансах — `process: sessions read`: служба определяет сеанс каждого процесса, хотя пути не видит. Строка
`process: sessions not read` — расхождение: владелец соединений неизвестен, их не увидит никто (УГ-13).

#### Б. Пробник под тем же токеном: что именно отказано

Временная служба с той же учётной записью, sidtype и правами запускает скрипт; тот же скрипт потом запускается от
обычного пользователя. Он только читает и не печатает имён пользователей и компьютера.

```powershell
# админ
& {
   $ErrorActionPreference = 'Stop'
   $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
   if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
   # раздел политик на чистой ОС отсутствует — без него не видно, читается ли он
   reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate /v LabMarker /t REG_DWORD /d 1 /f | Out-Null
   Set-Content C:\lab-probe\probe.ps1 -Encoding UTF8 -Value @'
param([string]$Out)
$env:TEMP = $env:TMP = Split-Path $Out   # Add-Type пишет во временный каталог
Add-Type @"
using System; using System.Runtime.InteropServices; using System.Text;
public static class Lab {
  [DllImport("kernel32", SetLastError=true)] static extern IntPtr OpenProcess(uint a, bool i, uint pid);
  [DllImport("kernel32")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32", SetLastError=true, CharSet=CharSet.Unicode)] static extern bool QueryFullProcessImageNameW(IntPtr h, uint f, StringBuilder s, ref uint n);
  [DllImport("kernel32", SetLastError=true)] static extern bool GetProcessInformation(IntPtr h, int cls, out uint v, uint size);
  [DllImport("wtsapi32", CharSet=CharSet.Unicode)] static extern bool WTSQuerySessionInformationW(IntPtr s, uint id, int cls, out IntPtr p, out uint n);
  [DllImport("wtsapi32")] static extern void WTSFreeMemory(IntPtr p);
  [DllImport("kernel32")] public static extern uint WTSGetActiveConsoleSessionId();
  public static string Probe(uint pid) {
    IntPtr h = OpenProcess(0x1000, false, pid);
    if (h == IntPtr.Zero) return "open=err" + Marshal.GetLastWin32Error();
    var s = new StringBuilder(32768); uint n = 32768, level;
    string path = QueryFullProcessImageNameW(h, 0, s, ref n) ? (s.ToString().Contains("~") ? "ok(8.3)" : "ok") : "err" + Marshal.GetLastWin32Error();
    string ppl = GetProcessInformation(h, 7, out level, 4) ? level.ToString() : "err" + Marshal.GetLastWin32Error();
    CloseHandle(h);
    return "path=" + path + " ppl=" + ppl;
  }
  public static string Wts(uint id, int cls) {
    IntPtr p; uint n;
    if (!WTSQuerySessionInformationW(IntPtr.Zero, id, cls, out p, out n)) return null;
    string r = Marshal.PtrToStringUni(p); WTSFreeMemory(p); return r;
  }
}
"@
function step($name, $block) {
   "== $name"
   try { & $block } catch { "ОТКАЗ: $($_.Exception.GetType().Name) 0x{0:X8} $($_.FullyQualifiedErrorId)" -f $_.Exception.HResult }
}
$report = & {
   $os = [Environment]::OSVersion.Version
   step 'токен' { "сборка Windows $os"; whoami /priv | Select-String '^Se' | ForEach-Object { ("$_" -split '\s+')[0..1] -join ' ' } }
   step 'процессы' {
      Get-Process | Group-Object SessionId | ForEach-Object {
         $res = @($_.Group | ForEach-Object { [Lab]::Probe($_.Id) })
         "сеанс $($_.Name): всего $($res.Count), путь прочитан $(@($res -match 'path=ok').Count), 8.3 $(@($res -match '8\.3').Count)"
      }
      # интерактивные, системные и защищённые: по именам видно, что именно закрыто
      Get-Process explorer, winlogon, services, lsass, csrss, MsMpEng, guardian-agent -ErrorAction SilentlyContinue |
         ForEach-Object { "$($_.ProcessName) сеанс $($_.SessionId): $([Lab]::Probe($_.Id))" }
   }
   step 'Defender' { Get-CimInstance -Namespace root/Microsoft/Windows/Defender -ClassName MSFT_MpComputerStatus -ErrorAction Stop |
      Format-List AMRunningMode, AntivirusEnabled, RealTimeProtectionEnabled, IsTamperProtected, AntivirusSignatureAge, AMProductVersion | Out-String }
   step 'брандмауэр (действующие профили)' { Get-NetFirewallProfile -PolicyStore ActiveStore -ErrorAction Stop |
      ForEach-Object { "$($_.Name): Enabled=$($_.Enabled) Inbound=$($_.DefaultInboundAction)" } }
   step 'активные сети' { Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetConnectionProfile -ErrorAction Stop |
      ForEach-Object { "категория $($_.NetworkCategory)" } }
   foreach ($c in 'AntiVirusProduct', 'FirewallProduct') {
      step "SecurityCenter2 $c" {
         $services = Get-CimInstance Win32_Service -ErrorAction Stop
         foreach ($p in Get-CimInstance -Namespace root/SecurityCenter2 -ClassName $c -ErrorAction Stop) {
            "$($p.displayName) state=$($p.productState)"
            foreach ($f in 'pathToSignedProductExe', 'pathToSignedReportingExe') {
               $exe = [Environment]::ExpandEnvironmentVariables($p.$f)
               "  $f = $(if ($exe -like "$env:ProgramFiles*" -or $exe -like "${env:ProgramFiles(x86)}*") { $exe } else { Split-Path $exe -Leaf })"
               $services | Where-Object { $exe -and $_.PathName -and $_.PathName.IndexOf($exe, [StringComparison]::OrdinalIgnoreCase) -ge 0 } |
                  ForEach-Object { "    служба $($_.Name) $($_.State): $(if ($_.ProcessId) { [Lab]::Probe($_.ProcessId) })" }
            }
         }
      }
   }
   foreach ($k in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\Packages',
                  'SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate',
                  'SOFTWARE\Microsoft\WindowsUpdate\UX\Settings',
                  'SYSTEM\CurrentControlSet\Services\WaaSMedicSvc',
                  'SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules') {
      step "реестр $k" {
         $h = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey($k)
         if ($null -eq $h) { 'раздела нет' } else {
            $sub = $h.GetSubKeyNames(); "читается: подразделов $($sub.Count), значений $($h.GetValueNames().Count)"
            if ($sub.Count) { $s = $h.OpenSubKey($sub[0]); "первый подраздел читается: значений $($s.GetValueNames().Count)" }
         }
      }
   }
   step 'System32\Tasks' { "файлов: $(@(Get-ChildItem $env:SystemRoot\System32\Tasks -Recurse -File -ErrorAction Stop).Count)" }
   step 'имя пользователя консоли: WTS против LookupAccountSid' {
      $sid = [Lab]::WTSGetActiveConsoleSessionId()
      $wts = "$([Lab]::Wts($sid, 7))\$([Lab]::Wts($sid, 5))"
      $sids = [Microsoft.Win32.Registry]::Users.GetSubKeyNames() | Where-Object { $_ -match '^S-1-(5-21|12-1)-[\d-]+$' }
      "загружено профилей: $(@($sids).Count)"
      foreach ($s in $sids) {
         try {
            $n = ([Security.Principal.SecurityIdentifier]$s).Translate([Security.Principal.NTAccount]).Value
            "тип $($s.Substring(0, 6)): совпадает=$($n -ieq $wts) с учётом регистра=$($n -ceq $wts) AzureAD=$($n -like 'AzureAD\*')"
         } catch { "тип $($s.Substring(0, 6)): имя по SID не разрешается" }
      }
   }
}
$report | Set-Content $Out -Encoding UTF8
'@
   New-Service -Name GuardianProbe -StartupType Manual -BinaryPathName 'cmd.exe /c start powershell.exe -NoProfile -ExecutionPolicy Bypass -File C:\lab-probe\probe.ps1 -Out C:\lab-probe\out\service.txt' | Out-Null
   sc.exe config GuardianProbe obj= 'NT AUTHORITY\LocalService' | Out-Null
   sc.exe sidtype GuardianProbe restricted | Out-Null
   sc.exe privs GuardianProbe SeChangeNotifyPrivilege | Out-Null
   New-Item -ItemType Directory C:\lab-probe\out -Force | Out-Null
   icacls C:\lab-probe /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' '*S-1-5-19:(OI)(CI)RX' | Out-Null
   icacls C:\lab-probe\out /grant 'NT SERVICE\GuardianProbe:(OI)(CI)M' | Out-Null
   sc.exe start GuardianProbe | Out-Null   # ошибка 1053 ожидается: cmd — не служба, скрипт остаётся работать
   Start-Sleep 90
   Get-Content C:\lab-probe\out\service.txt -Encoding UTF8
}
```
```powershell
# пользователь, в том же сеансе, где вошли в систему
powershell -ExecutionPolicy Bypass -File C:\lab-probe\probe.ps1 -Out "$env:USERPROFILE\user.txt"; Get-Content "$env:USERPROFILE\user.txt" -Encoding UTF8
```

**Ожидается** (предположения — их и проверяем): в `token` только `SeChangeNotifyPrivilege`; Defender с
`IsTamperProtected`, профили брандмауэра, `SecurityCenter2`, все разделы реестра читаются; процессы чужого сеанса и
защищённые (`lsass`, `csrss`, `MsMpEng`) — путь может не читаться; `System32\Tasks` — отказ; `совпадает=True`.
От пользователя (это то, что видит CLI): пути SYSTEM- и PPL-процессов читаются с
`PROCESS_QUERY_LIMITED_INFORMATION`.

После обоих запусков убрать временную службу и маркер (или откатить снимок):

```powershell
# админ
& {
   $ErrorActionPreference = 'Stop'
   $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
   if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
   sc.exe delete GuardianProbe
   reg delete HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate /v LabMarker /f
}
```

#### В. Варианты машины

1. **Самая старая поддерживаемая Windows (L03).** Части А и Б: есть ли `IsTamperProtected` (если свойства нет, служба
   отклоняет весь запрос и даёт `CHK-001`); записать `AMProductVersion`.
2. **Сторонний антивирус (L05, по прогону на продукт).** Части А и Б: какое из `pathToSignedProductExe` /
   `pathToSignedReportingExe` указывает на службу; читаются ли её путь и `ppl` (3 — antimalware) под службой **и** под
   пользователем; встречается ли `8.3`; в отчёте нет ложной `DEF-001`.
3. **Другие учётные записи.** Повторить блок «пользователь» после входа под учётной записью Microsoft, затем через
   «Другой пользователь» с именем в другом регистре. Entra ID и домен без связи с контроллером — только если у
   владельца есть тенант или домен (в матрице их нет); иначе «не проверено». Подключение самого десктопа по IPC — после
   появления подписанной сборки (неподписанный клиент служба не пускает).
4. **Профили брандмауэра (L01).** Блок «пользователь» части Б при: общедоступной сети; частной (блок ниже);
   отключённом адаптере (`Disconnect-VMNetworkAdapter` на хосте). Wi-Fi + VPN и доменный Ethernet в ВМ не
   воспроизводятся — на железе владельца или «не проверено».
   ```powershell
   # админ
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      Get-NetConnectionProfile | Set-NetConnectionProfile -NetworkCategory Private
   }
   ```

#### Г. Проверка подписи не ходит в сеть (L01, снимок после части А)

```powershell
# админ: корень, которому никто не доверяет, и подписанный им файл с адресами CRL и AIA в сертификате
& {
   $ErrorActionPreference = 'Stop'
   $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
   if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
   function tlv([byte]$t, [byte[]]$v) { [byte[]](@($t, $v.Length) + $v) }   # длины < 128
   function hex([byte[]]$b) { -join ($b | ForEach-Object { $_.ToString('x2') }) }
   $url = { param($u) tlv 0x86 ([Text.Encoding]::ASCII.GetBytes($u)) }
   $cdp = tlv 0x30 (tlv 0x30 (tlv 0xA0 (tlv 0xA0 (& $url 'http://crl.lab.test/a.crl'))))
   $caIssuers = [byte[]](0x06, 0x08, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x30, 0x02)
   $aia = tlv 0x30 (tlv 0x30 ($caIssuers + (& $url 'http://aia.lab.test/a.cer')))
   $root = New-SelfSignedCertificate -Subject 'CN=Guardian Lab Untrusted' -KeyUsage CertSign, CRLSign, DigitalSignature -CertStoreLocation Cert:\LocalMachine\My -TextExtension '2.5.29.19={text}CA=true'
   $leaf = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Guardian AI Lab' -Signer $root -CertStoreLocation Cert:\LocalMachine\My -TextExtension "2.5.29.31={hex}$(hex $cdp)", "1.3.6.1.5.5.7.1.1={hex}$(hex $aia)"
   Copy-Item C:\lab-probe\guardian.exe C:\lab-probe\untrusted.exe -Force
   Set-AuthenticodeSignature C:\lab-probe\untrusted.exe $leaf | Select-Object Status
   Export-Certificate -Cert $leaf -FilePath C:\lab-probe\leaf.cer | Out-Null
   # «сеть есть, но никуда не ведёт»: запросы имён видны в журнале DNS-клиента
   $if = (Get-NetAdapter | Select-Object -First 1).ifIndex
   New-NetIPAddress -InterfaceIndex $if -IPAddress 192.0.2.10 -PrefixLength 24 -DefaultGateway 192.0.2.1 | Out-Null
   Set-DnsClientServerAddress -InterfaceIndex $if -ServerAddresses 192.0.2.1
   wevtutil sl Microsoft-Windows-DNS-Client/Operational /e:true
   function queries($since) {
      @(Get-WinEvent -FilterHashtable @{LogName='Microsoft-Windows-DNS-Client/Operational'; StartTime=$since} -ErrorAction SilentlyContinue |
         Where-Object { $_.ToXml() -match 'lab\.test|windowsupdate' }).Count
   }
   $t = Get-Date
   $env:GUARDIAN_SIG_FILE = 'C:\lab-probe\untrusted.exe'
   $env:GUARDIAN_SIG_EXPECT = 'Invalid'
   C:\lab-probe\lab_signature.exe --ignored --nocapture
   Start-Sleep 10; "обращений к сети при проверке Guardian: $(queries $t)"
   $t = Get-Date
   certutil -verify -urlfetch C:\lab-probe\leaf.cer | Out-Null
   Start-Sleep 10; "контроль (certutil ходит в сеть): $(queries $t)"
}
```

**Ожидается:** тест `ok`, `signature=Invalid` (не `Signed` и не «отзыв не проверен»); обращений при проверке Guardian — 0, в
контроле — больше 0 (иначе монитор ничего не видит, и ноль ничего не доказывает). `windowsupdate` в фильтре —
автообновление корневых сертификатов. Затем откат снимка.

#### Д. CLI при повышенном токене: код 5 (L01, каждый случай — со своего снимка, сделанного после части А)

1. UAC выключен. Гость перезагрузится; войти обычным входом администратора и выполнить
   `C:\lab-probe\guardian.exe; $LASTEXITCODE`.
   ```powershell
   # админ
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA /t REG_DWORD /d 0 /f
      Restart-Computer
   }
   ```
2. Встроенный Administrator (Admin Approval Mode для него по умолчанию выключен). После блока войти под ним и
   выполнить ту же команду.
   ```powershell
   # админ; пароль только для ВМ
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      net user Administrator /active:yes
      net user Administrator *
   }
   ```
3. SYSTEM:
   ```powershell
   # админ
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      $a = New-ScheduledTaskAction -Execute powershell.exe -Argument '-NoProfile -Command "& C:\lab-probe\guardian.exe; Set-Content C:\lab-probe\system-code.txt $LASTEXITCODE"'
      try {
         Register-ScheduledTask -TaskName lab-cli -Action $a -User SYSTEM -Force | Start-ScheduledTask
         Start-Sleep 30
         Get-Content C:\lab-probe\system-code.txt
      } finally { Unregister-ScheduledTask -TaskName lab-cli -Confirm:$false -ErrorAction SilentlyContinue }
   }
   ```

**Ожидается:** во всех трёх случаях `5`. Это изменения только гостя; после каждого случая откатить снимок.

**Окно (T-0192, УГ-21).** Если в госте установлена сборка с окном, в случаях 1 и 2 откройте и `guardian-desktop.exe`.
**Ожидается:** вместо окна — сообщение, что все программы в этой учётной записи запускаются с правами администратора, после
«ОК» процесса нет, код выхода 1. На снимке с включённым UAC «Запуск от имени администратора» даёт сообщение «Guardian AI запущен с
правами администратора», обычный запуск из меню «Пуск» — окно.

#### Е. Можно ли подделать launch-protected (L01, после части А; бинарник службы без ELAM-подписи)

```powershell
# админ, в ВМ
& {
   $ErrorActionPreference = 'Stop'
   $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
   if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
   Add-Type @"
using System; using System.Runtime.InteropServices;
public static class Scm {
  [DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr OpenSCManagerW(string m, string d, uint a);
  [DllImport("advapi32", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr OpenServiceW(IntPtr s, string n, uint a);
  [DllImport("advapi32", SetLastError=true)] static extern bool ChangeServiceConfig2W(IntPtr s, uint level, ref uint v);
  [DllImport("advapi32", SetLastError=true)] static extern bool QueryServiceConfig2W(IntPtr s, uint level, out uint v, uint size, out uint need);
  static IntPtr Open(string n) { return OpenServiceW(OpenSCManagerW(null, null, 1), n, 3); }
  public static string Set(string n) { uint v = 3; return ChangeServiceConfig2W(Open(n), 12, ref v) ? "принято" : "отказ " + Marshal.GetLastWin32Error(); }
  public static string Get(string n) { uint v, need; return QueryServiceConfig2W(Open(n), 12, out v, 4, out need) ? v.ToString() : "ошибка " + Marshal.GetLastWin32Error(); }
}
"@
   "служба: $((Get-Service GuardianAI).Status); до: $([Scm]::Get('GuardianAI'))"
   reg add HKLM\SYSTEM\CurrentControlSet\Services\GuardianAI /v LaunchProtected /t REG_DWORD /d 3 /f | Out-Null
   "после записи в реестр при запущенной службе: $([Scm]::Get('GuardianAI'))"
   reg delete HKLM\SYSTEM\CurrentControlSet\Services\GuardianAI /v LaunchProtected /f | Out-Null
   "ChangeServiceConfig2: $([Scm]::Set('GuardianAI')); после: $([Scm]::Get('GuardianAI'))"
}
```

Записать обе строки как есть и откатить снимок (защищённую службу обычным способом не остановить). Подделка невозможна,
если `ChangeServiceConfig2` даёт отказ **и** после записи в реестр `QueryServiceConfig2W` возвращает `0`: тогда
запасной вариант берётся без отдельного решения. Хотя бы один путь дал `3` — решает владелец проекта.

#### Что записать

По каждому пункту — «читается / не читается / что отказано» (код из пробника), ID ВМ, сборка Windows, коммит — в таблицы
[agent/README.md](../agent/README.md) («Под токеном службы») и комментарием в #95, без имён пользователей и компьютера.
На каждое «не читается» — тикет на обход через PM; отдельно тикет на запасной вариант для launch-protected, если по
частям В.2 и Е он нужен.

### S3. Установщик MSI, ВМ L01–L04 (#170)

Проверка перед первым выпуском установщика; прогон делает владелец. **Все команды для гостя — только здесь**; в
[installer/README.md](../installer/README.md) (раздел «Проверка на чистых ВМ») — что установщик делает и какие ожидания
у шагов, а также команды сборки на хосте. Скрипты службы в CI проверяются автоматически, сам MSI в CI только собирается;
здесь он впервые запускается. Установщик **не подписан**: SmartScreen предупредит — это ожидаемо. У десктопа проверяются
только ярлык и открытие окна: связи со службой у неподписанной сборки нет (см. README, «Подписи нет»), а окну нужен
WebView2 Runtime в госте.

**Защита от запуска не там.** Каждый блок для гостя — один `& { ... }` и начинается с трёх одинаковых строк: `Stop` для
ошибок и проверка, что компьютер — виртуальная машина (Hyper-V «Virtual Machine», VirtualBox, VMware, QEMU/KVM). На обычном
компьютере блок бросает понятную ошибку **до первой команды** и ничего не меняет. Вставляйте блок целиком: из-за `& { }`
исключение прерывает весь блок, а не одну строку.

**Подготовка (хост).**
1. Соберите два MSI из одного коммита (0.2.0 — с временной правкой номера). Номер версии один — `version` в `agent/Cargo.toml` (README, «Сборка»), сейчас
   0.1.0: `pwsh installer\build.ps1 -Version 0.1.0 -WithDesktop`. Для 0.2.0 поменяйте `version` на `0.2.0` там и в
   `apps/desktop/src-tauri/tauri.conf.json`, выполните `cargo update -w --offline`, затем
   `pwsh installer\build.ps1 -Version 0.2.0 -WithDesktop` и верните файлы:
   `git checkout -- agent/Cargo.toml Cargo.lock apps/desktop/src-tauri/tauri.conf.json` (файлы `installer\out\GuardianAI-<версия>-unsigned.msi`; `-Version`
   здесь — сверка: не совпал с exe — сборка падает). Третий, «негодный» 0.2.0 — командой из README (шаг 5б; файл
   `GuardianAI-0.2.0-fail.msi`).
2. Запишите SHA-256 каждого (`Get-FileHash <файл> -Algorithm SHA256`) и `git rev-parse HEAD`.
3. Положите три MSI в пустой каталог и соберите ISO вручную (`tools\make-lab-iso.ps1` кладёт в ISO только службу):
   `oscdimg -u2 -lGUARDIAN_LAB <каталог> <iso>`; подключите как DVD (см. «ISO для ВМ»).

**Порядок (для каждой ВМ L01–L04; PowerShell — от администратора гостя, сеть — только `GuardianLab`).**
0. Снимок `golden`. Блок «Копирование»: берёт MSI с диска по метке `GUARDIAN_LAB`, кладёт в `C:\lab-msi`, печатает SHA-256 —
   сверьте с записанными на хосте. После блока снимите снимок `golden-msi` (в нём уже лежат MSI).
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      $dvd = (Get-Volume -FileSystemLabel GUARDIAN_LAB).DriveLetter + ':'
      New-Item -ItemType Directory C:\lab-msi, C:\lab-logs -Force | Out-Null
      Copy-Item "$dvd\GuardianAI-*.msi" C:\lab-msi
      Get-FileHash C:\lab-msi\*.msi -Algorithm SHA256 | Select-Object Hash, @{n='File';e={Split-Path $_.Path -Leaf}}
   }
   ```
**Перед каждым откатом** (после шагов 1, 3, 4, 6, 7 и 8) откат стирает `C:\lab-logs` и вывод на экране: сначала перенесите `C:\lab-logs` и вывод блока на хост (вывод — копированием текста или снимком экрана). Канал гость → хост в этом документе не описан (Guest Service Interface и общие папки выключены), способ выбирает владелец в рамках TEST_POLICY; журналы на хосте остаются у владельца и в тикет не попадают.

1. **Шаг 4 README (отказ при занятом `C:\ProgramData\GuardianAI`)** — на `golden-msi`; после блока — сохранение журналов и вывода (см. «Перед каждым откатом»), затем откат на `golden-msi`. Ожидание: `msiexec` 1603, службы нет, `%ProgramFiles%\GuardianAI` нет.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      New-Item -ItemType Directory C:\ProgramData\GuardianAI | Out-Null
      $p = Start-Process msiexec -ArgumentList '/i','C:\lab-msi\GuardianAI-0.1.0-unsigned.msi','/qn','/l*v','C:\lab-logs\busy.log' -Wait -PassThru
      "msiexec: $($p.ExitCode)"
      Get-Service GuardianAI -ErrorAction SilentlyContinue
      Test-Path 'C:\Program Files\GuardianAI'
   }
   ```
2. **Установка 0.1.0** (README, шаги 1–3; начинайте с `golden-msi`). Затем положите отчёт и **только после этого** снимите снимок `s3-installed` — в него попадут и файл, и работающая служба.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      $p = Start-Process msiexec -ArgumentList '/i','C:\lab-msi\GuardianAI-0.1.0-unsigned.msi','/qn','/l*v','C:\lab-logs\install.log' -Wait -PassThru
      "msiexec: $($p.ExitCode)"
      sc.exe qc GuardianAI
      sc.exe qsidtype GuardianAI
      sc.exe qprivs GuardianAI
      (Get-Service GuardianAI).Status
      reg query HKLM\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI
      icacls C:\ProgramData\GuardianAI
      icacls C:\ProgramData\GuardianAI\reports C:\ProgramData\GuardianAI\updates
      Start-Sleep 120; "через 2 мин: $((Get-Service GuardianAI).Status)"
      Get-FileHash 'C:\Program Files\GuardianAI\guardian-agent.exe' -Algorithm SHA256 -ErrorAction SilentlyContinue | Select-Object Hash
      Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'Guardian AI' | Select-Object DisplayName, DisplayVersion
      Set-Content -Path C:\ProgramData\GuardianAI\reports\report-00000000-0000-4000-8000-000000000001.json -Value '{}'
      Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter 'Guardian AI*.lnk' |
        ForEach-Object { $l = (New-Object -ComObject WScript.Shell).CreateShortcut($_.FullName); "$($_.Name): $($l.TargetPath) [$($l.Arguments)] в $($l.WorkingDirectory)" }
   }
   ```
   Ярлык (T-0173): блок печатает ровно одну строку `Guardian AI.lnk` с целью `C:\Program Files\GuardianAI\guardian-desktop.exe`,
   пустыми аргументами и каталогом установки. Затем (после снимка `s3-installed`) войдите в гостя **обычным пользователем**
   и откройте «Пуск» → «Guardian AI». Ожидание: окно открывается, запроса UAC нет.
3. **5б** (откат не нужен — состояние сразу после снимка): «негодный» 0.2.0 поверх. Ожидание: `msiexec` 1603, служба 0.1.0 `Running`, файлы 0.1.0 и отчёт на месте, второй службы нет. Если службы нет, а файлы на месте — это расхождение: служба прежней версии возвращается только при `RestoreService` в 0.1.0.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      $p = Start-Process msiexec -ArgumentList '/i','C:\lab-msi\GuardianAI-0.2.0-fail.msi','/qn','/l*v','C:\lab-logs\fail.log' -Wait -PassThru
      "msiexec: $($p.ExitCode)"
      Get-Service GuardianAI -ErrorAction SilentlyContinue
      Get-ChildItem 'C:\Program Files\GuardianAI'
      Get-FileHash 'C:\Program Files\GuardianAI\guardian-agent.exe' -Algorithm SHA256 -ErrorAction SilentlyContinue | Select-Object Hash
      Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'Guardian AI' | Select-Object DisplayName, DisplayVersion
      Test-Path C:\ProgramData\GuardianAI\reports\report-00000000-0000-4000-8000-000000000001.json
   }
   ```
4. **Обязательный откат на `s3-installed` перед 5в** (после 5б состояние другое). **5в**: служба пишет `agent.log` в `logs`, поэтому её останавливают, `logs` заменяют junction на пустой каталог и ставят настоящий 0.2.0. Остановленная служба обновлению не мешает: старая версия сама останавливает и отключает службу, а скрипт новой версии отвергает junction вместо `logs`. Ожидание: 1603, файлы 0.1.0 на месте, служба **`Stopped`** и отключена.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      Stop-Service GuardianAI
      Remove-Item C:\ProgramData\GuardianAI\logs -Recurse -Force
      New-Item -ItemType Directory C:\guardian-empty | Out-Null
      cmd /c mklink /J C:\ProgramData\GuardianAI\logs C:\guardian-empty
      if ($LASTEXITCODE -ne 0) { throw 'mklink не удался' }
      $p = Start-Process msiexec -ArgumentList '/i','C:\lab-msi\GuardianAI-0.2.0-unsigned.msi','/qn','/l*v','C:\lab-logs\junction.log' -Wait -PassThru
      "msiexec: $($p.ExitCode)"
      Get-Service GuardianAI -ErrorAction SilentlyContinue
      Get-ChildItem 'C:\Program Files\GuardianAI'
      Get-FileHash 'C:\Program Files\GuardianAI\guardian-agent.exe' -Algorithm SHA256 -ErrorAction SilentlyContinue | Select-Object Hash
      Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'Guardian AI' | Select-Object DisplayName, DisplayVersion
   }
   ```
5. **Обязательный откат на `s3-installed` перед обновлением** (иначе остался бы junction из 5в). Обновление (README, шаг 5): настоящий 0.2.0 поверх 0.1.0. Ожидание: `msiexec` 0, служба `Running`, отчёт на месте.
   Перед обновлением блок кладёт следы подкоманды `update` (запись HKLM и каталог в `staging`) — после обновления они на месте.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      reg add HKLM\SOFTWARE\GuardianAI\Update /v lab /d 1 /f | Out-Null
      New-Item -ItemType Directory 'C:\Program Files\GuardianAI\staging\lab' -Force | Out-Null
      $p = Start-Process msiexec -ArgumentList '/i','C:\lab-msi\GuardianAI-0.2.0-unsigned.msi','/qn','/l*v','C:\lab-logs\upgrade.log' -Wait -PassThru
      "msiexec: $($p.ExitCode)"
      (Get-Service GuardianAI -ErrorAction SilentlyContinue).Status
      Test-Path C:\ProgramData\GuardianAI\reports\report-00000000-0000-4000-8000-000000000001.json
      "HKLM Update: $(Test-Path HKLM:\SOFTWARE\GuardianAI\Update); staging: $(Test-Path 'C:\Program Files\GuardianAI\staging\lab')"
      "ярлыков: $(@(Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter 'Guardian AI*.lnk').Count)"
   }
   ```
   Ожидание: «ярлыков: 1»; у обычного пользователя в меню «Пуск» один пункт «Guardian AI», и он открывает окно.
   **5г. Ремонт от обычного пользователя** (после шага 5, без отката). Окно PowerShell — **обычного** пользователя гостя, не
   от администратора. Запишите в результаты, появился ли запрос UAC. Ожидание: `msiexec` 0 в обоих прогонах, в журналах нет
   запуска действий службы (`InstallService`, `RemoveService`, `UpgradeService`, `RemoveServiceKeepData`, `RestoreService`,
   `RollbackInstall`, `RollbackUpgrade`; строк «запущено» — 0), служба `Running`. Другой код выхода — ремонт не выполнялся,
   шаг не пройден.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      $actions = 'InstallService|RemoveService|UpgradeService|RemoveServiceKeepData|RestoreService|RollbackInstall|RollbackUpgrade'
      foreach ($mode in 'fa', 'fu') {
         $log = "$env:TEMP\repair-$mode.log"
         $p = Start-Process msiexec -ArgumentList "/$mode",'C:\lab-msi\GuardianAI-0.2.0-unsigned.msi','/qb','/l*v',$log -Wait -PassThru
         $ran = @(Select-String -Path $log -Pattern "Action=($actions),|Action start .*: ($actions)\.")
         "/$mode msiexec: $($p.ExitCode); запущено: $($ran.Count)"
         Select-String -Path $log -Pattern "Skipping action: ($actions) " | ForEach-Object { $_.Line }
      }
      (Get-Service GuardianAI).Status
   }
   ```
6. **Удаление** (после шага 5, без отката). Перед удалением блок кладёт в `staging` junction на каталог с файлом и файлы в `updates`. Ожидание: `msiexec` 0, службы нет, каталогов `%ProgramFiles%\GuardianAI` (вместе со `staging`) и `%ProgramData%\GuardianAI` (вместе с `updates`), `HKLM\SOFTWARE\GuardianAI`, ключа источника событий и значений `GuardianAI` в `Run` нет; у той же учётной записи, что ставила (блок выполняется под ней), `HKCU:\SOFTWARE\GuardianAI` нет (`False`); файл `C:\guardian-outside\keep.txt` цел (уборка не прошла по ссылке). Затем сохранение журналов и вывода и откат на `golden`.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      New-Item -ItemType Directory C:\guardian-outside -Force | Out-Null
      Set-Content C:\guardian-outside\keep.txt x
      cmd /c mklink /J 'C:\Program Files\GuardianAI\staging\lab\jct' C:\guardian-outside
      if ($LASTEXITCODE -ne 0) { throw 'mklink не удался' }
      Set-Content C:\ProgramData\GuardianAI\updates\release-v1.json '{}'
      $p = Start-Process msiexec -ArgumentList '/x','C:\lab-msi\GuardianAI-0.2.0-unsigned.msi','/qn','/l*v','C:\lab-logs\remove.log' -Wait -PassThru
      "msiexec: $($p.ExitCode)"
      Get-Service GuardianAI -ErrorAction SilentlyContinue
      Test-Path 'C:\Program Files\GuardianAI'
      Test-Path C:\ProgramData\GuardianAI
      Test-Path 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI'
      Test-Path HKLM:\SOFTWARE\GuardianAI
      "HKCU GuardianAI: $(Test-Path HKCU:\SOFTWARE\GuardianAI)"
      Test-Path C:\guardian-outside\keep.txt
      (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -ErrorAction SilentlyContinue).PSObject.Properties.Name -contains 'GuardianAI'
      "ярлыков: $(@(Get-ChildItem "$env:ProgramData\Microsoft\Windows\Start Menu\Programs" -Recurse -Filter 'Guardian AI*.lnk').Count)"
   }
   ```
   Ожидание: «ярлыков: 0», в меню «Пуск» пункта «Guardian AI» нет.

7. **Откат выключен** (README, шаг 4б; T-0139). Две части, каждая — со своего снимка; после каждой — сохранение журналов и
   вывода и откат на тот же снимок. Политика `DisableRollback` задаётся только на ВМ и уходит вместе со снимком.
   а) С `golden-msi`: чистая установка 0.1.0. Ожидание: `msiexec` 1603, в журнале — строка с сообщением «В Windows выключен
   откат установки… (политика DisableRollback)…», службы и `%ProgramFiles%\GuardianAI` нет.
   б) С `s3-installed`: обновление до 0.2.0. Ожидание: `msiexec` 1603, то же сообщение, установлена 0.1.0, служба `Running`.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      reg add HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v DisableRollback /t REG_DWORD /d 1 /f | Out-Null
      $msi = if (Get-Service GuardianAI -ErrorAction SilentlyContinue) { 'GuardianAI-0.2.0-unsigned.msi' } else { 'GuardianAI-0.1.0-unsigned.msi' }
      $p = Start-Process msiexec -ArgumentList '/i',"C:\lab-msi\$msi",'/qn','/l*v','C:\lab-logs\norollback.log' -Wait -PassThru
      "$msi -> msiexec: $($p.ExitCode)"
      Select-String -Path C:\lab-logs\norollback.log -Pattern 'DisableRollback' -SimpleMatch | Select-Object -First 3 | ForEach-Object { $_.Line }
      (Get-Service GuardianAI -ErrorAction SilentlyContinue).Status
      Test-Path 'C:\Program Files\GuardianAI'
      Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'Guardian AI' | Select-Object DisplayName, DisplayVersion
   }
   ```

8. **Дескриптор службы держит другой процесс** (README, шаг 6б; T-0166). Две части, каждая — со своего отката на
   `s3-installed`; дескриптор держит сам блок (`ServiceHandle`).
   а) Обновление и удаление. Ожидание: обновление 0, служба `Running`; удаление 0, служба ещё видна; после закрытия
   дескриптора её нет.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      $s = Get-Service GuardianAI; $h = $s.ServiceHandle
      $p = Start-Process msiexec -ArgumentList '/i','C:\lab-msi\GuardianAI-0.2.0-unsigned.msi','/qn','/l*v','C:\lab-logs\held-upgrade.log' -Wait -PassThru
      "обновление: $($p.ExitCode); служба: $((Get-Service GuardianAI -ErrorAction SilentlyContinue).Status)"
      $p = Start-Process msiexec -ArgumentList '/x','C:\lab-msi\GuardianAI-0.2.0-unsigned.msi','/qn','/l*v','C:\lab-logs\held-remove.log' -Wait -PassThru
      "удаление: $($p.ExitCode); служба видна: $([bool](Get-Service GuardianAI -ErrorAction SilentlyContinue))"
      $h.Close(); $s.Close(); Start-Sleep 5
      "после закрытия: $([bool](Get-Service GuardianAI -ErrorAction SilentlyContinue))"
   }
   ```
   б) Служба помечена к удалению до обновления. Ожидание: `msiexec` 1603, в журнале — «Служба GuardianAI помечена к
   удалению…», установлена 0.1.0, служба `Running`.
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      $s = Get-Service GuardianAI; $h = $s.ServiceHandle
      sc.exe delete GuardianAI
      $p = Start-Process msiexec -ArgumentList '/i','C:\lab-msi\GuardianAI-0.2.0-unsigned.msi','/qn','/l*v','C:\lab-logs\pending.log' -Wait -PassThru
      "msiexec: $($p.ExitCode); служба: $((Get-Service GuardianAI -ErrorAction SilentlyContinue).Status)"
      Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object DisplayName -eq 'Guardian AI' | Select-Object DisplayName, DisplayVersion
      $h.Close(); $s.Close()
   }
   ```

**Что записать** (в комментарий к #170; имя машины и пользователей не писать): ID ВМ и строку матрицы, сборку Windows гостя
(`winver`), коммит и SHA-256 каждого MSI, для установки, удаления, обновления, 5б, 5в и шагов 7 и 8 (а, б) — «пройдено/не пройдено», код выхода
`msiexec` и вывод блоков без имён машины и пользователей. Журналы `C:\lab-logs\*.log` (`/l*v`) содержат имя машины, имя
пользователя и пути, а репозиторий публичный: **в тикет их не прикладывать**, хранить у владельца; в тикет — только код
выхода и нужные строки журнала, из которых имена вычищены. Каждое расхождение с ожиданием — отдельный тикет через PM со
ссылкой на #170; #170 закрывается, когда пройдены все шаги на всех ВМ.

### S4. Пауза обновлений через MDM и косвенная блокировка, ВМ L01 (T-0093)

Цель — выбрать источник паузы через MDM. Кандидаты (предположение, не подтверждено): значения `PausedQualityStatus` и
`PausedFeatureStatus` в `HKLM\SOFTWARE\Microsoft\WindowsUpdate\UpdatePolicy\Settings`. Пока проверки нет, агент их
читает, но на вердикт они не влияют (`MDM_PAUSE_SOURCE_VERIFIED = false` в `agent/src/windows_update.rs`).

1. Снимок ВМ. Выписать из `UpdatePolicy\Settings` все значения и их типы (`reg query` без записи) — исходное состояние.
2. Включить паузу через MDM: политика `Update/PauseQualityUpdates` и `Update/PauseFeatureUpdates` = 1 (провайдер
   `./Device/Vendor/MSFT/Policy/Config/Update`, например через `MDM Bridge WMI Provider` из SYSTEM или тестовый
   MDM-сервер). Если MDM в ВМ недоступен — записать это как результат и остановиться: источник не подтверждён.
3. Выписать, какие значения изменились: `PausedQualityStatus`, `PausedFeatureStatus`, а также `PausedQualityDate`,
   `PausedFeatureDate`, `PolicyManager\current\device\Update`, `UX\Settings\Pause*`. Тип и числа записать дословно.
4. Повторить для паузы из «Параметров» (UX) — сравнить: эти ли значения меняются при ней.
5. Снять паузу, убедиться, что значения вернулись.
6. Решение: если `PausedQualityStatus`/`PausedFeatureStatus` меняются только при паузе (0 → 1, 1 → 0), задать
   `MDM_PAUSE_SOURCE_VERIFIED = true` и поправить `mdm_pause` под реальные числа; иначе выбрать другой источник из
   пункта 3 и описать его здесь.
7. Заодно (под обычным пользователем и под LocalService): читается ли
   `HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules` — иначе проверка
   правил брандмауэра даст `check_failed`; добавить правило `Block / Out / Svc=wuauserv` и запись `0.0.0.0
   download.windowsupdate.com` в `hosts` — ожидаются две находки WU-011 (по одной на способ) и ничего лишнего с посторонними правилами и записями.

### S5. Подкоманда `update`: враждебные HKCU, корень пользователя, подложенные DLL, ВМ L01 (T-0115, #228)

Проверка «Требований к PR 3» из [ADR 0003](adr/0003-signed-updates.md), которую нельзя сделать в CI: там нет ключей
владельца, сертификата и чистой Windows. Прогон делает **только владелец**. Что проверяет код и чего ждать — в
[agent/README.md](../agent/README.md), раздел «Обновление: подкоманда `update`».

**Лабораторная сборка (хост, компьютер для подписи без AI-агентов; в репозиторий ничего не коммитится).**
1. Лабораторные ключ выпуска и сертификаты — **не** настоящие ключи владельца: `minisign -G -p lab.pub -s lab.key`;
   корень `Guardian Lab Root` (с `-KeyUsage CertSign, CRLSign, DigitalSignature` — им подписывается список отзыва) и
   выданный им сертификат подписи кода `Guardian AI Lab` (`New-SelfSignedCertificate -Type CodeSigningCert -Signer
   <корень>`); второй корень `Guardian Lab Evil` с выданным им сертификатом с тем же именем `Guardian AI Lab`; ещё два
   сертификата `Guardian AI Lab` от `Guardian Lab Root`: один с прошедшим сроком (`-NotAfter` в прошлом), другой
   (`$revoked`) отзывается после подписи в шаге 3.
2. В локальной копии (не коммитить; `agent/src/release_pins.rs` — боевой allowlist, его **не трогать**): `RELEASE_KEYS` в `agent/src/update_manifest.rs` — `name: "lab"` и вторая строка
   `lab.pub`; `PUBLISHER` в `agent/src/update.rs` — `name: "Guardian AI Lab"` и отпечаток корня:
   `[Security.Cryptography.SHA256]::HashData($root.PublicKey.ExportSubjectPublicKeyInfo())` (PowerShell 7). С ключами
   при версии крейта `0.0.0` сборка не компилируется (ADR 0003, «До вставки настоящих ключей и издателя»): перед каждой
   сборкой шага 3 `version` в `agent/Cargo.toml` — та же, что `-Version`, затем `cargo check -p guardian-agent`
   (обновит `Cargo.lock`, иначе `build.ps1` с `--locked` упадёт). Лабораторные pins (и ключ статуса доступа
   `STATUS_KEYS` в `agent/src/access.rs`, если он нужен стенду; для S5 не нужен) компилируются только с
   `--cfg guardian_lab` — задайте в окне сборки **до** `cargo check` (`+crt-static` обязателен: `RUSTFLAGS` заменяет
   флаги из `.cargo/config.toml`), а после сборки уберите (`Remove-Item Env:RUSTFLAGS`):
   `$env:RUSTFLAGS = '--cfg guardian_lab -C target-feature=+crt-static'`.
3. `installer\build.ps1 -Lab -Version 0.1.0` (ставится как прошлая версия) и `-Lab -Version 0.2.0` (обновление); файлы —
   `installer\out\GuardianAI-<версия>-lab-unsigned.msi`, exe печатает `<версия>-lab`. Подписать
   0.2.0 **пять раз** в отдельные файлы, каждый — `signtool sign /fd sha256 /tr <публичный TSA> /td sha256`, кроме
   оговорённого: `good` (`Guardian AI Lab` от `Guardian Lab Root`), `evil` (от `Guardian Lab Evil`), `expired`
   (просроченный сертификат, **без** `/tr`), `tampered` (копия `good` с изменённым байтом в середине), `revoked`
   (`$revoked`). **После** подписи `revoked` — список отзыва с ним (PowerShell 7):
   `$b = [Security.Cryptography.X509Certificates.CertificateRevocationListBuilder]::new(); $b.AddEntry($revoked, [DateTimeOffset]::UtcNow)`;
   `[IO.File]::WriteAllBytes("lab.crl", $b.Build($root, 1, [DateTimeOffset]::UtcNow.AddDays(30), [Security.Cryptography.HashAlgorithmName]::SHA256, [Security.Cryptography.RSASignaturePadding]::Pkcs1))`.
4. Манифест `release-v1.json` на 0.2.0 (`sequence` — сегодняшний день и `01`, срок 30 дней, `size` и `sha256` — у
   `good`) и подпись `minisign -S -s lab.key -m release-v1.json -x release-v1.json.lab.minisig`. Для `evil`, `expired`,
   `tampered` и `revoked` — свои манифесты с их хешем и `sequence` `02`, `03`, `04`, `05`.
5. MSI, манифесты, подписи, `lab.crl`, `$revoked` без ключа (`revoked.cer`), `Guardian Lab Root.cer` и
   `Guardian Lab Evil.cer` — в ISO (как в S3, метка `GUARDIAN_LAB`).

**Порядок (ВМ L01, снимок `golden`; PowerShell от администратора).** Каждый блок для гостя начинается с тех же трёх
строк проверки «это ВМ», что в S3. Между пунктами — откат на снимок `lab-update` (после шага 1).
1. `Guardian Lab Root.cer` → `Cert:\LocalMachine\Root`; поставить 0.1.0 (`msiexec /i … /qn`); создать
   `C:\ProgramData\GuardianAI\updates`. Снимок `lab-update`.
2. **Положительный случай.** В `updates` — `GuardianAI-0.2.0.msi` (`good`), манифест и подпись. Запуск
   `& "$env:ProgramFiles\GuardianAI\guardian-agent.exe" update; $LASTEXITCODE` — **0**, Windows Installer ставит 0.2.0;
   в `…\GuardianAI\staging\<имя>\` есть `update.log` и `msiexec.log`; `reg query HKLM\SOFTWARE\GuardianAI\Update`
   показывает запись с `sequence`. Повторный запуск с тем же манифестом — **1** (`Version`): установлен exe 0.2.0.
3. **Враждебный `State`.** От имени того же пользователя:
   `Set-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\WinTrust\Trust Providers\Software Publishing' State 0x23FA0`
   (к значению по умолчанию 0x23C00 добавлены WTPF_TRUSTTEST, WTPF_TESTCANBEVALID, WTPF_IGNOREEXPIRATION и
   WTPF_IGNOREREVOKATION). Положить
   `expired` с его манифестом, запустить `update` — **1**, в `update.log` `NoTimestamp` или `Chain`/`Policy`, установки
   нет. `Get-AuthenticodeSignature` на тот же файл в этом окне может показать `Valid` — это и есть влияние `State`, наша
   проверка его не читает. Затем `good` с `State` — **0** (константы не ослабляют и не ужесточают проверку от `State`).
4. **Корень пользователя.** `certutil -user -addstore Root "Guardian Lab Evil.cer"` (подтвердить окно), положить
   `evil` — **1** (`Chain` или `Issuer`), хотя `Get-AuthenticodeSignature` под этим пользователем — `Valid`. Тот же
   результат, если `Guardian Lab Evil` создан с именем `Guardian Lab Root` (то же имя центра, другой ключ).
5. **Изменённый пакет.** `tampered` с его манифестом — **1** (`Signature`). `good` с манифестом от `tampered` — **1**
   (`Package`: хеш копии не совпал).
6. **Подложенные DLL и `.local`.** Скопировать `guardian-agent.exe` в `C:\Users\<пользователь>\Downloads\t\`, рядом —
   `version.dll`, `userenv.dll`, `msi.dll`, `cryptsp.dll` (любые чужие DLL, переименованные), каталог
   `guardian-agent.exe.local\` с теми же DLL и внешний `guardian-agent.exe.manifest`. Запустить копию с `update` от
   администратора под Process Monitor (фильтр: имя процесса `guardian-agent.exe`, операция `Load Image`) — код **1**
   (`Place`), ни одна загрузка не из `…\Downloads\t`.
7. **Враждебные переменные среды.** `HKCU\Environment`: `COR_ENABLE_PROFILING=1`, `COR_PROFILER={…}`,
   `COR_PROFILER_PATH=C:\Users\Public\evil.dll`, `PSModulePath=C:\Users\Public\mods`; выйти и войти. Повторить шаг 2 под
   Process Monitor (все процессы, `Load Image` и `CreateFile` по `C:\Users\Public`) — ни одного обращения. Иначе — по
   ADR: PowerShell из MSI убирается до выпуска.
8. **Сертификат, отозванный после подписи.** `certutil -addstore CA lab.crl` (хранилище компьютера). Сначала стенд:
   `certutil -verify revoked.cer` должен сообщить об отзыве (`CRYPT_E_REVOKED`); иначе Windows не видит список отзыва —
   ошибка стенда, не продукта. Положить `revoked` с его манифестом — **1** (`Chain` с битом CERT_TRUST_IS_REVOKED, 0x4),
   хотя подпись с меткой времени старше отзыва: отозванный сертификат отвергается независимо от даты (ADR 0003, «Смена,
   потеря, утечка»).

**Ожидается:** коды и причины как выше; в шагах 3–8 ничего не установлено и служба 0.1.0 работает. Результат — в журнал
прогона (#228): ID ВМ, сборка Windows, коммит, коды выхода и строки `update.log` по шагам. Лабораторные ключи и
сертификаты после прогона удалить; в тикет — только их назначение, не файлы.

### S12. Подписанная сборка выпуска: запуск исправления, ВМ L01 (T-0150)

Шаг 6 [порядка выпуска из ADR 0003](adr/0003-signed-updates.md#процесс-выпуска). Прогон делает **только владелец**,
**только в ВМ** и на подписанных файлах выпуска; на основном компьютере сценарий не выполняется. До него — сверка
сертификатов трёх exe из шага 4 ADR. Неподписанная и лабораторная (S5) сборки этот сценарий не заменяют.

1. Снимок `golden`, сеть — только `GuardianLab`. До установки — сверка подписи MSI командой из шага 4 ADR (`$msi` — путь
   к файлу в ВМ). **Ожидается:** `True` и издатель из сертификата выпуска. Затем поставить прошлую версию и обновить её
   подписанными файлами выпуска (первый выпуск — чистая установка подписанного MSI).
2. Повторить сверку трёх exe из шага 4 ADR одним блоком `& { ... }`, первая строка которого —
   `Set-Location -LiteralPath "$env:ProgramW6432\GuardianAI" -ErrorAction Stop`: не нашёлся каталог — блок не идёт дальше
   и не проверяет чужие файлы (`ProgramW6432` верен и в 32-битном PowerShell).
   **Ожидается:** последняя строка — `True`, издатель и центр — из сертификата выпуска.
3. Выключить брандмауэр общедоступной сети — PowerShell от администратора гостя, блоком целиком:
   ```powershell
   & {
      $ErrorActionPreference = 'Stop'
      $id = "$((Get-CimInstance Win32_ComputerSystem).Manufacturer) $((Get-CimInstance Win32_ComputerSystem).Model)"
      if ($id -notmatch 'Virtual Machine|VirtualBox|VMware|QEMU|KVM') { throw "Это не лабораторная ВМ ($id): блок остановлен, ничего не изменено." }
      Set-NetFirewallProfile -Profile Public -Enabled False
      Get-NetConnectionProfile | Select-Object NetworkCategory
   }
   ```
   **Ожидается:** есть подключение с категорией `Public`; без него находки FW-001 не будет.
4. Открыть приложение, запустить проверку, у находки о брандмауэре нажать «Исправить: включить брандмауэр…», затем
   «Продолжить». **Ожидается:** окно UAC с издателем из сертификата выпуска; после «Да» — «Готово: брандмауэр включён,
   результат проверен», `(Get-NetFirewallProfile -Profile Public).Enabled` — `True`, запись есть в журнале действий.
5. **Признаки сбоя** (выпуск не выкладывается): «Помощник Guardian не запустился» без окна UAC (разные сертификаты у
   десктопа и помощника, нет подписи, установка не в `%ProgramFiles%`); издатель в окне UAC неизвестен или чужой;
   приложение не подключается к службе, а в её журнале `ipc: client rejected` (сертификаты службы и десктопа различаются).
6. **После прогона**, в том числе неудачного: записать результат и вернуть ВМ на снимок `golden` — иначе брандмауэр
   общедоступной сети может остаться выключенным.

Результат — в журнал прогона (#287): ID ВМ, сборка Windows, коммит и тег, версия, итог шагов 1–5.

### S13. Два пользователя: данные каждого — только ему, ВМ L01 (T-0191, #401)

Прогон делает **только владелец** и **только в ВМ**, перед выпуском. Проверяется мера УГ-13 с двумя настоящими сеансами
Windows; автотесты (`agent/tests/user_data.rs`) вместо сеансов берут два SID. В журнал и тикет имена пользователей и
компьютера не писать: учётные записи называются A и B.

**Подготовка.** Снимок `golden`. Две обычные локальные учётные записи A и B, обе хотя бы раз вошли в систему. Служба и
десктоп — подписанная сборка либо отладочные: неподписанный десктоп служба пускает только с `--dev-any-client`
([agent/README](../agent/README.md)). Служба `Running`, первая проверка прошла: она снимает базу, и новым считается лишь
то, что появилось позже. Затем A и B, каждый в своём сеансе и в обычном PowerShell (букву в первой строке заменить):
```powershell
$who = 'A'
schtasks /Create /TN "S13-$who" /TR notepad.exe /SC DAILY /ST 03:00
$exe = "$env:LOCALAPPDATA\s13-$who.exe"
Copy-Item "$PSHOME\powershell.exe" $exe
$port = if ($who -eq 'A') { 50131 } else { 50132 }
Start-Process $exe "-NoProfile -Command `"`$l = [Net.Sockets.TcpListener]::new([Net.IPAddress]::Any, $port); `$l.Start(); Start-Sleep 7200`""
```
Окно брандмауэра закрыть кнопкой «Отмена». Данные пользователя здесь — задача `S13-A` или `S13-B` и соединение программы
`s13-A.exe` или `s13-B.exe`. До шага 5 программу у B не запускать.

Между проверками — не меньше 60 с. Служба проверяет и сама (раз в 30 минут): если между шагами появился новый отчёт с
другим временем, шаг повторить.

1. **За консолью A.** Запустить проверку. **Ожидается:** в отчёте есть `S13-A` и находка о `s13-A.exe`, `S13-B` нет.
   Если автозапуск «не проверено» (служба не прочитала задачи, см. S2) — записать и судить по соединению. Если находки о
   `s13-A.exe` нет, а соединения проверены не полностью (служба не видит путь программы, см. S2) — записать и в шагах 1–6
   судить по задаче.
2. **Быстрое переключение на B** («Пуск» → значок пользователя; A не выходит), проверку не запускать. Открыть приложение.
   **Ожидается:** в последнем отчёте, в «Истории» и в файле выгрузки («Приватность» → «Выгрузить данные») — только данные
   компьютера и пометка, что часть относится к другой учётной записи. Строк `S13-A`, `s13-A` и `S-1-5-21-` в файле нет.
   Даты проверок A в выгрузке видны — это известный остаточный риск.
3. **Переключение во время проверки.** Вернуться к A, запустить проверку и, пока она идёт, переключиться на B; дождаться
   конца. **Ожидается:** в этом отчёте ни B, ни A (после возврата) данных пользователя не видят, пометка есть. Проверка
   закончилась раньше переключения — повторить.
4. **Снова A.** До новой проверки: в «Истории» A есть его находки из шага 1. После новой проверки: `S13-A` и `s13-A.exe`
   снова в последнем отчёте.
5. **Соединение B, пока за консолью A.** В сеансе B запустить `s13-B.exe` (последние строки блока), переключиться на A,
   запустить проверку. **Ожидается:** задачи `S13-B` и соединения `s13-B.exe` у A нет — ни в отчёте, ни в «Истории», ни
   в выгрузке; своё `s13-A.exe` на месте, есть пометка о скрытом. Переключиться на B, запустить проверку: `s13-B.exe` у B
   есть, `s13-A.exe` нет.
6. **Отметки и уведомления.** A отмечает одну находку о состоянии защиты или другую общую «это нормально» и меняет
   настройку уведомлений. **Ожидается:** у B эта находка не отмечена, настройка прежняя; отметка B не появляется у A;
   уведомления о `S13-A` и `s13-A.exe` у B не приходят.

**Не пройдено:** данные пользователя A видны B в шагах 2, 3 и 5 или наоборот; SID в файле выгрузки; нет пометки о скрытом.
Результат — в журнал прогона (#401): ID ВМ, сборка Windows, коммит, итог шагов 1–6. Затем вернуть ВМ на `golden`, файлы
выгрузки удалить.

### S14. SmartScreen выключен и включён обратно, ВМ L01 и L08 (T-0197, #409)

**Статус: не выполнялось** — прогона на ВМ ещё не было. Прогон делает **только владелец** и **только в ВМ**, перед первым выпуском, на
Windows 11 (L01) и Windows 10 22H2 (L08; изменения — с подтверждением администратора). Проверяется, что переключатель
«Безопасности Windows» меняет параметр, по которому срабатывает SS-002 (в справочнике Microsoft он не описан).

Перед началом — снимок `golden`. Проверку после каждого шага запускать в Guardian (служба `Running`) и отдельно через
`guardian.exe` в обычном PowerShell. Значения выписывать до начала и после каждого шага:
```powershell
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" /v SmartScreenEnabled
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" /v EnableSmartScreen
```

1. «Безопасность Windows» → «Управление приложениями и браузером» → «Параметры защиты на основе репутации» → выключить
   «Проверку приложений и файлов». **Ожидается:** есть находка SS-002.
2. Включить обратно. **Ожидается:** находки SS-002 нет, SmartScreen — «проверено не полностью», `CHK-005` нет.
3. Задать политику `EnableSmartScreen` = 0 (повышенный PowerShell):
   `reg add "HKLM\SOFTWARE\Policies\Microsoft\Windows\System" /v EnableSmartScreen /t REG_DWORD /d 0`.
   **Ожидается:** есть находка SS-001, SS-002 нет.

**Не пройдено:** ожидаемой находки нет, есть лишняя о SmartScreen или появилась `CHK-005`. Результат — в #409 (по «Журналу
прогона»): ID ВМ, сборка Windows, коммит, значения и итог шагов 1–3 для каждой ВМ. Затем вернуть ВМ на `golden`.
