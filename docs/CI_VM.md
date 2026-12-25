# ВМ CI для теста службы и сборки установщика (Windows)

Отдельная ВМ Hyper-V с self-hosted раннером для заданий `agent-windows` и `installer`. Перед каждым прогоном хост
возвращает её к чистому снимку. Правила и ограничения — [TEST_POLICY](TEST_POLICY.md), правило 5, «Исключение — ВМ CI
со снимком». Это **не** лабораторная ВМ из [TEST_LAB](TEST_LAB.md): раннеру нужен интернет. EICAR, сторонний
антивирус и лабораторные сценарии здесь запрещены.

> Статус: инструкция и скрипты ещё не проверены на живой ВМ (issue #266, шаг 2). Расхождения при развёртывании —
> комментарием в issue.

## Как устроено

| Где | Что хранится | Чего там нет |
|---|---|---|
| Хост | fine-grained токен только на этот репо (DPAPI), случайный пароль гостевого `ghrunner` (DPAPI), снимок `clean`, [host-cycle.ps1](../tests/ci-vm/host-cycle.ps1) | — |
| ВМ `ci-W01` | инструменты сборки, распакованный раннер **без регистрации**, хук против форков, маркер ВМ CI | учётных данных хоста, токена GitHub, токена регистрации раннеров |

Цикл (`host-cycle.ps1`, на хосте):

1. Выключает ВМ и откатывает её к снимку `clean`. Так начинается **каждый** прогон, поэтому прерванный прогон
   следов не оставляет.
2. Проверяет изоляцию: один адаптер на коммутаторе `GuardianCI`, ACL Deny на частные диапазоны IPv4 и IPv6, службы
   интеграции Guest Service Interface, KVP и VSS выключены, расширенный сеанс выключен.
3. Создаёт одноразовую JIT-конфигурацию раннера (`POST repos/y5dev/guardian-ai/actions/runners/generate-jitconfig`).
   Она годится на одно задание. Токен регистрации в ВМ не попадает.
4. Запускает ВМ и через PowerShell Direct (канал хост → гость) запускает `run.cmd --jitconfig`. Раннер берёт одно
   задание и завершается. Из гостя на хост возвращается только код выхода целым числом, всё прочее отбрасывается.
5. Выключает ВМ, откатывает к снимку и удаляет запись раннера, если она осталась.

## 1. Сеть (на хосте, один раз)

Внутренний коммутатор с NAT: в интернет выйти можно, к хосту и локальной сети — нельзя (ACL порта ВМ, шаг 2). Default
Switch и внешний коммутатор не используются. В Windows может быть только одна сеть WinNAT: если `Get-NetNat` что-то
выводит, обсудите это в issue, прежде чем продолжать.

```powershell
$sw = 'GuardianCI'; $if = "vEthernet ($sw)"
New-VMSwitch -Name $sw -SwitchType Internal
New-NetIPAddress -InterfaceAlias $if -IPAddress 172.31.66.1 -PrefixLength 24
Disable-NetAdapterBinding -Name $if -ComponentID ms_tcpip6   # без IPv6: link-local до хоста закрыт
New-NetNat -Name $sw -InternalIPInterfaceAddressPrefix 172.31.66.0/24
```

Если подсеть `172.31.66.0/24` пересекается с вашей сетью, выберите другую из `172.16.0.0/12`. Если в вашей локальной
сети есть публичные адреса, добавьте их в ACL на шаге 2.

## 2. ВМ (на хосте)

Windows 11 Pro/Enterprise или Windows Server 2025, x64. Ресурсы — от 4 vCPU, 8 ГБ ОЗУ и 128 ГБ диска.

```powershell
$vm = 'ci-W01'; $sw = 'GuardianCI'
New-VM -Name $vm -Generation 2 -MemoryStartupBytes 8GB -NewVHDPath "D:\vm\$vm.vhdx" -NewVHDSizeBytes 128GB -SwitchName $sw
Set-VMProcessor $vm -Count 4
Set-VM $vm -AutomaticCheckpointsEnabled $false -CheckpointType Standard
Set-VMKeyProtector -VMName $vm -NewLocalKeyProtector; Enable-VMTPM -VMName $vm   # нужно для Windows 11
Add-VMDvdDrive -VMName $vm -Path 'D:\iso\windows.iso'
# Guest Service Interface, Key-Value Pair Exchange, VSS: по Id, имена служб интеграции локализованы.
$off = '6C09BB55-D683-4DA0-8931-C9BF705F6480', '2A34B1C2-FD73-4043-8A5B-DD2159BC743F', '5CED1297-4598-4915-A5FC-AD21BB4D02A4'
Get-VMIntegrationService -VMName $vm | Where-Object { $off -contains ($_.Id -split '\\')[-1] } | Disable-VMIntegrationService
Get-VMIntegrationService -VMName $vm | Format-Table Name, Enabled, Id   # три из них — Enabled = False
Set-VMHost -EnableEnhancedSessionMode $false
foreach ($r in '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fe80::/10', 'fc00::/7') {
    Add-VMNetworkAdapterAcl -VMName $vm -RemoteIPAddress $r -Direction Both -Action Deny
}
```

ACL закрывает и шлюз `172.31.66.1`, то есть сам хост. Трафик в интернет проходит: его адрес назначения публичный.
Heartbeat, Shutdown и Time Synchronization остаются включёнными: без них хост не видит состояние гостя, не может
корректно его выключить, а часы гостя расходятся (TLS к GitHub). Если `host-cycle.ps1` пишет «не найдена по Id»,
сверьте Id с выводом `Format-Table` и сообщите в issue.

Установите Windows через VMConnect в базовом режиме и создайте локального администратора для установки. В госте
задайте статический адрес:

```powershell
New-NetIPAddress -InterfaceAlias Ethernet -IPAddress 172.31.66.2 -PrefixLength 24 -DefaultGateway 172.31.66.1
Set-DnsClientServerAddress -InterfaceAlias Ethernet -ServerAddresses 1.1.1.1, 9.9.9.9
```

Затем установите обновления Windows.

## 3. Учётные данные (на хосте)

Оба файла зашифрованы DPAPI: прочитает их только ваша учётная запись на этом хосте. В репо и в ВМ они не попадают.

**Пароль `ghrunner`**, учётной записи раннера в госте, — случайный. Его генерирует хост, вы его не видите и не
вводите. Он нигде больше не используется: ни для других учётных записей, ни для других машин и сервисов. По нему
хост входит в гостя через PowerShell Direct.

```powershell
New-Item -ItemType Directory -Force "$env:LOCALAPPDATA\GuardianCI" | Out-Null
$b = New-Object byte[] 32; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b)
$pw = ConvertTo-SecureString ([Convert]::ToBase64String($b) + 'aA1-') -AsPlainText -Force; Remove-Variable b
New-Object PSCredential 'ci-W01\ghrunner', $pw | Export-Clixml "$env:LOCALAPPDATA\GuardianCI\guest-cred.xml"
```

**Токен GitHub для цикла** — только fine-grained personal access token:
- Repository access → «Only select repositories» → `y5dev/guardian-ai`, только он;
- Repository permissions → «Administration: Read and write» (нужно для `generate-jitconfig` и удаления раннера),
  остальные права не выдавать;
- срок действия — задать (например, 90 дней) и перевыпускать по истечении.

Классический токен и основной вход `gh` владельца для цикла не используйте: `host-cycle.ps1` берёт токен только из
этого файла.

```powershell
Read-Host -AsSecureString 'Fine-grained токен ВМ CI' | Export-Clixml "$env:LOCALAPPDATA\GuardianCI\gh-token.xml"
```

## 4. Образ (в госте)

Скопируйте скрипт в ВМ через PowerShell Direct, указав администратора, созданного при установке:

```powershell
$s = New-PSSession -VMName ci-W01 -Credential (Get-Credential)
Copy-Item tests\ci-vm\guest-setup.ps1 -ToSession $s -Destination C:\guest-setup.ps1; Remove-PSSession $s
```

В VMConnect откройте Windows PowerShell от администратора:

```powershell
powershell -ExecutionPolicy Bypass -File C:\guest-setup.ps1
```

При первом запуске скрипт переименует машину в `ci-W01`. Перезагрузите ВМ и запустите скрипт снова. Он ставит Git,
PowerShell 7, .NET SDK 8, MSVC Build Tools, Rust (тулчейн из `rust-toolchain.toml`) и хук против заданий из форков.
Затем он создаёт администратора `ghrunner` с временным случайным паролем, распаковывает раннер (без регистрации) и
кладёт маркер `C:\ProgramData\GuardianCI\ci-vm.marker`: каталог и файл не ссылки, владелец — «Администраторы»,
ACL — только «Администраторы» и SYSTEM. Раннер и `rustup-init` сверяются с закреплёнными SHA-256. Свежие версии и
хеши берите так:

```powershell
gh api repos/actions/runner/releases/latest --jq '.tag_name, (.assets[]|select(.name|test("win-x64-[0-9.]+\\.zip$"))|.digest)'
curl.exe -s https://static.rust-lang.org/rustup/release-stable.toml   # version = …
curl.exe -s https://static.rust-lang.org/rustup/archive/<версия>/x86_64-pc-windows-msvc/rustup-init.exe.sha256
```

Затем задайте `ghrunner` пароль из шага 3 — с хоста, через PowerShell Direct под администратором, созданным при
установке:

```powershell
$pw = (Import-Clixml "$env:LOCALAPPDATA\GuardianCI\guest-cred.xml").Password
$s = New-PSSession -VMName ci-W01 -Credential (Get-Credential)
Invoke-Command -Session $s -ArgumentList $pw -ScriptBlock { param($p) Set-LocalUser ghrunner -Password $p }
Remove-PSSession $s
```

## 5. Проверка изоляции и снимок

В конце `guest-setup.ps1` выводит `github : True` и `host_gateway : False`. Вручную в госте проверьте ещё адреса из
вашей сети. Каждая команда должна вернуть `False`:

```powershell
Test-NetConnection <IP роутера> -Port 80
Test-NetConnection <IP хоста в локальной сети> -Port 445
```

Если что-то вернуло `True`, снимок не делайте: доработайте ACL (шаг 2). Затем удалите `C:\guest-setup.ps1`, выключите
гостя (`Stop-Computer`) и сделайте снимок на хосте:

```powershell
Checkpoint-VM -Name ci-W01 -SnapshotName clean
```

## 6. Цикл раннера (на хосте)

На хосте нужен `gh`. Токен он получает от `host-cycle.ps1` из файла шага 3 (fine-grained, только этот репо), а не из
вашего входа в `gh`. Пробный запуск — один цикл:

```powershell
powershell -ExecutionPolicy Bypass -File tests\ci-vm\host-cycle.ps1 -Once
```

В GitHub (Settings → Actions → Runners) появится раннер `ci-W01-<время>` с метками `self-hosted, windows, x64,
guardian, guardian-ci-vm`. Если задания нет, раннер ждёт до `-JobTimeoutMinutes` (90 минут), после чего цикл
перезапускается с отката.

Постоянная работа — без `-Once`, задачей планировщика от вашей учётной записи («Выполнять с наивысшими правами», при
входе в систему, перезапуск при сбое). DPAPI-файл из шага 3 читается только этой учётной записью.

## 7. Подключение к CI (решает владелец)

1. Поправить `.github/workflows/ci.yml` (изменения перечислены в PR к #266): `runs-on` у `agent-windows` и
   `installer` — с меткой `guardian-ci-vm`, комментарий про GitHub-hosted — на ВМ CI.
2. В Settings → Actions → General для PR из форков включить «Require approval for all outside collaborators».
3. Переменная репозитория `GUARDIAN_WINDOWS_RUNNER=true` — **только после решения владельца**, когда ВМ развёрнута
   и шаги 1–6 проверены.

**Группа раннеров.** Лучше держать раннер ВМ в отдельной группе, а не в Default, и разрешить группе только workflow
`ci.yml` из защищённой ветки. Но группы раннеров есть только у организаций и enterprise. `y5dev/guardian-ai`
принадлежит личному аккаунту, поэтому JIT-раннер регистрируется в Default (`-RunnerGroupId 1`). Тогда ограничение
держится на метке `guardian-ci-vm`, условии против форков в workflow и хуке раннера. Если репо переедет в организацию:
1. Создайте группу (Organization → Settings → Actions → Runner groups), доступ — только `guardian-ai`.
2. Включите «Restrict to selected workflows» и укажите
   `<организация>/guardian-ai/.github/workflows/ci.yml@refs/heads/develop`. Учтите: прогоны PR используют workflow из
   ветки PR, поэтому такое ограничение оставит их без этого раннера. Это решает владелец.
3. Запускайте `host-cycle.ps1 -RunnerGroupId <id группы>`.

## 8. Обновление снимка

Обновляйте снимок раз в месяц, а также когда меняется `rust-toolchain.toml` или выходит новая версия раннера: при
устаревшей версии раннер обновляется сам на каждом прогоне, и прогоны идут медленнее.

```powershell
Restore-VMCheckpoint -VMName ci-W01 -Name clean -Confirm:$false; Start-VM ci-W01
# в госте: обновления Windows, guest-setup.ps1 с новыми -RunnerVersion/-RunnerSha256/-RustupVersion/-RustupSha256/
# -RustToolchain (пароль ghrunner скрипт не трогает), Stop-Computer
Remove-VMCheckpoint -VMName ci-W01 -Name clean; Checkpoint-VM -Name ci-W01 -SnapshotName clean
```

## Что проверить при первом развёртывании (#266, шаг 2)

- `service_lifecycle.rs` в `agent-windows` выполняется, а не пропускается. Ссылка на прогон — в PR.
- Отмените прогон посередине: следующий проходит зелёным, а шаг «снять остатки службы» ничего не находит.
- `agent-windows` и `installer` зелёные.
- Под `ghrunner` сеанс PowerShell Direct получает права администратора. Это проверяет `host-cycle.ps1`: если прав
  нет, он печатает «код -2» («код -1» — сбой до запуска раннера). Тогда — комментарий в issue, обходы UAC не включать.
