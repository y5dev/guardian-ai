#Requires -RunAsAdministrator
# Устанавливает службу GuardianAI. Требует прав администратора. Использование:
#   powershell -ExecutionPolicy Bypass -File install-service.ps1 -Exe <путь\к\guardian-agent.exe> [-Start] [-KeepData] [-KeepFiles]
# -KeepData — обновление: данные прошлой версии (%ProgramData%\GuardianAI) остаются и принимаются, если создал
# администратор и они не ссылки; без флага существующий каталог — отказ. Любая ошибка после создания службы откатывает
# установку (uninstall-service.ps1): половинчатой установки не остаётся.
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [switch]$Start,
    [switch]$KeepData,
    # Файлы в каталоге установки ведёт MSI (кладёт, убирает и возвращает при откате): при сбое откат их не удаляет.
    [switch]$KeepFiles
)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'

if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "Не найден файл: $Exe" }
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Служба $name уже установлена; сначала uninstall-service.ps1." }

# SID вместо имён — не зависит от локализации Windows: SYSTEM, Администраторы, LocalService, Пользователи.
# Пути — через API, а не переменные среды (их может подменить запустивший процесс).
# Имена файлов в updates (agent/src/update_manifest.rs: манифест, подписи `<манифест>.<ключ>.minisig`, пакет) и их
# временные копии. Тот же шаблон у uninstall-service.ps1 — меняйте вместе.
$UpdatesFiles = '^(release-v1\.json(\.[a-z0-9]{1,16}\.minisig)?|GuardianAI-[0-9]+\.[0-9]+\.[0-9]+\.msi)(\.tmp)?$'
$progDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GuardianAI'
$dataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'GuardianAI'
$logDir = Join-Path $dataDir 'logs'
$reportDir = Join-Path $dataDir 'reports'
# Входящие обновления (ADR 0003): пишет служба, читает подкоманда `update` от администратора. ACL — как у reports.
$updatesDir = Join-Path $dataDir 'updates'

# Предпроверка (до любых изменений): %ProgramData%\GuardianAI не должен существовать — его мог создать заранее обычный
# пользователь (подмена/ссылка). Проверять чужое дерево и доверять ему нельзя, поэтому отказ; удалите вручную
# (uninstall-service.ps1 -PurgeLogs убирает каталог, созданный установщиком).
function Assert-Trusted([string]$p) {
    $item = Get-Item -LiteralPath $p -Force
    $owner = $item.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value  # без Get-Acl: модуль может не загрузиться
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (@('S-1-5-18', 'S-1-5-32-544') -notcontains $owner)) {
        throw "$p создан не администратором или является ссылкой."
    }
}
if (-not $KeepData -and (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue)) {
    throw "$dataDir уже существует; удалите его вручную (uninstall-service.ps1 -PurgeLogs) и повторите."
}

# Каталог с исполняемым файлом защищён: менять его могут только SYSTEM и администраторы (иначе — подмена службы).
$eventKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI'
$createdData = $false
try {
New-Item -ItemType Directory -Force -Path $progDir | Out-Null
& icacls.exe $progDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'icacls: каталог службы' }
$dest = Join-Path $progDir 'guardian-agent.exe'
# Установщик MSI кладёт exe в каталог сам (источник и назначение совпадают) — копировать не нужно.
if ((Resolve-Path -LiteralPath $Exe).Path -ne $dest) { Copy-Item -LiteralPath $Exe -Destination $dest -Force }

# ImagePath в кавычках (защита от unquoted path); New-Service передаёт строку в CreateService как есть.
New-Service -Name $name -BinaryPathName ('"{0}" service' -f $dest) -DisplayName 'Guardian AI' `
    -Description 'Фоновая служба Guardian AI: состояние защиты Windows (только чтение, без сетевых функций).' `
    -StartupType Disabled | Out-Null  # Automatic — последним шагом, когда учётная запись и sidtype уже заданы

# Учётная запись: встроенная LocalService (минимум привилегий). Итоговая модель привилегий — открытый вопрос (docs/ARCHITECTURE.md).
& sc.exe config $name obj= 'NT AUTHORITY\LocalService' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc config obj' }
# Recovery: только перезапуск самой службы; внешних команд (run) нет.
& sc.exe sidtype $name restricted | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sidtype' }
# Проверка результата: ровно RESTRICTED (UNRESTRICTED тоже содержит эту подстроку). Иначе служба получит доступ
# к ресурсам как LocalService — установку прерываем (откат в catch).
if (((& sc.exe qsidtype $name) | Out-String) -notmatch '(?m)^\s*SERVICE_SID_TYPE:\s+RESTRICTED\s*$') { throw 'sidtype службы не RESTRICTED' }
# Явный список прав (ADR 0003, «Часы»): права не из списка Windows убирает из процесса службы при запуске. У LocalService по
# умолчанию есть SeSystemtimePrivilege — взломанная служба «оживила» бы просроченный манифест обновления. Службе хватает
# SeChangeNotifyPrivilege (обход проверки на промежуточных каталогах): IPC узнаёт клиента имперсонацией уровня
# «идентификация», для неё SeImpersonatePrivilege не нужен. Проверка результата — как у sidtype: список не тот → откат.
$ServicePrivileges = 'SeChangeNotifyPrivilege'
& sc.exe privs $name $ServicePrivileges | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc privs' }
$privs = [regex]::Matches(((& sc.exe qprivs $name) | Out-String), 'Se[A-Za-z]+Privilege') | ForEach-Object { $_.Value }
if (($privs -join '/') -cne $ServicePrivileges) { throw "Права службы не те: $($privs -join ', ')" }
& sc.exe failure $name reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc failure' }
# DACL объекта службы: SYSTEM и администраторы — полный доступ; остальные — только чтение состояния
# (без запуска, остановки и смены конфигурации).
$ServiceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
& sc.exe sdset $name $ServiceSddl | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sdset' }

# Каталог журналов: создаётся сразу с защищённым ACL (без окна, когда он доступен обычным пользователям): SYSTEM и
# администраторы — полный доступ, сама служба (её service SID) — запись. Служба каталог не создаёт.
# Каждому каталогу — свой объект: DirectorySecurity.SetAccessControl пишет только изменённые разделы, и после первой
# записи тот же объект для следующих каталогов ничего бы не менял.
$svcSid = (New-Object Security.Principal.NTAccount("NT SERVICE\$name")).Translate([Security.Principal.SecurityIdentifier])
function New-DataSecurity {
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    $flags = 'ContainerInherit,ObjectInherit'
    foreach ($who in 'S-1-5-18', 'S-1-5-32-544') {
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($who)), 'FullControl', $flags, 'None', 'Allow')))
    }
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($svcSid, 'Modify', $flags, 'None', 'Allow')))
    # OWNER RIGHTS (S-1-3-4): владелец файла получает только чтение прав, а не неявные WRITE_DAC/READ_CONTROL. Иначе файл,
    # созданный обычным пользователем при ослабленных правах, остался бы его собственностью, и он вернул бы себе доступ.
    # Службе хватает права Modify для её service SID (ключ restricted-токена); неявные права владельца ей не нужны.
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-3-4')), 'ReadPermissions', $flags, 'InheritOnly', 'Allow')))
    $sec
}
# Источник событий GuardianAI в журнале Application (служба пишет в него запасные записи, см. agent/src/log.rs).
# Ключ наследует ACL родителя (запись — SYSTEM и администраторы). Удаляет его uninstall-service.ps1.
New-Item -Path $eventKey -Force | Out-Null
New-ItemProperty -Path $eventKey -Name EventMessageFile -Value $dest -PropertyType ExpandString -Force | Out-Null
New-ItemProperty -Path $eventKey -Name TypesSupported -Value 7 -PropertyType DWord -Force | Out-Null
if ($KeepData -and (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue)) {
    # Обновление: каталог данных уже есть. Принимаем, только если его создали мы (владелец — администратор, не ссылка).
    Assert-Trusted $dataDir
    foreach ($d in $logDir, $reportDir, $updatesDir) {
        if (Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue) { Assert-Trusted $d } else { [IO.Directory]::CreateDirectory($d, (New-DataSecurity)) | Out-Null }
    }
    # Владелец-администратор ещё не значит «ACL прежний»: заново задаём защищённый DACL на каталоги (logs, reports и updates
    # не ссылки — это проверил Assert-Trusted выше). Внутри них права сбрасываем только у обычных файлов с нашими
    # именами на верхнем уровне: не каталог, не reparse point, ровно одна жёсткая ссылка. Без рекурсии (/T заходит в
    # junction), остальное не трогаем и предупреждаем. Скрипт идёт от SYSTEM, а ссылку создаёт любой пользователь.
    foreach ($d in $dataDir, $logDir, $reportDir, $updatesDir) { (New-Object IO.DirectoryInfo $d).SetAccessControl((New-DataSecurity)) }
    # Учётные данные облака (T-0030, ADR 0004) и статус доступа (T-0160, ADR 0005): права файла не чиним, а удаляем его. Блоб DPAPI машинной области
    # расшифрует любой, кто может прочитать файл, поэтому файл с чужими правами, ссылка или жёсткая ссылка недопустимы;
    # служба просто зарегистрируется заново. Remove-Item удаляет саму ссылку, а не её цель.
    Get-ChildItem -LiteralPath $dataDir -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(cloud-device|access-status)\.bin(\.tmp)?$' } | Remove-Item -Force
    $ours = @{ $logDir = '^(agent|actions)\.log(\.old)?$'; $reportDir = '^(report-[0-9a-f-]{36}|baseline)\.json(\.tmp)?$'; $updatesDir = $UpdatesFiles }
    foreach ($d in $logDir, $reportDir, $updatesDir) {
        foreach ($f in Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue) {
            # Сбой fsutil — «небезопасно» (-1), а не «одна ссылка».
            $links = 0
            if (-not $f.PSIsContainer) {
                $out = @(& fsutil.exe hardlink list $f.FullName | Where-Object { $_ })
                $links = if ($LASTEXITCODE -eq 0) { $out.Count } else { -1 }
            }
            if ($f.Name -match $ours[$d] -and -not $f.PSIsContainer -and -not ($f.Attributes -band [IO.FileAttributes]::ReparsePoint) -and $links -eq 1) {
                & icacls.exe $f.FullName /reset /L | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "icacls /reset: $($f.FullName)" }
            } else {
                Write-Warning "Права не сброшены (не наш обычный файл с одной ссылкой): $($f.FullName)"
            }
        }
    }
} else {
    if (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue) { throw "$dataDir появился во время установки." }
    [IO.Directory]::CreateDirectory($dataDir, (New-DataSecurity)) | Out-Null
    $createdData = $true
    [IO.Directory]::CreateDirectory($logDir, (New-DataSecurity)) | Out-Null
    # Каталог отчётов (T-0011): тот же защищённый ACL; обычным пользователям доступа нет — отчёт им покажет приложение.
    [IO.Directory]::CreateDirectory($reportDir, (New-DataSecurity)) | Out-Null
    [IO.Directory]::CreateDirectory($updatesDir, (New-DataSecurity)) | Out-Null
}
# Проверка результата: каталоги — не ссылки и принадлежат SYSTEM/администраторам.
foreach ($d in $dataDir, $logDir, $reportDir, $updatesDir) { Assert-Trusted $d }

# Автозапуск включаем последним: до этого служба не стартует сама, даже если установка оборвётся.
Set-Service -Name $name -StartupType Automatic
if ($Start) { Start-Service -Name $name }
} catch {
    # Откат тем же uninstall-service.ps1: служба, источник событий, каталог установки; каталог данных — только если его
    # создали мы (при обновлении там история прошлой версии, её не трогаем).
    $err = $_
    $ErrorActionPreference = 'Continue'
    # При обновлении (-KeepData) -PurgeLogs нет никогда, даже если каталог данных создали мы: он убрал бы и staging (там пакет,
    # который сейчас ставит msiexec), и запись HKLM о принятых манифестах (защита от понижения версии).
    try { & "$PSScriptRoot\uninstall-service.ps1" -PurgeLogs:($createdData -and -not $KeepData) -KeepFiles:$KeepFiles 2>&1 | Out-Null } catch { Write-Warning "Откат не завершён: $_" }
    throw $err
}
Write-Host "Служба $name установлена."
