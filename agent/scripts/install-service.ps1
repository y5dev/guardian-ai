#Requires -RunAsAdministrator
# Устанавливает службу GuardianAI. Требует прав администратора. Использование:
#   powershell -ExecutionPolicy Bypass -File install-service.ps1 -Exe <путь\к\guardian-agent.exe> [-Start]
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [switch]$Start
)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'

if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "Не найден файл: $Exe" }
if (Get-Service -Name $name -ErrorAction SilentlyContinue) { throw "Служба $name уже установлена; сначала uninstall-service.ps1." }

# SID вместо имён — не зависит от локализации Windows: SYSTEM, Администраторы, LocalService, Пользователи.
$progDir = Join-Path $env:ProgramFiles 'GuardianAI'
$logDir = Join-Path $env:ProgramData 'GuardianAI\logs'
$reportDir = Join-Path $env:ProgramData 'GuardianAI\reports'

# Предпроверка (до любых изменений): %ProgramData%\GuardianAI не должен существовать — его мог создать заранее обычный
# пользователь (подмена/ссылка). Проверять чужое дерево и доверять ему нельзя, поэтому отказ; удалите вручную
# (uninstall-service.ps1 -PurgeLogs убирает каталог, созданный установщиком).
$dataDir = Split-Path $logDir
function Assert-Trusted([string]$p) {
    $item = Get-Item -LiteralPath $p -Force
    $owner = $item.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value  # без Get-Acl: модуль может не загрузиться
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (@('S-1-5-18', 'S-1-5-32-544') -notcontains $owner)) {
        throw "$p создан не администратором или является ссылкой."
    }
}
if (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue) {
    throw "$dataDir уже существует; удалите его вручную (uninstall-service.ps1 -PurgeLogs) и повторите."
}

# Каталог с исполняемым файлом защищён: менять его могут только SYSTEM и администраторы (иначе — подмена службы).
New-Item -ItemType Directory -Force -Path $progDir | Out-Null
& icacls.exe $progDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'icacls: каталог службы' }
$dest = Join-Path $progDir 'guardian-agent.exe'
Copy-Item -LiteralPath $Exe -Destination $dest -Force

# ImagePath в кавычках (защита от unquoted path); New-Service передаёт строку в CreateService как есть.
New-Service -Name $name -BinaryPathName ('"{0}" service' -f $dest) -DisplayName 'Guardian AI' `
    -Description 'Фоновая служба Guardian AI: состояние защиты Windows (только чтение, без сетевых функций).' `
    -StartupType Automatic | Out-Null

# Учётная запись: встроенная LocalService (минимум привилегий). Итоговая модель привилегий — открытый вопрос (docs/ARCHITECTURE.md).
& sc.exe config $name obj= 'NT AUTHORITY\LocalService' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc config obj' }
# Recovery: только перезапуск самой службы; внешних команд (run) нет.
& sc.exe sidtype $name restricted | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sidtype' }
& sc.exe failure $name reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc failure' }
# DACL объекта службы: SYSTEM и администраторы — полный доступ; остальные — только чтение состояния
# (без запуска, остановки и смены конфигурации).
$ServiceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
& sc.exe sdset $name $ServiceSddl | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sdset' }

# Каталог журналов: создаётся сразу с защищённым ACL (без окна, когда он доступен обычным пользователям): SYSTEM и
# администраторы — полный доступ, сама служба (её service SID) — запись. Служба каталог не создаёт.
$sec = New-Object Security.AccessControl.DirectorySecurity
$sec.SetAccessRuleProtection($true, $false)
$sec.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
$flags = 'ContainerInherit,ObjectInherit'
foreach ($who in 'S-1-5-18', 'S-1-5-32-544') {
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($who)), 'FullControl', $flags, 'None', 'Allow')))
}
$svcSid = (New-Object Security.Principal.NTAccount("NT SERVICE\$name")).Translate([Security.Principal.SecurityIdentifier])
$sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($svcSid, 'Modify', $flags, 'None', 'Allow')))
if (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue) { throw "$dataDir появился во время установки." }
[IO.Directory]::CreateDirectory($dataDir, $sec) | Out-Null
[IO.Directory]::CreateDirectory($logDir, $sec) | Out-Null
# Каталог отчётов (T-0011): тот же защищённый ACL; обычным пользователям доступа нет — отчёт им покажет приложение.
[IO.Directory]::CreateDirectory($reportDir, $sec) | Out-Null
# Проверка результата: оба каталога — не ссылки и принадлежат SYSTEM/администраторам.
Assert-Trusted $dataDir
Assert-Trusted $logDir
Assert-Trusted $reportDir

if ($Start) { Start-Service -Name $name }
Write-Host "Служба $name установлена."
