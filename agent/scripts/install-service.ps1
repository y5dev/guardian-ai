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
& sc.exe sidtype $name unrestricted | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sidtype' }
& sc.exe failure $name reset= 86400 actions= restart/60000/restart/60000/restart/60000 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc failure' }
# DACL объекта службы: SYSTEM и администраторы — полный доступ; остальные — только чтение состояния
# (без запуска, остановки и смены конфигурации).
& sc.exe sdset $name 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sdset' }

# Каталог журналов: пишет только сама служба (её service SID), читают SYSTEM и администраторы. Если каталог уже
# есть, он должен быть не reparse point и принадлежать SYSTEM/администраторам (иначе его могли создать заранее
# обычным пользователем) — иначе отказ, удалить вручную. Рекурсивных операций над чужим деревом нет.
$dataDir = Split-Path $logDir
if (Test-Path -LiteralPath $dataDir) {
    # Дерево фиксированной глубины: проверяем сам каталог, logs и всё, что в logs лежит (владелец и reparse point).
    $toCheck = @($dataDir)
    if (Test-Path -LiteralPath $logDir) { $toCheck += $logDir; $toCheck += @(Get-ChildItem -LiteralPath $logDir -Force | ForEach-Object { $_.FullName }) }
    foreach ($p in $toCheck) {
        $item = Get-Item -LiteralPath $p -Force
        $owner = (Get-Acl -LiteralPath $p).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or (@('S-1-5-18', 'S-1-5-32-544') -notcontains $owner)) {
            throw "$p создан не администратором или является ссылкой; удалите $dataDir вручную и повторите."
        }
    }
}
New-Item -ItemType Directory -Force -Path $logDir | Out-Null
& icacls.exe $dataDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' "NT SERVICE\${name}:(OI)(CI)M" | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'icacls: каталог журналов' }

if ($Start) { Start-Service -Name $name }
Write-Host "Служба $name установлена."
