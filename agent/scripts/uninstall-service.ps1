#Requires -RunAsAdministrator
# Останавливает и удаляет службу GuardianAI, её каталог в Program Files, источник событий GuardianAI (журнал Application)
# и записи автозапуска GuardianAI. Данные (журналы, отчёты, входящие обновления, данные об уязвимостях и учётные данные облака в
# %ProgramData%\GuardianAI) остаются; -PurgeLogs — полное удаление: и их, и каталог staging подкоманды `update`, и её запись
# HKLM\SOFTWARE\GuardianAI\Update (при обновлении MSI флага нет: запись о принятых манифестах и staging остаются).
# Файлы в профилях пользователей (%LOCALAPPDATA%\GuardianAI\cli) не трогаем: см. installer/README.md.
# -KeepFiles — не удалять каталог установки (его файлы убирает и при откате восстанавливает MSI);
# -OnlyIfInstalled — ничего не делать, если службы нет (откат MSI: данные трогаем, только если установка дошла до конца).
param([switch]$PurgeLogs, [switch]$KeepFiles, [switch]$OnlyIfInstalled)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'


$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($OnlyIfInstalled -and -not $svc) { return }
if (-not $svc) { Write-Host "Службы $name нет." }
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $name -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc delete' }
}
# staging (agent/src/update.rs) создаёт `update` от администратора с доступом «только SYSTEM и администраторы». Уборка без
# перехода по ссылкам: ссылка (junction, symlink) удаляется сама, в неё не заходим; дальше — обычная рекурсия.
function Remove-NoFollow([IO.FileSystemInfo]$item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        if ($item -is [IO.DirectoryInfo]) { [IO.Directory]::Delete($item.FullName, $false) } else { [IO.File]::Delete($item.FullName) }
        return
    }
    if ($item -is [IO.DirectoryInfo]) {
        foreach ($c in $item.EnumerateFileSystemInfos()) { Remove-NoFollow $c }
        [IO.Directory]::Delete($item.FullName, $false)
    } else {
        $item.Attributes = [IO.FileAttributes]::Normal
        [IO.File]::Delete($item.FullName)
    }
}
# Убирается при полном удалении и до удаления каталога установки (Remove-Item -Recurse ниже ссылки не различает).
$progDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GuardianAI'
if ($PurgeLogs -or -not $KeepFiles) {
    $s = Join-Path $progDir 'staging'
    $item = Get-Item -LiteralPath $s -Force -ErrorAction SilentlyContinue
    if ($item) { try { Remove-NoFollow $item } catch { Write-Warning "$s не удалён: $($_.Exception.Message)" } }
}
if ($PurgeLogs) {
    # Запись о принятых манифестах (64-битный раздел, как в update.rs). Подключей в ней нет: удаление без рекурсии;
    # SOFTWARE\GuardianAI — только если опустел.
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $hklm.DeleteSubKey('SOFTWARE\GuardianAI\Update', $false)
        $k = $hklm.OpenSubKey('SOFTWARE\GuardianAI')
        if ($k) {
            $empty = $k.SubKeyCount -eq 0 -and $k.ValueCount -eq 0
            $k.Close()
            if ($empty) { $hklm.DeleteSubKey('SOFTWARE\GuardianAI', $false) }
        }
    } catch { Write-Warning "Запись HKLM\SOFTWARE\GuardianAI\Update не удалена: $($_.Exception.Message)" } finally { $hklm.Close() }
}
if (-not $KeepFiles) { Remove-Item -LiteralPath $progDir -Recurse -Force -ErrorAction SilentlyContinue }
Remove-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI' -Recurse -Force -ErrorAction SilentlyContinue
# Автозапуск: значение GuardianAI в Run/RunOnce машины и всех загруженных профилей (v0 его не создаёт — чистим на будущее).
foreach ($hive in 'HKLM:', 'Registry::HKEY_USERS\*') {
    foreach ($k in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce') {
        foreach ($key in Get-Item -Path (Join-Path $hive $k) -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -LiteralPath $key.PSPath -Name 'GuardianAI' -ErrorAction SilentlyContinue
        }
    }
}
# Только известные файлы и пустые каталоги, без рекурсии: каталог могли подменить junction-ом.
if ($PurgeLogs) {
    $d = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'GuardianAI'
    $l = Join-Path $d 'logs'
    $top = Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
    if ($top -and ($top.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$d — ссылка, очистка отменена." }
    $r = Join-Path $d 'reports'
    $u = Join-Path $d 'updates'
    $t = Join-Path $d 'threats'
    # Шаблон имён — как $UpdatesFiles в install-service.ps1.
    $updatesFiles = '^(release-v1\.json(\.[a-z0-9]{1,16}\.minisig)?|GuardianAI-[0-9]+\.[0-9]+\.[0-9]+\.msi)(\.tmp)?$'
    # Как $ThreatsFiles в install-service.ps1.
    $threatsFiles = '^(consent|index\.(json|tmp)|(download|parsed)\.tmp|(kev|modified|[0-9]{4})-[0-9a-f]{64}\.jsonl)$'
    foreach ($dir in $l, $r, $u, $t, $d) {
        $item = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
        if (-not $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        if ($dir -eq $l) { Remove-Item -LiteralPath (Join-Path $l 'agent.log'), (Join-Path $l 'agent.log.old'), (Join-Path $l 'actions.log'), (Join-Path $l 'actions.log.old') -Force -ErrorAction SilentlyContinue }
        # Учётные данные облака (T-0030, ADR 0004) и статус доступа (T-0160, ADR 0005): удаляются вместе с приложением; при обновлении (без -PurgeLogs) остаются.
        if ($dir -eq $d) { Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^(cloud-device|access-status)\.bin(\.tmp)?$' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Remove-Item -Force -ErrorAction SilentlyContinue }
        $pattern = @{ $r = '^(report-[0-9a-f-]{36}|baseline)\.json(\.tmp)?$'; $u = $updatesFiles; $t = $threatsFiles }[$dir]
        if ($pattern) { Get-ChildItem -LiteralPath $dir -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match $pattern -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Remove-Item -Force -ErrorAction SilentlyContinue }
        # Непустой каталог (посторонний файл) остаётся: Directory.Delete без рекурсии, ошибку глотаем — это не сбой удаления.
        try { [IO.Directory]::Delete($dir, $false) } catch { Write-Warning "$dir не удалён: $($_.Exception.Message)" }
    }
}
# Проверка итога: остатки — сбой, а не предупреждение. SCM убирает запись службы, когда закрыты все её дескрипторы,
# exe только что остановленной службы может быть ещё занят — до 10 с на то и другое.
$eventKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI'
for ($i = 0; $i -lt 20; $i++) {
    $left = @()
    # Get-Service, а не sc.exe query: код 1060 остался бы в $LASTEXITCODE, и шаг pwsh в CI завершился бы с ним.
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) { $left += "служба $name" }
    if (-not $KeepFiles -and (Test-Path -LiteralPath $progDir)) {
        Remove-Item -LiteralPath $progDir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $progDir) { $left += $progDir }
    }
    if (Test-Path -LiteralPath $eventKey) { $left += $eventKey }
    if (-not $left) { break }
    Start-Sleep -Milliseconds 500
}
if ($left) { throw "Удаление не завершено, остались: $($left -join '; ')" }
if ($svc) { Write-Host "Служба $name удалена." }
