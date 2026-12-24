#Requires -RunAsAdministrator
# Останавливает и удаляет службу GuardianAI, её каталог в Program Files, источник событий GuardianAI (журнал Application)
# и записи автозапуска GuardianAI. Данные (журналы, отчёты и учётные данные облака в %ProgramData%\GuardianAI) остаются;
# -PurgeLogs удаляет и их.
# Файлы в профилях пользователей (%LOCALAPPDATA%\GuardianAI\cli) не трогаем: см. installer/README.md.
# -KeepFiles — не удалять каталог установки (его файлы убирает и при откате восстанавливает MSI);
# -OnlyIfInstalled — ничего не делать, если службы нет (откат MSI: данные трогаем, только если установка дошла до конца).
param([switch]$PurgeLogs, [switch]$KeepFiles, [switch]$OnlyIfInstalled)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'


$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($OnlyIfInstalled -and -not $svc) { return }
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $name -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc delete' }
}
if (-not $KeepFiles) { Remove-Item -LiteralPath (Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GuardianAI') -Recurse -Force -ErrorAction SilentlyContinue }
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
    foreach ($dir in $l, $r, $d) {
        $item = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
        if (-not $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        if ($dir -eq $l) { Remove-Item -LiteralPath (Join-Path $l 'agent.log'), (Join-Path $l 'agent.log.old'), (Join-Path $l 'actions.log'), (Join-Path $l 'actions.log.old') -Force -ErrorAction SilentlyContinue }
        # Учётные данные облака (T-0030, ADR 0004): удаляются вместе с приложением; при обновлении (без -PurgeLogs) остаются.
        if ($dir -eq $d) { Get-ChildItem -LiteralPath $d -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^cloud-device\.bin(\.tmp)?$' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Remove-Item -Force -ErrorAction SilentlyContinue }
        if ($dir -eq $r) { Get-ChildItem -LiteralPath $r -Force -File -ErrorAction SilentlyContinue | Where-Object { $_.Name -match '^report-[0-9a-f-]{36}\.json(\.tmp)?$' -and -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Remove-Item -Force -ErrorAction SilentlyContinue }
        # Непустой каталог (посторонний файл) остаётся: Directory.Delete без рекурсии, ошибку глотаем — это не сбой удаления.
        try { [IO.Directory]::Delete($dir, $false) } catch { Write-Warning "$dir не удалён: $($_.Exception.Message)" }
    }
}
Write-Host "Служба $name удалена."
