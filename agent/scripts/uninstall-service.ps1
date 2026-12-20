#Requires -RunAsAdministrator
# Останавливает и удаляет службу GuardianAI и её каталог в Program Files. Журналы остаются; -PurgeLogs удаляет и их.
param([switch]$PurgeLogs)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'


$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $name -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    & sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'sc delete' }
}
Remove-Item -LiteralPath (Join-Path $env:ProgramFiles 'GuardianAI') -Recurse -Force -ErrorAction SilentlyContinue
# Только известные файлы и пустые каталоги, без рекурсии: каталог могли подменить junction-ом.
if ($PurgeLogs) {
    $d = Join-Path $env:ProgramData 'GuardianAI'
    $l = Join-Path $d 'logs'
    $top = Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
    if ($top -and ($top.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$d — ссылка, очистка отменена." }
    $r = Join-Path $d 'reports'
    foreach ($dir in $l, $r, $d) {
        $item = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
        if (-not $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
        if ($dir -eq $l) { Remove-Item -LiteralPath (Join-Path $l 'agent.log'), (Join-Path $l 'agent.log.old') -Force -ErrorAction SilentlyContinue }
        if ($dir -eq $r) { Get-ChildItem -LiteralPath $r -Force -File -Filter 'report-*.json' -ErrorAction SilentlyContinue | Where-Object { -not ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) } | Remove-Item -Force -ErrorAction SilentlyContinue }
        Remove-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue  # непустой каталог не удалится
    }
}
Write-Host "Служба $name удалена."
