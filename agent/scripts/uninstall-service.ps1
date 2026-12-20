# Останавливает и удаляет службу GuardianAI и её каталог в Program Files. Журналы остаются; -PurgeLogs удаляет и их.
param([switch]$PurgeLogs)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole('Administrator')
if (-not $admin) { throw 'Нужны права администратора.' }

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
if ($PurgeLogs) { Remove-Item -LiteralPath (Join-Path $env:ProgramData 'GuardianAI') -Recurse -Force -ErrorAction SilentlyContinue }
Write-Host "Служба $name удалена."
