# Собирает неподписанный MSI Guardian AI v0: installer\out\GuardianAI-<версия>.msi. Секретов не требует.
#   pwsh installer\build.ps1 [-Version 0.1.0] [-WithDesktop]
# Нужны: Rust (MSVC), .NET SDK 8+. WiX ставится локально (dotnet tool, версия закреплена ниже), глобально ничего не меняется.
param(
    [string]$Version = '0.1.0',
    [switch]$WithDesktop
)
$ErrorActionPreference = 'Stop'
$WixVersion = '4.0.6'
$root = Split-Path $PSScriptRoot
$out = Join-Path $PSScriptRoot 'out'
$tools = Join-Path $out 'wix'
New-Item -ItemType Directory -Force $out | Out-Null

function Invoke-Native([string]$exe, [string[]]$a) { & $exe @a; if ($LASTEXITCODE -ne 0) { throw "$exe $($a -join ' ') — код $LASTEXITCODE" } }

Push-Location $root
try {
    Invoke-Native cargo @('build', '--release', '--locked', '-p', 'guardian-agent')
    $defs = @("-dVersion=$Version", "-dAgentExe=$root\target\release\guardian-agent.exe", "-dScriptsDir=$root\agent\scripts")
    if ($WithDesktop) {
        Push-Location (Join-Path $root 'apps\desktop')
        try {
            Invoke-Native npm @('ci', '--ignore-scripts')
            Invoke-Native npm @('run', 'build')
        } finally { Pop-Location }
        Push-Location (Join-Path $root 'apps\desktop\src-tauri')
        try { Invoke-Native cargo @('build', '--release', '--locked') } finally { Pop-Location }
        $defs += "-dDesktopExe=$root\apps\desktop\src-tauri\target\release\guardian-desktop.exe"
    }
    if (-not (Test-Path (Join-Path $tools 'wix.exe'))) {
        Invoke-Native dotnet @('tool', 'install', 'wix', '--version', $WixVersion, '--tool-path', $tools)
    }
    $msi = Join-Path $out "GuardianAI-$Version.msi"
    Invoke-Native (Join-Path $tools 'wix.exe') (@('build', (Join-Path $PSScriptRoot 'Package.wxs'), '-arch', 'x64', '-o', $msi) + ($defs | ForEach-Object { '-d'; $_.Substring(2) }))
    Write-Host "Готово: $msi"
} finally { Pop-Location }
