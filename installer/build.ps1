# Собирает неподписанный MSI Guardian AI v0: installer\out\GuardianAI-<версия>-unsigned.msi. Секретов не требует.
# -WithDesktop: эта сборка проверяет только упаковку; с приложением она не работает (десктоп и служба не подписаны, а релизная
# служба пускает по IPC лишь клиента с той же подписью). Ключей и режима «разрешить неподписанное» в релизе нет и не будет.
#   pwsh installer\build.ps1 [-Version 0.1.0] [-WithDesktop]
# Номер версии один — `version` в agent/Cargo.toml: MSI получает номер, который печатает собранный guardian-agent.exe (с ним
# `update` сравнивает манифест). -Version — только сверка: не совпала с exe — сборка падает.
# Нужны: Rust (MSVC), .NET SDK 8+. WiX ставится локально (dotnet tool, версия закреплена ниже), глобально ничего не меняется.
param(
    [string]$Version,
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
    # Служба не должна требовать VC++ Redistributable: CRT линкуется статически (.cargo/config.toml, agent/tests/static_crt.rs).
    # Имена импортируемых DLL лежат в exe обычными ASCII-строками. Проверяются guardian-agent.exe и guardian-fix.exe: десктоп собирается
    # из apps/desktop/src-tauri и подхватывает тот же корневой .cargo/config.toml, но его импорты (WebView2 и пр.) не проверяются.
    # guardian-fix.exe (помощник исправлений, T-0033) собирается тем же пакетом и проверяется так же.
    foreach ($name in 'guardian-agent.exe', 'guardian-fix.exe') {
        $exe = Join-Path $root "target\release\$name"
        $text = [Text.Encoding]::GetEncoding(28591).GetString([IO.File]::ReadAllBytes($exe))
        foreach ($dll in 'vcruntime', 'msvcp', 'api-ms-win-crt', 'ucrtbase') {
            if ($text.IndexOf($dll, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "$name импортирует $dll*.dll: потребуется VC++ Redistributable. Проверьте .cargo/config.toml (+crt-static)."
            }
        }
    }
    # Exe без параметров печатает «guardian-agent <версия>». MSI принимает только x.y.z (ProductVersion).
    $exeVersion = ((& (Join-Path $root 'target\release\guardian-agent.exe')) -split ' ')[-1]
    if ($LASTEXITCODE -ne 0 -or $exeVersion -notmatch '^\d{1,3}\.\d{1,3}\.\d{1,5}$') { throw "Версия guardian-agent.exe не x.y.z: '$exeVersion'" }
    if ($Version -and $Version -ne $exeVersion) {
        throw "Версия MSI ($Version) не равна версии guardian-agent.exe ($exeVersion). Номер задаётся в agent/Cargo.toml (version), затем cargo update -w."
    }
    $Version = $exeVersion
    $defs = @("-dVersion=$Version", "-dAgentExe=$root\target\release\guardian-agent.exe", "-dFixExe=$root\target\release\guardian-fix.exe", "-dScriptsDir=$root\agent\scripts")
    if ($WithDesktop) {
        Push-Location (Join-Path $root 'apps\desktop')
        try {
            Invoke-Native npm @('ci', '--ignore-scripts')
            Invoke-Native npm @('run', 'build')
        } finally { Pop-Location }
        Push-Location (Join-Path $root 'apps\desktop\src-tauri')
        # Режим «релиз» у Tauri задаёт фича custom-protocol, а не профиль cargo: без неё окно грузит devUrl (localhost:1420).
        try { Invoke-Native cargo @('build', '--release', '--locked', '--features', 'tauri/custom-protocol') } finally { Pop-Location }
        $desktopExe = "$root\apps\desktop\src-tauri\target\release\guardian-desktop.exe"
        # ProductVersion в ресурсах exe Tauri берёт из `version` в tauri.conf.json. Exe — окно, поэтому не запускаем, а читаем ресурс.
        $desktopVersion = (Get-Item -LiteralPath $desktopExe).VersionInfo.ProductVersion
        if ($desktopVersion -ne $Version) {
            throw "Версия guardian-desktop.exe ($desktopVersion) не равна версии MSI ($Version). Порядок смены версии — installer/README.md, «Сборка»."
        }
        $defs += "-dDesktopExe=$desktopExe"
    }
    if (-not (Test-Path (Join-Path $tools 'wix.exe'))) {
        Invoke-Native dotnet @('tool', 'install', 'wix', '--version', $WixVersion, '--tool-path', $tools)
    }
    $msi = Join-Path $out "GuardianAI-$Version-unsigned.msi"
    Invoke-Native (Join-Path $tools 'wix.exe') (@('build', (Join-Path $PSScriptRoot 'Package.wxs'), '-arch', 'x64', '-o', $msi) + ($defs | ForEach-Object { '-d'; $_.Substring(2) }))
    # Сверка готового MSI (не только параметра): ProductVersion внутри равен версии exe.
    $db = (New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($msi, 0)
    $view = $db.OpenView("SELECT Value FROM Property WHERE Property='ProductVersion'")
    $view.Execute()
    $msiVersion = $view.Fetch().StringData(1)
    $view.Close()
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($view)
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
    if ($msiVersion -ne $exeVersion) { Remove-Item -LiteralPath $msi; throw "ProductVersion MSI ($msiVersion) не равна версии guardian-agent.exe ($exeVersion)." }
    Write-Host "Готово: $msi"
} finally { Pop-Location }
