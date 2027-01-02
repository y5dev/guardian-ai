# Собирает неподписанный MSI Guardian AI v0: installer\out\GuardianAI-<версия>-unsigned.msi. Секретов не требует.
# -WithDesktop: эта сборка проверяет только упаковку; с приложением она не работает (десктоп и служба не подписаны, а релизная
# служба пускает по IPC лишь клиента с той же подписью). Ключей и режима «разрешить неподписанное» в релизе нет и не будет.
#   pwsh installer\build.ps1 [-Version 0.1.0] [-WithDesktop] [-Lab]
# -Lab: лабораторная сборка S5 (docs/TEST_LAB.md) с `--cfg guardian_lab` в RUSTFLAGS; exe печатает метку -lab, MSI —
# GuardianAI-<версия>-lab-unsigned.msi. Без -Lab этот cfg не допускается.
# Номер версии один — `version` в agent/Cargo.toml: MSI получает номер, который печатает собранный guardian-agent.exe (с ним
# `update` сравнивает манифест). -Version — только сверка: не совпала с exe — сборка падает.
# Время сборки MSI (ADR 0003): SOURCE_DATE_EPOCH (секунды Unix) — то же значение, что build.rs кладёт в exe. Из него
# берутся времена файлов в cab и «создан»/«сохранён» в сводке MSI. Без переменной времена — текущие, как их ставит WiX.
# Нужны: Rust (MSVC), .NET SDK 8+, Node.js 22+. WiX ставится локально (dotnet tool, версия закреплена ниже), глобально ничего не меняется.
param(
    [string]$Version,
    [switch]$WithDesktop,
    [switch]$Lab
)
$ErrorActionPreference = 'Stop'
$WixVersion = '4.0.6'
$root = Split-Path $PSScriptRoot
. (Join-Path $PSScriptRoot 'version-info.ps1')
$out = Join-Path $PSScriptRoot 'out'
$tools = Join-Path $out 'wix'
New-Item -ItemType Directory -Force $out | Out-Null
if (-not $Lab -and "$env:RUSTFLAGS $env:CARGO_ENCODED_RUSTFLAGS" -match 'guardian_lab') {
    throw 'В RUSTFLAGS или CARGO_ENCODED_RUSTFLAGS есть guardian_lab: это лабораторная сборка, она собирается только с -Lab.'
}
$buildTime = $null
if ($env:SOURCE_DATE_EPOCH) {
    # Как в agent/build.rs: пробелы обрезаются, а время раньше FLOOR (2026-12-24T00:00:00Z) поднимается до него.
    $epoch = $env:SOURCE_DATE_EPOCH.Trim()
    if ($epoch -notmatch '^[0-9]{1,10}$' -or [long]$epoch -gt [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() + 86400) {
        throw "SOURCE_DATE_EPOCH — секунды Unix не позже чем через сутки от текущего времени, а задано '$env:SOURCE_DATE_EPOCH'"
    }
    $buildTime = [DateTimeOffset]::FromUnixTimeSeconds([Math]::Max([long]$epoch, 1798070400))
}

function Invoke-Native([string]$exe, [string[]]$a) { & $exe @a; if ($LASTEXITCODE -ne 0) { throw "$exe $($a -join ' ') — код $LASTEXITCODE" } }

# DependentLoadFlags из load config образа PE32+ (IMAGE_LOAD_CONFIG_DIRECTORY64, +0x4E); нет каталога или поля — $null.
function Get-DependentLoadFlags([byte[]]$b) {
    $pe = [BitConverter]::ToInt32($b, 0x3C)
    if ([BitConverter]::ToUInt32($b, $pe) -ne 0x4550 -or [BitConverter]::ToUInt16($b, $pe + 24) -ne 0x20B) { return $null }
    $sections = [BitConverter]::ToUInt16($b, $pe + 6)
    $opt = $pe + 24
    $rva = [BitConverter]::ToUInt32($b, $opt + 112 + 10 * 8)
    for ($i = 0; $i -lt $sections; $i++) {
        $s = $opt + [BitConverter]::ToUInt16($b, $pe + 20) + $i * 40
        $va = [BitConverter]::ToUInt32($b, $s + 12)
        if ($rva -ge $va -and $rva -lt $va + [BitConverter]::ToUInt32($b, $s + 16)) {
            $off = $rva - $va + [BitConverter]::ToUInt32($b, $s + 20)
            if ([BitConverter]::ToUInt32($b, $off) -lt 0x50) { return $null }
            return [BitConverter]::ToUInt16($b, $off + 0x4E)
        }
    }
    return $null
}

Push-Location $root
try {
    # Только MSVC: манифесты и /DEPENDENTLOADFLAG ставит agent/build.rs лишь под линковщиком MSVC (под GNU exe без них).
    $rustHost = (& rustc -vV | Select-String '^host: ').Line
    if ($LASTEXITCODE -ne 0 -or $rustHost -notmatch 'windows-msvc$') { throw "Нужен Rust с целью *-windows-msvc, а не '$rustHost'" }
    if ($env:CARGO_BUILD_TARGET -and $env:CARGO_BUILD_TARGET -notmatch 'windows-msvc$') { throw "CARGO_BUILD_TARGET=$env:CARGO_BUILD_TARGET — не MSVC" }
    # Крейты для списка лицензий (third-party.mjs работает без сети, а `cargo build` не качает dev-зависимости).
    foreach ($manifest in @('Cargo.toml') + $(if ($WithDesktop) { 'apps\desktop\src-tauri\Cargo.toml' })) {
        Invoke-Native cargo @('fetch', '--locked', '--target', 'x86_64-pc-windows-msvc', '--manifest-path', $manifest)
    }
    Invoke-Native cargo @('build', '--release', '--locked', '-p', 'guardian-agent')
    # Служба не должна требовать VC++ Redistributable: CRT линкуется статически (.cargo/config.toml, agent/tests/static_crt.rs).
    # Имена импортируемых DLL лежат в exe обычными ASCII-строками. Проверяются guardian-agent.exe и guardian-fix.exe: десктоп собирается
    # из apps/desktop/src-tauri и подхватывает тот же корневой .cargo/config.toml, но его импорты (WebView2 и пр.) не проверяются.
    # guardian-fix.exe (помощник исправлений, T-0033) собирается тем же пакетом и проверяется так же.
    foreach ($name in 'guardian-agent.exe', 'guardian-fix.exe') {
        $exe = Join-Path $root "target\release\$name"
        $bytes = [IO.File]::ReadAllBytes($exe)
        # Зависимые DLL — только из System32 (LOAD_LIBRARY_SEARCH_SYSTEM32): без флага DLL рядом с exe грузилась бы раньше main.
        $flags = Get-DependentLoadFlags $bytes
        if ($flags -ne 0x800) { throw "$name`: DependentLoadFlags = $flags, нужно 0x800 (/DEPENDENTLOADFLAG в agent/build.rs)" }
        $text = [Text.Encoding]::GetEncoding(28591).GetString($bytes)
        foreach ($dll in 'vcruntime', 'msvcp', 'api-ms-win-crt', 'ucrtbase') {
            if ($text.IndexOf($dll, [StringComparison]::OrdinalIgnoreCase) -ge 0) {
                throw "$name импортирует $dll*.dll: потребуется VC++ Redistributable. Проверьте .cargo/config.toml (+crt-static)."
            }
        }
    }
    # Exe без параметров печатает «guardian-agent <версия>». MSI принимает только x.y.z (ProductVersion).
    $label = ((& (Join-Path $root 'target\release\guardian-agent.exe')) -split ' ')[-1]
    if ($LASTEXITCODE -ne 0 -or $label -notmatch '^([0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5})(-lab)?$') { throw "Версия guardian-agent.exe не x.y.z: '$label'" }
    $exeVersion = $Matches[1]
    # Метка берётся из самого exe: так ловится cfg guardian_lab, заданный мимо RUSTFLAGS (настройки cargo пользователя).
    if ([bool]$Matches[2] -ne [bool]$Lab) {
        throw "guardian-agent.exe печатает '$label', а -Lab: $([bool]$Lab). Лабораторная сборка — -Lab и --cfg guardian_lab в RUSTFLAGS, боевая — без них."
    }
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
    # Сведения о версии всех exe, идущих в MSI (T-0218, T-0231) — version-info.ps1.
    $exes = foreach ($def in $defs -match 'Exe=') {
        $path = ($def -split '=', 2)[1]
        [pscustomobject]@{ Name = Split-Path $path -Leaf; Info = (Get-Item -LiteralPath $path).VersionInfo }
    }
    Assert-VersionInfo -Exes $exes -Version $Version -WithDesktop $WithDesktop

    # Лицензии (T-0212). Список сторонних компонентов строится из lock-файлов при каждой сборке; после npm ci десктопа.
    $thirdParty = Join-Path $out 'THIRD-PARTY-LICENSES.txt'
    $listArgs = @((Join-Path $PSScriptRoot 'third-party.mjs'), $thirdParty)
    if ($WithDesktop) { $listArgs += '--desktop' }
    Invoke-Native node $listArgs
    $defs += "-dLicense=$root\LICENSE", "-dNotice=$root\NOTICE", "-dThirdParty=$thirdParty"
    if ($buildTime) {
        # Cab хранит время изменения файла-источника. Меняем его у копий: у файлов репозитория и target (cargo) не трогаем.
        $stage = Join-Path $out 'stage'
        if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
        New-Item -ItemType Directory $stage | Out-Null
        $defs = foreach ($def in $defs) {
            $name, $path = $def -split '=', 2
            if ($name -eq '-dVersion') { $def; continue }
            Copy-Item -LiteralPath $path -Destination $stage -Recurse
            "$name=$(Join-Path $stage (Split-Path $path -Leaf))"
        }
        foreach ($file in Get-ChildItem -LiteralPath $stage -Recurse -File) { $file.LastWriteTimeUtc = $buildTime.UtcDateTime }
    }
    $wix = Join-Path $tools 'wix.exe'
    if (-not (Test-Path $wix)) {
        Invoke-Native dotnet @('tool', 'install', 'wix', '--version', $WixVersion, '--tool-path', $tools)
    }
    # Уже лежащий wix.exe мог остаться от другой версии: `wix --version` печатает «4.0.6+хеш».
    $wixHave = "$(& $wix --version)" -replace '\+.*$'
    if ($LASTEXITCODE -ne 0 -or $wixHave -ne $WixVersion) {
        throw "$wix — версия '$wixHave', а нужна $WixVersion. Удалите каталог $tools и запустите сборку снова."
    }
    $msi = Join-Path $out "GuardianAI-$Version$(if ($Lab) { '-lab' })-unsigned.msi"
    Invoke-Native $wix (@('build', (Join-Path $PSScriptRoot 'Package.wxs'), '-arch', 'x64', '-o', $msi) + ($defs | ForEach-Object { '-d'; $_.Substring(2) }))
    if ($buildTime) {
        # Сводка MSI: 12 — «создан», 13 — «последнее сохранение» (WiX ставит туда текущее время).
        $db = (New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($msi, 1)
        $summary = $db.SummaryInformation(2)
        foreach ($id in 12, 13) { $summary.Property($id) = $buildTime.LocalDateTime }
        $summary.Persist()
        $db.Commit()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($summary)
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
        # Сверка по файлу: после Persist прежний объект сводки значений не отдаёт.
        $db = (New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($msi, 0)
        $summary = $db.SummaryInformation(0)
        foreach ($id in 12, 13) {
            $time = $summary.Property($id)
            if (-not $time -or $time.ToUniversalTime() -ne $buildTime.UtcDateTime) { throw "Время в сводке MSI (свойство $id) не равно SOURCE_DATE_EPOCH: '$time'." }
        }
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($summary)
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($db)
    }
    # Сверка готового MSI (не только параметра): ProductVersion внутри равен версии exe.
    $db = (New-Object -ComObject WindowsInstaller.Installer).OpenDatabase($msi, 0)
    $view = $db.OpenView("SELECT Value FROM Property WHERE Property='ProductVersion'")
    $view.Execute()
    $msiVersion = $view.Fetch().StringData(1)
    $view.Close()
    [void][Runtime.InteropServices.Marshal]::ReleaseComObject($view)
    # Кнопок «Восстановить» и «Изменить» в списке приложений нет (T-0241).
    $buttons = foreach ($id in 'ARPNOREPAIR', 'ARPNOMODIFY') {
        $view = $db.OpenView("SELECT Value FROM Property WHERE Property='$id'")
        $null = $view.Execute()
        $record = $view.Fetch()
        if (-not $record -or $record.StringData(1) -ne '1') { $id }
        $null = $view.Close()
        $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($view)
    }
    # Файлы лицензий (T-0212) есть в пакете и лежат в каталоге программы.
    $missing = foreach ($id in 'License', 'Notice', 'ThirdParty') {
        $view = $db.OpenView("SELECT File.File FROM File, Component WHERE File.Component_=Component.Component AND File.File='$id' AND Component.Directory_='installfolder'")
        $null = $view.Execute()
        if (-not $view.Fetch()) { $id }
        $null = $view.Close()
        $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($view)
    }
    $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($db)
    if ($buttons) { Remove-Item -LiteralPath $msi; throw "В MSI не заданы свойства: $($buttons -join ', ')" }
    if ($missing) { Remove-Item -LiteralPath $msi; throw "В MSI нет файлов лицензий: $($missing -join ', ')" }
    if ($msiVersion -ne $exeVersion) { Remove-Item -LiteralPath $msi; throw "ProductVersion MSI ($msiVersion) не равна версии guardian-agent.exe ($exeVersion)." }
    # Проверка MSI (все ICE) той же закреплённой версией WiX; -wx: предупреждение тоже останавливает сборку.
    # Отключать ICE — только поимённо (-sice), причина — в README.
    try { Invoke-Native $wix @('msi', 'validate', '-wx', $msi) }
    catch { Remove-Item -LiteralPath $msi; throw }
    Write-Host 'Проверка MSI (wix msi validate) пройдена.'
    try { & (Join-Path $PSScriptRoot 'check-shortcut.ps1') -Msi $msi -WithDesktop:$WithDesktop }
    catch { Remove-Item -LiteralPath $msi; throw }
    Write-Host "Готово: $msi"
} finally { Pop-Location }
