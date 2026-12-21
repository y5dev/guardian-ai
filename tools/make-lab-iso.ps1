# Собирает ISO для передачи сборки в лабораторную ВМ (docs/TEST_LAB.md, «Передача сборки в ВМ»).
#   powershell -ExecutionPolicy Bypass -File tools\make-lab-iso.ps1 [-Exe <guardian-agent.exe>] [-Out <каталог>] [-Label <метка>] [-Force]
# Из сети ничего не скачивает. Права администратора, секреты и подпись не нужны. Нужен oscdimg из Windows ADK
# (компонент «Deployment Tools»): ищется в реестре ADK и в PATH; свой путь — параметр -Oscdimg.
# Результат: <Out>\guardian-lab.iso и <Out>\guardian-lab.iso.sha256 (SHA-256 файлов внутри и самого ISO).
param(
    [string]$Exe,
    [string]$Out,
    [ValidatePattern('^[A-Z0-9_]{1,16}$')][string]$Label = 'GUARDIAN_LAB',
    [string]$Oscdimg,
    [switch]$Force
)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
if (-not $Exe) { $Exe = Join-Path $root 'target\release\guardian-agent.exe' }
if (-not $Out) { $Out = Join-Path $root 'target\lab-iso' }

function Find-Oscdimg {
    if ($Oscdimg) {
        if (Test-Path -LiteralPath $Oscdimg -PathType Leaf) { return (Resolve-Path -LiteralPath $Oscdimg).Path }
        throw "Не найден oscdimg по пути из -Oscdimg: $Oscdimg"
    }
    # Только путь установки ADK; данные о системе и пользователе не читаются.
    foreach ($k in 'HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows Kits\Installed Roots', 'HKEY_LOCAL_MACHINE\SOFTWARE\WOW6432Node\Microsoft\Windows Kits\Installed Roots') {
        $kits = [Microsoft.Win32.Registry]::GetValue($k, 'KitsRoot10', $null)
        if ($kits) {
            $p = Join-Path $kits 'Assessment and Deployment Kit\Deployment Tools\amd64\Oscdimg\oscdimg.exe'
            if (Test-Path -LiteralPath $p -PathType Leaf) { return $p }
        }
    }
    $c = Get-Command oscdimg.exe -ErrorAction SilentlyContinue
    if ($c) { return $c.Source }
    throw ('Не найден oscdimg.exe. Установите Windows ADK (https://learn.microsoft.com/windows-hardware/get-started/adk-install), ' +
        'при установке оставьте только компонент «Deployment Tools», и запустите скрипт снова. ' +
        'Если ADK стоит в нестандартном месте, укажите -Oscdimg <путь\к\oscdimg.exe>.')
}

if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) {
    throw "Не найден $Exe. Сначала соберите службу: cargo build --release --locked -p guardian-agent (docs/TEST_LAB.md, «Среда сборки»)."
}
$osc = Find-Oscdimg

$files = [ordered]@{
    'guardian-agent.exe'    = $Exe
    'install-service.ps1'   = Join-Path $root 'agent\scripts\install-service.ps1'
    'uninstall-service.ps1' = Join-Path $root 'agent\scripts\uninstall-service.ps1'
}
foreach ($n in $files.Keys) {
    if (-not (Test-Path -LiteralPath $files[$n] -PathType Leaf)) { throw "Не найден файл для ISO: $($files[$n])" }
}

New-Item -ItemType Directory -Force $Out | Out-Null
$iso = Join-Path (Resolve-Path -LiteralPath $Out).Path 'guardian-lab.iso'
$manifest = "$iso.sha256"
if (((Test-Path -LiteralPath $iso) -or (Test-Path -LiteralPath $manifest)) -and -not $Force) {
    throw "$iso или манифест уже есть. Добавьте -Force, чтобы перезаписать."
}

$stage = Join-Path ([IO.Path]::GetTempPath()) ('guardian-lab-iso-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $stage | Out-Null
try {
    foreach ($n in $files.Keys) { Copy-Item -LiteralPath $files[$n] -Destination (Join-Path $stage $n) }
    Remove-Item -LiteralPath $iso, $manifest -ErrorAction SilentlyContinue
    # -u2: UDF 2.01 (длинные имена); -l: метка тома — по ней гость находит DVD (docs/TEST_LAB.md).
    & $osc -u2 "-l$Label" $stage $iso
    if ($LASTEXITCODE -ne 0) { throw "oscdimg завершился с кодом $LASTEXITCODE" }

    $lines = @("# label: $Label")
    $commit = (& git -C $root rev-parse HEAD 2>$null)
    if ($LASTEXITCODE -eq 0 -and $commit) { $lines += "# commit: $commit" }
    foreach ($n in $files.Keys) { $lines += '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $stage $n)).Hash.ToLower(), $n }
    $lines += '{0}  {1}' -f (Get-FileHash -Algorithm SHA256 -LiteralPath $iso).Hash.ToLower(), 'guardian-lab.iso'
    [IO.File]::WriteAllLines($manifest, $lines, (New-Object Text.UTF8Encoding $false))
} finally {
    Remove-Item -LiteralPath $stage -Recurse -Force -ErrorAction SilentlyContinue
}
Write-Host "Готово: $iso"
Write-Host "Манифест: $manifest"
