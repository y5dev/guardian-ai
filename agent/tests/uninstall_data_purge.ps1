# Уборка каталога данных (uninstall-service.ps1 -PurgeLogs) без прав администратора: функции скрипта берутся из его AST
# и работают во временном каталоге. Запуск — agent/tests/install_data_acl.rs. Код выхода 0 — все проверки прошли.
param([Parameter(Mandatory = $true)][string]$Script, [Parameter(Mandatory = $true)][string]$Work)
$ErrorActionPreference = 'Stop'
$Work = [IO.Path]::GetFullPath($Work)

$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    . ([scriptblock]::Create($f.Extent.Text))
}
$failed = 0
function Check([bool]$ok, [string]$what) {
    if ($ok) { Write-Host "ok   $what" } else { Write-Host "FAIL $what"; $script:failed++ }
}
function New-Dir([string]$p) { [IO.Directory]::CreateDirectory($p) | Out-Null }
function New-File([string]$p) { New-Dir (Split-Path -Parent $p); [IO.File]::WriteAllText($p, 'keep') }
function Exists([string]$p) { [bool](Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue) }
function New-Junction([string]$p, [string]$to) { New-Item -ItemType Junction -Path $p -Target $to | Out-Null }
# mklink, а не New-Item: в Windows PowerShell 5.1 тот требует администратора и в режиме разработчика.
$script:symlinks = $true
function New-Symlink([string]$p, [string]$to, [switch]$Dir) {
    if ($Dir) { cmd.exe /c mklink /D $p $to 2>&1 | Out-Null } else { cmd.exe /c mklink $p $to 2>&1 | Out-Null }
    if ($LASTEXITCODE -ne 0) { $script:symlinks = $false }
}
function New-Data([string]$p) { foreach ($s in 'logs', 'reports', 'updates', 'threats') { New-Dir (Join-Path $p $s) } }

Initialize-GuardianPurge
if (Exists $Work) { cmd.exe /c rmdir /s /q "$Work" }
$outer = Join-Path $Work 'outer'
$target = Join-Path $outer 'target.txt'
$deep = Join-Path $outer 'sub\deep.txt'
New-File $target
New-File $deep
(Get-Item -LiteralPath $target).IsReadOnly = $true
function Get-OuterState {
    (@($outer, (Join-Path $outer 'sub') | ForEach-Object { (New-Object IO.DirectoryInfo $_).GetAccessControl().GetSecurityDescriptorSddlForm('Access') }) +
    @($target, $deep | ForEach-Object { (New-Object IO.FileInfo $_).GetAccessControl().GetSecurityDescriptorSddlForm('Access'); [IO.File]::ReadAllText($_); [string][IO.File]::GetAttributes($_) })) -join '|'
}
$before = Get-OuterState
$guid = [guid]::NewGuid().ToString('N')

# 1. На месте файлов данных — обычные файлы, ссылки, junction, пустые и непустые каталоги; рядом `<имя>.moved-<guid>`.
$data = Join-Path $Work 'data'
New-Data $data
New-File (Join-Path $data 'logs\agent.log')
New-Symlink (Join-Path $data 'logs\agent.log.old') $target
New-Junction (Join-Path $data 'logs\actions.log') $outer
New-File (Join-Path $data 'logs\actions.log.old\a\b.txt')
New-Dir (Join-Path $data 'reports\baseline.json')
foreach ($f in 'logs\notifications.log', 'logs\notifications.log.old', 'reports\notifications.json', 'reports\notifications.json.tmp') { New-File (Join-Path $data $f) }
New-Symlink (Join-Path $data 'reports\baseline.json.tmp') $outer -Dir
New-Item -ItemType HardLink -Path (Join-Path $data "reports\report-$([guid]::NewGuid()).json") -Target $target | Out-Null
New-File (Join-Path $data "reports\report-$([guid]::NewGuid()).json.tmp\x.txt")
New-Junction (Join-Path $data 'updates\release-v1.json') $outer
New-File (Join-Path $data 'updates\GuardianAI-0.2.0.msi\x.txt')
foreach ($f in 'index.json', 'index.tmp', 'download.tmp', 'parsed.tmp', "kev-$('a' * 64).jsonl", "modified-$('b' * 64).jsonl", "2026-$('c' * 64).jsonl") { New-File (Join-Path $data "threats\$f") }
New-Junction (Join-Path $data 'threats\consent') $outer
New-Junction (Join-Path $data 'cloud-device.bin') $outer
New-File (Join-Path $data 'cloud-device.bin.tmp\x.txt')
New-Dir (Join-Path $data 'access-status.bin')
New-Symlink (Join-Path $data 'access-status.bin.tmp') $target
foreach ($m in "cloud-device.bin.moved-$guid", "logs\agent.log.moved-$guid", "reports\baseline.json.moved-$guid", "updates\GuardianAI-0.2.0.msi.moved-$guid", "threats\index.json.moved-$guid") {
    $m = Join-Path $data $m
    New-File (Join-Path $m 'a\b\c.txt')
    (Get-Item -LiteralPath (Join-Path $m 'a\b\c.txt')).IsReadOnly = $true
    New-Junction (Join-Path $m 'a\jct') $outer
    New-Symlink (Join-Path $m 'a\b\dir') $outer -Dir
    New-Symlink (Join-Path $m 'file') $target
}
if (-not $script:symlinks) {
    if ($env:CI) { Check $false 'символьные ссылки созданы' } else { Write-Host '     символьные ссылки не проверены: нет права' }
}
$out = @(Clear-DataDir $data 3>&1)
Check (-not (Exists $data)) "ссылки, каталоги и .moved-<guid> убраны вместе с каталогом данных ($($out -join '; '))"
Check ($out.Count -eq 0) 'полная уборка — без предупреждений'
Check ($before -eq (Get-OuterState)) 'цели ссылок, их права и атрибуты не изменены'

# 2. cloud-device.bin каждого вида по отдельности.
foreach ($kind in 'junction', 'symlink', 'empty', 'full') {
    New-Data $data
    $p = Join-Path $data 'cloud-device.bin'
    switch ($kind) {
        'junction' { New-Junction $p $outer }
        'symlink' { New-Symlink $p $target }
        'empty' { New-Dir $p }
        'full' { New-File (Join-Path $p 'x.txt') }
    }
    Clear-DataDir $data
    Check (-not (Exists $data) -and $before -eq (Get-OuterState)) "cloud-device.bin ($kind): убран, цель цела"
}

# 3. Похожие, но не точные имена и посторонний файл остаются.
New-Data $data
$keep = @(
    'foreign.txt'
    "cloud-device.bin.moved-$($guid.Substring(1))\x.txt"
    "cloud-device.bin.moved-${guid}0\x.txt"
    "cloud-device.bin.moved-g$($guid.Substring(1))\x.txt"
    "other.bin.moved-$guid\x.txt"
    "xcloud-device.bin\x.txt"
    "agent.log.moved-$guid\x.txt"
    "logs\agent.log.moved-$guid.bak\x.txt"
    "logs\actions.log.moved-$guid"
    "threats\kev-$('a' * 63).jsonl"
    "threats\consent.txt"
    # Похожие символы Юникода: знак кельвина (U+212A) вместо k, İ (U+0130) вместо i.
    "updates\release-v1.json.$([char]0x212A)ey.minisig"
    "cloud-dev$([char]0x0130)ce.bin"
    "cloud-dev$([char]0x0130)ce.bin.moved-$guid\x.txt"
) | ForEach-Object { Join-Path $data $_ }
foreach ($k in $keep) { New-File $k }
New-File (Join-Path $data 'logs\agent.log')
$out = @(Clear-DataDir $data 3>&1)
Check (@($keep | Where-Object { -not (Test-Path -LiteralPath $_ -PathType Leaf) }).Count -eq 0) 'посторонние файлы и каталоги с неточным именем на месте'
Check (-not (Exists (Join-Path $data 'logs\agent.log')) -and -not (Exists (Join-Path $data 'reports'))) 'посторонние записи не мешают убрать остальное'
Check ([bool]($out | Where-Object { "$_".Contains("$data не удал") })) 'каталог данных остался: предупреждение с путём'
cmd.exe /c rmdir /s /q "$data"

# 4. Пределы глубины и числа записей: каталог остаётся с предупреждением, остальное убрано.
$limits = [GuardianPurge]::MaxDepth, [GuardianPurge]::MaxEntries
foreach ($case in 'глубина', 'число записей') {
    New-Data $data
    New-File (Join-Path $data 'logs\agent.log\1\2\3\x.txt')
    New-File (Join-Path $data 'logs\actions.log')
    if ($case -eq 'глубина') { [GuardianPurge]::MaxDepth = 3 } else { [GuardianPurge]::MaxEntries = 3 }
    $out = @(Clear-DataDir $data 3>&1)
    [GuardianPurge]::MaxDepth, [GuardianPurge]::MaxEntries = $limits
    Check ((Exists (Join-Path $data 'logs\agent.log\1\2\3\x.txt')) -and [bool]($out -match 'предел')) "${case}: сверх предела не удаляется, есть предупреждение"
    Check (-not (Exists (Join-Path $data 'logs\actions.log'))) "${case}: остальное убрано"
    Clear-DataDir $data
    Check (-not (Exists $data)) "${case}: в пределах — убрано"
}

# 4а. Общий предел на всю очистку (число записей, время): она останавливается с одним предупреждением о пределе и путём.
# Учётные данные облака и статус доступа убираются первыми.
$limits = [GuardianPurge]::MaxTotal, [GuardianPurge]::MaxSeconds
foreach ($case in 'число записей', 'время') {
    New-Data $data
    New-File (Join-Path $data 'cloud-device.bin')
    New-File (Join-Path $data 'access-status.bin')
    1..20 | ForEach-Object { New-File (Join-Path $data "reports\report-$([guid]::NewGuid()).json") }
    if ($case -eq 'время') { [GuardianPurge]::MaxSeconds = -1 } else { [GuardianPurge]::MaxTotal = 10 }
    $out = @(Clear-DataDir $data 3>&1)
    [GuardianPurge]::MaxTotal, [GuardianPurge]::MaxSeconds = $limits
    Check (@(Get-ChildItem -LiteralPath (Join-Path $data 'reports')).Count -eq 20) "общий предел, ${case}: очистка остановлена"
    Check (@($out -match 'общий предел').Count -eq 1 -and [bool]($out | Where-Object { "$_".Contains($data) })) "общий предел, ${case}: предупреждение с путём ($($out -join '; '))"
    if ($case -ne 'время') { Check (-not (Exists (Join-Path $data 'cloud-device.bin')) -and -not (Exists (Join-Path $data 'access-status.bin'))) 'общий предел: учётные данные облака и статус доступа убраны первыми' }
    Clear-DataDir $data
    Check (-not (Exists $data)) "общий предел, ${case}: следующая очистка считает заново"
}

# 4б. Временный каталог Add-Type: убран молча, а если не удалился — предупреждение с путём.
$tmp = Join-Path $Work 'purge-tmp'
New-File (Join-Path $tmp 'a.txt')
$lock = [IO.File]::Open((Join-Path $tmp 'a.txt'), 'Open', 'Read', 'None')
$out = @(Remove-TempDir $tmp 3>&1)
$lock.Dispose()
Check ($out.Count -eq 1 -and "$out".Contains($tmp)) 'временный каталог не удалился: предупреждение с путём'
$out = @(Remove-TempDir $tmp 3>&1)
Check ($out.Count -eq 0 -and -not (Exists $tmp)) 'временный каталог удалён: без предупреждения'

# 5. Путь ведёт через junction в другой каталог с данными: отказ, там всё цело.
$real = Join-Path $Work 'real'
New-File (Join-Path $real 'data\logs\agent.log')
$via = Join-Path $Work 'via'
New-Junction $via $real
$threw = $false
try { Clear-DataDir (Join-Path $via 'data') 3>$null } catch { $threw = $true }
Check ($threw -and (Exists (Join-Path $real 'data\logs\agent.log'))) 'junction в пути к каталогу данных: отказ'
cmd.exe /c rmdir "$via"

# 6. logs — junction: в него не заходим, остаётся он и каталог данных.
New-Data $data
[IO.Directory]::Delete((Join-Path $data 'logs'))
New-Junction (Join-Path $data 'logs') (Join-Path $real 'data\logs')
Clear-DataDir $data 3>$null
Check ((Exists (Join-Path $real 'data\logs\agent.log')) -and (Exists $data)) 'junction на месте logs: цель цела'
cmd.exe /c rmdir "$data\logs"

(Get-Item -LiteralPath $target).IsReadOnly = $false
cmd.exe /c rmdir /s /q "$Work"
if ($failed) { Write-Host "провалено проверок: $failed"; exit 1 }
