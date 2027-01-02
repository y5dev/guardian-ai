# Права каталогов данных при обновлении (install-service.ps1 -KeepData) без прав администратора: функции установщика
# берутся из его AST и работают во временном каталоге, владелец которого — текущий пользователь. Запуск —
# agent/tests/install_data_acl.rs. Код выхода 0 — все проверки прошли.
param([Parameter(Mandatory = $true)][string]$Script, [Parameter(Mandatory = $true)][string]$Work)
$ErrorActionPreference = 'Stop'
$Work = [IO.Path]::GetFullPath($Work)

$ast = [Management.Automation.Language.Parser]::ParseFile($Script, [ref]$null, [ref]$null)
foreach ($f in $ast.FindAll({ $args[0] -is [Management.Automation.Language.FunctionDefinitionAst] }, $true)) {
    . ([scriptblock]::Create($f.Extent.Text))
}

$me = [Security.Principal.WindowsIdentity]::GetCurrent().User
$TrustedOwners = @($me.Value)
$guests = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-546')  # метка «права заданы установщиком»
$flags = 'ContainerInherit,ObjectInherit'
$failed = 0
function Check([bool]$ok, [string]$what) {
    if ($ok) { Write-Host "ok   $what" } else { Write-Host "FAIL $what"; $script:failed++ }
}
function Rules([string]$p) {
    $sec = if (Test-Path -LiteralPath $p -PathType Container) { (New-Object IO.DirectoryInfo $p).GetAccessControl() } else { (New-Object IO.FileInfo $p).GetAccessControl() }
    @($sec.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]))
}
function Marked([string]$p) { [bool](Rules $p | Where-Object { $_.IdentityReference -eq $guests }) }
function New-Dir([string]$p) {
    [IO.Directory]::CreateDirectory($p) | Out-Null
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl', $flags, 'None', 'Allow')))
    (New-Object IO.DirectoryInfo $p).SetAccessControl($sec)
}

# New-DataSecurity вызывается между проверкой каталога и назначением прав. Если задан $script:relink, здесь каталог
# переименовывается, а на его место ставится junction на другой каталог.
$script:relink = $null
function New-DataSecurity {
    if ($script:relink) {
        $d = $script:relink; $script:relink = $null
        try {
            Rename-Item -LiteralPath $d.Path -NewName ((Split-Path -Leaf $d.Path) + '.moved')
            New-Item -ItemType Junction -Path $d.Path -Target $d.Target | Out-Null
            $script:relinked = $true
        } catch { $script:relinked = $false }
    }
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($me, 'FullControl', $flags, 'None', 'Allow')))
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($guests, 'ReadAndExecute', $flags, 'None', 'Allow')))
    $sec
}

if (Test-Path -LiteralPath $Work) { cmd.exe /c rmdir /s /q "$Work" }
New-Dir $Work
$outer = Join-Path $Work 'outer'
New-Dir $outer

# 1. Обычный каталог: права заданы.
$logs = Join-Path $Work 'logs'
New-Dir $logs
Protect-DataDir $logs
Check (Marked $logs) 'обычный каталог: права заданы'
Check ((New-Object IO.DirectoryInfo $logs).GetAccessControl().AreAccessRulesProtected) 'обычный каталог: наследование отключено'

# 2. После проверки на месте каталога junction: права цели junction не меняются.
$reports = Join-Path $Work 'reports'
New-Dir $reports
$script:relinked = $null
$script:relink = @{ Path = $reports; Target = $outer }
try { Protect-DataDir $reports } catch { Write-Host "     Protect-DataDir: $_" }
Check (-not (Marked $outer)) "junction после проверки: права цели не изменились (junction создан: $script:relinked)"
if (-not $script:relinked) { Check (Marked $reports) 'junction не создан: права заданы самому каталогу' }
if ((Get-Item -LiteralPath $reports -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { cmd.exe /c rmdir "$reports" }

# 3. Каталог — уже junction: отказ, права цели прежние.
$updates = Join-Path $Work 'updates'
New-Item -ItemType Junction -Path $updates -Target $outer | Out-Null
$threw = $false
try { Protect-DataDir $updates } catch { $threw = $true }
Check ($threw -and -not (Marked $outer)) 'junction вместо каталога: отказ'
cmd.exe /c rmdir "$updates"

# 4. Владелец не из доверенных: отказ.
$TrustedOwners = @('S-1-5-18')
$threw = $false
try { Assert-Trusted $logs } catch { $threw = $true }
Check $threw 'владелец не SYSTEM/администраторы: отказ'
$TrustedOwners = @($me.Value)

# 4а. После проверки logs на месте его родителя junction на каталог со своим logs —
# права того logs не меняются (промежуточные элементы пути разрешаются всегда).
$parent = Join-Path $Work 'data'
New-Dir $parent
$plogs = Join-Path $parent 'logs'
New-Dir $plogs
$oparent = Join-Path $Work 'oparent'
New-Dir $oparent
$ologs = Join-Path $oparent 'logs'
New-Dir $ologs
$script:relinked = $null
$script:relink = @{ Path = $parent; Target = $oparent }
try { Protect-DataDir $plogs } catch { Write-Host "     Protect-DataDir: $_" }
Check (-not (Marked $ologs)) "junction вместо родителя после проверки: права цели не изменились (junction создан: $script:relinked)"
if ((Get-Item -LiteralPath $parent -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { cmd.exe /c rmdir "$parent" }

# 4б. Жёсткая ссылка наружу в каталоге: назначение прав каталогу не меняет права внешнего файла (ни явные, ни
# унаследованные — они общие у всех имён файла).
$hl = Join-Path $Work 'hl'
New-Dir $hl
$ext = Join-Path $outer 'ext.dll'; Set-Content -LiteralPath $ext -Value x
$before = (New-Object IO.FileInfo $ext).GetAccessControl().GetSecurityDescriptorSddlForm('Access')
New-Item -ItemType HardLink -Path (Join-Path $hl 'agent.log') -Target $ext | Out-Null
$ownhl = Join-Path $hl 'actions.log'; Set-Content -LiteralPath $ownhl -Value x
Protect-DataDir $hl
Reset-DataFiles $hl '^(agent|actions)\.log$' 3>$null
$after = (New-Object IO.FileInfo $ext).GetAccessControl().GetSecurityDescriptorSddlForm('Access')
Check ($before -eq $after) "жёсткая ссылка в каталоге: права внешнего файла не изменились ($before -> $after)"
Check (Marked $hl) 'жёсткая ссылка в каталоге: права самому каталогу заданы'
Check ((Marked $ownhl) -and @(Rules $ownhl | Where-Object { -not $_.IsInherited }).Count -eq 0) 'свой файл после Protect-DataDir и сброса наследует новые права каталога'

# 5. Сброс прав файлов: наш обычный файл — только унаследованные права; жёсткая ссылка и junction с нашими именами удалены
# (цели и их права прежние), чужое имя не тронуто.
$files = Join-Path $Work 'files'
New-Dir $files
$mark = New-Object Security.AccessControl.FileSystemAccessRule($guests, 'Read', 'Allow')
function Add-Mark([string]$p) { $s = (New-Object IO.FileInfo $p).GetAccessControl(); $s.AddAccessRule($mark); (New-Object IO.FileInfo $p).SetAccessControl($s) }
$own = Join-Path $files 'agent.log'; Set-Content -LiteralPath $own -Value x; Add-Mark $own
$outside = Join-Path $outer 'keep.txt'; Set-Content -LiteralPath $outside -Value x; Add-Mark $outside
New-Item -ItemType HardLink -Path (Join-Path $files 'actions.log') -Target $outside | Out-Null
New-Item -ItemType Junction -Path (Join-Path $files 'agent.log.old') -Target $outer | Out-Null
$foreign = Join-Path $files 'other.txt'; Set-Content -LiteralPath $foreign -Value x; Add-Mark $foreign
Reset-DataFiles $files '^(agent|actions)\.log(\.old)?$' 3>$null
$r = Rules $own
Check ((-not (Marked $own)) -and @($r | Where-Object { -not $_.IsInherited }).Count -eq 0 -and @($r | Where-Object { $_.IsInherited }).Count -gt 0) 'наш файл: явные права сняты, унаследованные на месте'
Check ((Marked $outside) -and (Get-Content -LiteralPath $outside) -eq 'x') 'жёсткая ссылка наружу: цель и её права не тронуты'
Check (-not (Get-Item -LiteralPath (Join-Path $files 'actions.log') -Force -ErrorAction SilentlyContinue)) 'жёсткая ссылка с нашим именем: запись удалена'
Check (-not (Get-Item -LiteralPath (Join-Path $files 'agent.log.old') -Force -ErrorAction SilentlyContinue)) 'junction с нашим именем: запись удалена'
Check ((Test-Path -LiteralPath $outside) -and (Test-Path -LiteralPath $ext)) 'junction с нашим именем: содержимое цели цело'
Check (Marked $foreign) 'чужое имя: права не тронуты'

# T-0196: журнал и настройка уведомлений — те же унаследованные права каталога, что у остальных файлов данных; шаблоны
# берутся из самого установщика.
$notices = Join-Path $Work 'notices'
New-Dir $notices
$text = [IO.File]::ReadAllText($Script)
foreach ($case in @('logDir', @('notifications.log', 'notifications.log.old')), @('reportDir', @('notifications.json', 'notifications.json.tmp'))) {
    $shape = [regex]::Match($text, '\$' + $case[0] + " = '(\^[^']+)'").Groups[1].Value
    foreach ($n in $case[1]) { $p = Join-Path $notices $n; Set-Content -LiteralPath $p -Value x; Add-Mark $p }
    Reset-DataFiles $notices $shape 3>$null
    foreach ($n in $case[1]) {
        $p = Join-Path $notices $n
        Check ($shape -and (-not (Marked $p)) -and @(Rules $p | Where-Object { -not $_.IsInherited }).Count -eq 0) "${n}: явные права сняты, остались права каталога"
    }
}

# 5а. Остальные записи с нашими именами: жёсткая ссылка на файл «только чтение», пустой каталог и символьные ссылки (если
# есть право их создать; в CI есть) удаляются, цели и их права прежние.
$entries = Join-Path $Work 'entries'
New-Dir $entries
$target = Join-Path $outer 'target.txt'; Set-Content -LiteralPath $target -Value keep; Add-Mark $target
(Get-Item -LiteralPath $target).IsReadOnly = $true
$sddl = (New-Object IO.FileInfo $target).GetAccessControl().GetSecurityDescriptorSddlForm('Access')
$outerSddl = (New-Object IO.DirectoryInfo $outer).GetAccessControl().GetSecurityDescriptorSddlForm('Access')
New-Item -ItemType HardLink -Path (Join-Path $entries 'hard.log') -Target $target | Out-Null
New-Dir (Join-Path $entries 'empty.log')
# mklink, а не New-Item: в Windows PowerShell 5.1 тот требует администратора и в режиме разработчика.
cmd.exe /c mklink (Join-Path $entries 'file.log') $target | Out-Null
$linked = $LASTEXITCODE -eq 0
cmd.exe /c mklink /D (Join-Path $entries 'dir.log') $outer | Out-Null
if (-not ($linked -and $LASTEXITCODE -eq 0)) {
    if ($env:CI) { Check $false 'символьные ссылки созданы' } else { Write-Host '     символьные ссылки не проверены: нет права' }
}
$threw = $false
try { Reset-DataFiles $entries '^(hard|empty|file|dir)\.log$' 3>$null } catch { $threw = $true; Write-Host "     Reset-DataFiles: $_" }
Check (-not $threw) 'записи с нашими именами, не обычные файлы: обновление идёт'
Check (@(Get-ChildItem -LiteralPath $entries -Force).Count -eq 0) 'записи с нашими именами, не обычные файлы: удалены'
Check ((Get-Content -LiteralPath $target) -eq 'keep' -and (Get-Item -LiteralPath $target).IsReadOnly) 'цель ссылок не изменена'
Check ($sddl -eq (New-Object IO.FileInfo $target).GetAccessControl().GetSecurityDescriptorSddlForm('Access')) 'права цели ссылок не изменены'
Check ($outerSddl -eq (New-Object IO.DirectoryInfo $outer).GetAccessControl().GetSecurityDescriptorSddlForm('Access')) 'права каталога-цели не изменены'
(Get-Item -LiteralPath $target).IsReadOnly = $false

# 5б. Непустой каталог с нашим именем: получает имя вне шаблона, содержимое и права прежние, обновление идёт — и повторно,
# и когда переименовать не удалось (внутри открыт файл): тогда каталог остаётся на месте.
$full = Join-Path $Work 'full'
New-Dir $full
$pattern = '^agent\.log$'
$inner = Join-Path $full 'agent.log'
function Sddl([string]$p) {
    $i = if (Test-Path -LiteralPath $p -PathType Container) { New-Object IO.DirectoryInfo $p } else { New-Object IO.FileInfo $p }
    $i.GetAccessControl().GetSecurityDescriptorSddlForm('Access')
}
foreach ($n in 1, 2) {
    New-Dir $inner
    Set-Content -LiteralPath (Join-Path $inner 'a.txt') -Value "keep$n"
    Add-Mark (Join-Path $inner 'a.txt')
    $before = (Sddl $inner), (Sddl (Join-Path $inner 'a.txt')) -join '|'
    $out = @(Reset-DataFiles $full $pattern 3>&1)
    $moved = @(Get-ChildItem -LiteralPath $full -Force | Where-Object { (Get-Content -LiteralPath (Join-Path $_.FullName 'a.txt')) -eq "keep$n" })
    Check (-not (Test-Path -LiteralPath $inner) -and @(Get-ChildItem -LiteralPath $full -Force).Count -eq $n) "непустой каталог с нашим именем: переименован (обновление $n)"
    Check ($moved.Count -eq 1 -and $moved[0].Name -notmatch $pattern) "непустой каталог: содержимое цело, имя вне шаблона (обновление $n)"
    Check ($before -eq ((Sddl $moved[0].FullName), (Sddl (Join-Path $moved[0].FullName 'a.txt')) -join '|')) "непустой каталог: права не изменились (обновление $n)"
    Check ([bool]($out -match 'переименован: ')) "непустой каталог: предупреждение (обновление $n)"
}
New-Dir $inner
Set-Content -LiteralPath (Join-Path $inner 'a.txt') -Value keep
$later = Join-Path $full 'agent.log.old'; Set-Content -LiteralPath $later -Value x; Add-Mark $later
$lock = [IO.File]::Open((Join-Path $inner 'a.txt'), 'Open', 'Read', 'ReadWrite')
$threw = $false; $out = @()
try { $out = @(Reset-DataFiles $full '^agent\.log(\.old)?$' 3>&1) } catch { $threw = $true; Write-Host "     Reset-DataFiles: $_" }
$lock.Dispose()
Check (-not $threw -and [bool]($out -match 'остался на месте')) 'каталог не переименовался: предупреждение, обновление идёт'
Check ((Get-Content -LiteralPath (Join-Path $inner 'a.txt')) -eq 'keep') 'каталог не переименовался: содержимое на месте'
Check (-not (Marked $later)) 'каталог не переименовался: остальные файлы обработаны'

# 5в. Учётные данные облака и статус доступа: файл, жёсткая ссылка и junction с этими именами удаляются, цели целы, другие имена на месте;
# непустой каталог переименован.
$cloud = Join-Path $Work 'cloud'
New-Dir $cloud
Set-Content -LiteralPath (Join-Path $cloud 'cloud-device.bin') -Value x
Set-Content -LiteralPath (Join-Path $cloud 'access-status.bin') -Value x
New-Item -ItemType Junction -Path (Join-Path $cloud 'cloud-device.bin.tmp') -Target $outer | Out-Null
Set-Content -LiteralPath (Join-Path $cloud 'other.bin') -Value x
Remove-CloudDevice $cloud
Check ((@(Get-ChildItem -LiteralPath $cloud -Force | ForEach-Object { $_.Name }) -join '/') -eq 'other.bin') 'учётные данные облака: файл и junction удалены, чужое имя на месте'
Check ((Test-Path -LiteralPath $target) -and (Test-Path -LiteralPath $ext)) 'учётные данные облака: содержимое цели junction цело'
New-Item -ItemType HardLink -Path (Join-Path $cloud 'cloud-device.bin') -Target $target | Out-Null
New-Dir (Join-Path $cloud 'access-status.bin.tmp')
Remove-CloudDevice $cloud
Check (@(Get-ChildItem -LiteralPath $cloud -Force).Count -eq 1 -and (Get-Content -LiteralPath $target) -eq 'keep') 'учётные данные облака: жёсткая ссылка и пустой каталог удалены, цель цела'
$inner = Join-Path $cloud 'cloud-device.bin'
New-Dir $inner
Set-Content -LiteralPath (Join-Path $inner 'a.txt') -Value keep
Remove-CloudDevice $cloud 3>$null
$moved = @(Get-ChildItem -LiteralPath $cloud -Force -Directory)
Check ($moved.Count -eq 1 -and $moved[0].Name -ne 'cloud-device.bin' -and (Get-Content -LiteralPath (Join-Path $moved[0].FullName 'a.txt')) -eq 'keep') 'учётные данные облака: непустой каталог переименован, содержимое цело'

# 5г. Похожие символы Юникода (знак кельвина U+212A, İ U+0130) — не наши имена: запись остаётся, права не сбрасываются.
$like = Join-Path $Work 'like'
New-Dir $like
$names = "cloud-dev$([char]0x0130)ce.bin", "release-v1.json.$([char]0x212A)ey.minisig"
foreach ($n in $names) { $p = Join-Path $like $n; Set-Content -LiteralPath $p -Value x; Add-Mark $p }
Set-Content -LiteralPath (Join-Path $like 'CLOUD-DEVICE.BIN') -Value x
Remove-CloudDevice $like
Reset-DataFiles $like '^(cloud-device\.bin|release-v1\.json\.[a-z0-9]{1,16}\.minisig)$' 3>$null
Check (@($names | Where-Object { -not (Marked (Join-Path $like $_)) }).Count -eq 0) 'похожие символы Юникода: не файл данных'
Check (-not (Test-Path -LiteralPath (Join-Path $like 'CLOUD-DEVICE.BIN'))) 'имя в верхнем регистре — наш файл'

# 5д. Временный каталог Add-Type: убран молча, а если не удалился — предупреждение с путём.
$tmp = Join-Path $Work 'pin-tmp'
New-Dir $tmp
Set-Content -LiteralPath (Join-Path $tmp 'a.txt') -Value x
$lock = [IO.File]::Open((Join-Path $tmp 'a.txt'), 'Open', 'Read', 'None')
$out = @(Remove-TempDir $tmp 3>&1)
$lock.Dispose()
Check ($out.Count -eq 1 -and "$out".Contains($tmp)) 'временный каталог не удалился: предупреждение с путём'
$out = @(Remove-TempDir $tmp 3>&1)
Check ($out.Count -eq 0 -and -not (Test-Path -LiteralPath $tmp)) 'временный каталог удалён: без предупреждения'

# 5е. DACL службы сравнивается по содержимому: другая запись той же строки равна, другое право, SID или набор — нет.
$sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;IU)'
Check ((Get-DaclContent $sddl) -ceq (Get-DaclContent 'O:SYD:(A;;0x201fd;;;S-1-5-18)(A;;0x2018d;;;S-1-5-4)S:(AU;FA;KA;;;WD)')) 'DACL: другая запись тех же прав равна'
foreach ($bad in 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWRPLOCRRC;;;IU)', 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCLCSWLOCRRC;;;BU)', 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)', "$sddl(A;;RP;;;BU)", 'O:SY', 'D:') {
    Check ((Get-DaclContent $sddl) -cne (Get-DaclContent $bad)) "DACL: $bad не равна"
}

# 5ж. Раздел службы в реестре: менять его могут только доверенные. Дескриптор — в памяти, реестр не трогаем.
$KeyOwners = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function Test-Key([string]$sddl) {
    $acl = New-Object Security.AccessControl.RegistrySecurity
    $acl.SetSecurityDescriptorSddlForm($sddl)
    try { Assert-KeySecurity 'key' $acl; $true } catch { $false }
}
$dacl = 'D:(A;CI;KR;;;BU)(A;CI;KA;;;BA)(A;CI;KA;;;SY)(A;CIIO;KA;;;CO)'
foreach ($o in 'O:SY', 'O:BA', "O:$($KeyOwners[2])") { Check (Test-Key "$o$dacl") "раздел службы: $o — права в порядке" }
foreach ($bad in "O:BU$dacl", $dacl, 'O:SYD:', 'O:SYD:NO_ACCESS_CONTROL', "O:SY$dacl(A;;0x2;;;BU)", "O:SY$dacl(A;;0x4;;;WD)", "O:SY$dacl(A;;0x20;;;AU)", "O:SY$dacl(A;;SD;;;BU)", "O:SY$dacl(A;;WD;;;IU)", "O:SY$dacl(A;;WO;;;LS)", "O:SY$dacl(A;CIIO;GA;;;BU)", "O:SY$dacl(A;CIIO;GW;;;BU)", 'O:SYD:(A;;KA;;;SY)(A;CI;KA;;;CO)') {
    Check (-not (Test-Key $bad)) "раздел службы: отказ для $bad"
}

# 5з. Значения раздела службы сверяются с заданными. Раздел заменён объектом в памяти, реестр не трогаем.
$ServicePrivileges = 'SeChangeNotifyPrivilege'
function Test-Values([hashtable]$change) {
    $v = @{ Type = 16; ServiceSidType = 3; RequiredPrivileges = [string[]]@('SeChangeNotifyPrivilege'); FailureCommand = ''
        FailureActions = [byte[]](@(128, 81, 1, 0) + @(0) * 8 + @(3, 0, 0, 0, 20, 0, 0, 0) + @(1, 0, 0, 0, 96, 234, 0, 0) * 3) }
    foreach ($n in $change.Keys) { $v[$n] = $change[$n] }
    $k = New-Object psobject -Property @{ V = $v } | Add-Member -PassThru ScriptMethod GetValue { param($n) , $this.V[$n] }
    try { Assert-ServiceValues $k; $true } catch { $script:why = "$_"; $false }
}
Check (Test-Values @{}) "значения службы в порядке $script:why"
foreach ($bad in @{ Type = 32 }, @{ ServiceSidType = 1 }, @{ ServiceSidType = $null }, @{ ServiceSidType = '3' }, @{ RequiredPrivileges = $null },
    @{ RequiredPrivileges = [string[]]@('SeChangeNotifyPrivilege', 'SeSystemtimePrivilege') }, @{ RequiredPrivileges = 'SeChangeNotifyPrivilege' },
    @{ FailureCommand = 'cmd.exe' }, @{ FailureCommand = '0' }, @{ RebootMessage = 'x' }, @{ FailureActionsOnNonCrashFailures = 1 }, @{ FailureActions = $null },
    @{ FailureActions = [byte[]](@(128, 81, 1, 0) + @(0) * 8 + @(3, 0, 0, 0, 20, 0, 0, 0) + @(3, 0, 0, 0, 96, 234, 0, 0) * 3) }) {
    $n = @($bad.Keys)[0]
    Check (-not (Test-Values $bad) -and $script:why -ceq "Значение $n службы не то") "значения службы: отказ для $n = $($bad[$n])"
}
$progDir = $Work
Initialize-GuardianKey
Check ([bool]('GuardianKey' -as [type]) -and -not (Get-ChildItem -LiteralPath $Work -Filter 'key-*')) 'удаление подразделов реестра: код собран, временный каталог убран'

# 6. После перечисления на месте каталога junction на другой каталог с файлом того же имени —
# права того файла не меняются (icacls /L не переходит только по последнему элементу пути).
$listed = Join-Path $Work 'listed'
New-Dir $listed
$own = Join-Path $listed 'agent.log'; Set-Content -LiteralPath $own -Value x; Add-Mark $own
$outside = Join-Path $outer 'agent.log'; Set-Content -LiteralPath $outside -Value x; Add-Mark $outside
$script:relinked = $null
function Get-ChildItem {
    $r = @(Microsoft.PowerShell.Management\Get-ChildItem @args)
    try {
        Rename-Item -LiteralPath $listed -NewName 'listed.moved'
        New-Item -ItemType Junction -Path $listed -Target $outer | Out-Null
        $script:relinked = $true
    } catch { $script:relinked = $false }
    $r
}
try { Reset-DataFiles $listed '^agent\.log$' 3>$null } catch { Write-Host "     Reset-DataFiles: $_" }
Remove-Item Function:\Get-ChildItem
Check (Marked $outside) "junction после перечисления: права другого файла не изменились (junction создан: $script:relinked)"
if (-not $script:relinked) { Check (-not (Marked $own)) 'junction не создан: права своего файла сброшены' }
if ((Get-Item -LiteralPath $listed -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) { cmd.exe /c rmdir "$listed" }

# 6а. Наш файл не открывается (держат открытым с общим доступом только на удаление), но запись удалить можно: удаляется
# само имя в каталоге, обновление идёт. Имя — жёсткая ссылка на внешний файл: внешний файл цел.
$gone = Join-Path $Work 'gone'
New-Dir $gone
$keep = Join-Path $outer 'held-keep.txt'; Set-Content -LiteralPath $keep -Value keep
$name = Join-Path $gone 'agent.log'
New-Item -ItemType HardLink -Path $name -Target $keep | Out-Null
$other = Join-Path $gone 'actions.log'; Set-Content -LiteralPath $other -Value x; Add-Mark $other
$lock = [IO.File]::Open($keep, 'Open', 'Read', 'Delete')
$threw = $false
try { Reset-DataFiles $gone '^(agent|actions)\.log$' 3>$null } catch { $threw = $true; Write-Host "     Reset-DataFiles: $_" }
$lock.Dispose()
Check (-not $threw) 'наш файл не открывается, но удаляется: обновление идёт'
Check (-not (Get-Item -LiteralPath $name -Force -ErrorAction SilentlyContinue)) 'наш файл не открывается: запись удалена'
Check ((Get-Content -LiteralPath $keep) -eq 'keep') 'удалено имя, а не цель жёсткой ссылки'
Check (-not (Marked $other)) 'остальные наши файлы после удаления записи обработаны'

# 6б. Удаление записи не идёт по ссылке в пути: каталог (опустошённый и превращённый в junction) ведёт в другой каталог —
# отказ, файл с тем же именем там цел.
$jdir = Join-Path $Work 'jdir'
$outerLog = Join-Path $outer 'agent.log'
if (-not (Test-Path -LiteralPath $outerLog)) { Set-Content -LiteralPath $outerLog -Value x }
New-Item -ItemType Junction -Path $jdir -Target $outer | Out-Null
$threw = $false
try { [GuardianPin]::Remove((Join-Path $jdir 'agent.log'), $false) } catch { $threw = $true }
Check ($threw -and (Test-Path -LiteralPath $outerLog)) 'удаление записи через junction в пути: отказ, файл в другом каталоге цел'
cmd.exe /c rmdir "$jdir"

# 7. Наш файл держат открытым без общего доступа: ни открыть, ни удалить — отказ (откат), а не пропуск с прежними правами.
$held = Join-Path $Work 'held'
New-Dir $held
$own = Join-Path $held 'agent.log'; Set-Content -LiteralPath $own -Value x
$lock = [IO.File]::Open($own, 'Open', 'Read', 'None')
$threw = $false
try { Reset-DataFiles $held '^agent\.log$' 3>$null } catch { $threw = $true }
$lock.Dispose()
Check $threw 'наш файл удерживается открытым: отказ'
Check (Test-Path -LiteralPath $own) 'наш файл удерживается открытым: запись на месте'

cmd.exe /c rmdir /s /q "$Work"
if ($failed) { Write-Host "провалено проверок: $failed"; exit 1 }
