#Requires -RunAsAdministrator
# Устанавливает службу GuardianAI. Требует прав администратора. Использование:
#   powershell -ExecutionPolicy Bypass -File install-service.ps1 -Exe <путь\к\guardian-agent.exe> [-Start] [-KeepData] [-KeepFiles]
# -KeepData — обновление: данные прошлой версии (%ProgramData%\GuardianAI) остаются и принимаются, если создал
# администратор и они не ссылки; без флага существующий каталог — отказ. Любая ошибка после создания службы откатывает
# установку (uninstall-service.ps1): половинчатой установки не остаётся. Служба прошлой версии, остановленная
# `uninstall-service.ps1 -KeepService`, при -KeepData настраивается заново, а не создаётся; при ошибке она остаётся
# остановленной и отключённой.
# data-inventory: DI-011, DI-015 (docs/DATA_INVENTORY.md) — создаёт каталоги этих данных. Сам скрипт ничего не собирает: API
# реестра в нём только чистит раздел собственной службы.
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [switch]$Start,
    [switch]$KeepData,
    # Файлы в каталоге установки ведёт MSI (кладёт, убирает и возвращает при откате): при сбое откат их не удаляет.
    [switch]$KeepFiles
)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'

if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "Не найден файл: $Exe" }
$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($svc) {
    # DeleteFlag — служба помечена к удалению: ни настроить её, ни создать новую с тем же именем Windows не даст.
    if ([Microsoft.Win32.Registry]::GetValue("HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$name", 'DeleteFlag', 0) -eq 1) {
        throw "Служба $name помечена к удалению; ничего не изменено. Закройте программы, где она открыта (например, «Службы»), или перезагрузите компьютер и повторите."
    }
    if (-not $KeepData) { throw "Служба $name уже установлена; сначала uninstall-service.ps1." }
    if ($svc.Status -ne 'Stopped') { throw "Служба $name работает; сначала uninstall-service.ps1 -KeepFiles -KeepService." }
}

# SID вместо имён — не зависит от локализации Windows: SYSTEM, Администраторы, LocalService, Пользователи.
# Пути — через API, а не переменные среды (их может подменить запустивший процесс).
# Имена файлов в updates (agent/src/update_manifest.rs: манифест, подписи `<манифест>.<ключ>.minisig`, пакет) и их
# временные копии. Тот же шаблон у uninstall-service.ps1 — меняйте вместе.
$UpdatesFiles = '^(release-v1\.json(\.[a-z0-9]{1,16}\.minisig)?|GuardianAI-[0-9]+\.[0-9]+\.[0-9]+\.msi|state\.json|consent)(\.tmp)?$'
# Имена файлов в threats (agent/src/threat_data.rs: согласие, индекс, наборы, временные). Тот же шаблон у uninstall-service.ps1.
$ThreatsFiles = '^(consent|index\.(json|tmp)|(download|parsed)\.tmp|(kev|modified|[0-9]{4})-[0-9a-f]{64}\.jsonl)$'
$progDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GuardianAI'
$dataDir = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'GuardianAI'
$logDir = Join-Path $dataDir 'logs'
$reportDir = Join-Path $dataDir 'reports'
# Входящие обновления (ADR 0003): пишет служба, читает подкоманда `update` от администратора. ACL — как у reports.
$updatesDir = Join-Path $dataDir 'updates'
# Данные об уязвимостях CISA KEV и NVD и согласие на их загрузку (T-0155): пишет служба и guardian-fix.exe. ACL — как у reports.
$threatsDir = Join-Path $dataDir 'threats'

# Предпроверка (до любых изменений): %ProgramData%\GuardianAI не должен существовать — его мог создать заранее обычный
# пользователь (подмена/ссылка). Проверять чужое дерево и доверять ему нельзя, поэтому отказ; удалите вручную
# (uninstall-service.ps1 -PurgeLogs убирает каталог, созданный установщиком).
$TrustedOwners = 'S-1-5-18', 'S-1-5-32-544'
# Проверка по дескриптору (Open-Pinned): каталог, не ссылка, конечный путь — $p, владелец — SYSTEM или администраторы.
function Assert-Pinned($h, [string]$p) {
    if (-not ([GuardianPin]::Is($h, $p, $true) -and $TrustedOwners -contains [GuardianPin]::Owner($h))) {
        throw "$p создан не администратором или является ссылкой."
    }
}
function Assert-Trusted([string]$p) { $h = Open-Pinned $p; try { Assert-Pinned $h $p } finally { $h.Dispose() } }
if (-not $KeepData -and (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue)) {
    throw "$dataDir уже существует; удалите его вручную (uninstall-service.ps1 -PurgeLogs) и повторите."
}

# Каталог с исполняемым файлом защищён: менять его могут только SYSTEM и администраторы (иначе — подмена службы).
$eventKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI'
$createdData = $false
try {
New-Item -ItemType Directory -Force -Path $progDir | Out-Null
& icacls.exe $progDir /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-19:(OI)(CI)RX' '*S-1-5-32-545:(OI)(CI)RX' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'icacls: каталог службы' }
$dest = Join-Path $progDir 'guardian-agent.exe'
# Установщик MSI кладёт exe в каталог сам (источник и назначение совпадают) — копировать не нужно.
if ((Resolve-Path -LiteralPath $Exe).Path -ne $dest) { Copy-Item -LiteralPath $Exe -Destination $dest -Force }

# ImagePath в кавычках (защита от unquoted path); New-Service передаёт строку в CreateService как есть.
# Automatic — последним шагом, когда учётная запись и sidtype уже заданы.
$imagePath = '"{0}" service' -f $dest
$svcKey = "HKLM:\SYSTEM\CurrentControlSet\Services\$name"
# Строка аргументов sc.exe как есть. Start-Process, а не `&`: строку с кавычками внутри и пустой аргумент PowerShell 5.1 и 7
# передают по-разному.
function Invoke-Sc([string]$arguments, [string]$what) {
    $sc = Start-Process (Join-Path ([Environment]::SystemDirectory) 'sc.exe') -NoNewWindow -Wait -PassThru -ArgumentList $arguments
    if ($sc.ExitCode -ne 0) { throw $what }
}
# Содержимое DACL (вид, флаги, маска, SID и порядок записей), а не текст SDDL: те же права Windows может записать иначе.
function Get-DaclContent([string]$sddl) {
    $acl = (New-Object Security.AccessControl.RawSecurityDescriptor($sddl)).DiscretionaryAcl
    if ($null -eq $acl) { return '' }
    $bytes = New-Object byte[] $acl.BinaryLength
    $acl.GetBinaryForm($bytes, 0)
    [Convert]::ToBase64String($bytes)
}
# Временный каталог Add-Type: не удалился (файл в нём держит, например, антивирус) — предупреждение с путём, не ошибка.
function Remove-TempDir([string]$p) {
    Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $p) { Write-Warning "Временный каталог не удалён: $p" }
}
# Раздел службы в реестре: менять его могут только SYSTEM, администраторы и TrustedInstaller. Иначе обычный пользователь
# записал бы ImagePath, ObjectName или Environment и получил права службы. Та же проверка — check_service_key в
# agent/tests/service_lifecycle.rs.
$KeyOwners = 'S-1-5-18', 'S-1-5-32-544', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464'
function Assert-KeySecurity([string]$path, $acl) {
    $sid = [Security.Principal.SecurityIdentifier]
    $owner = $acl.GetOwner($sid)
    if (-not $owner -or $KeyOwners -notcontains $owner.Value) { throw "Владелец раздела службы не тот: $path ($owner)" }
    $rules = @($acl.GetAccessRules($true, $true, $sid))
    if (-not $rules) { throw "Права на раздел службы не прочитаны: $path" }
    # SetValue, CreateSubKey, CreateLink, Delete, WRITE_DAC, WRITE_OWNER, GENERIC_ALL, GENERIC_WRITE.
    $write = 0x2 -bor 0x4 -bor 0x20 -bor 0x10000 -bor 0x40000 -bor 0x80000 -bor 0x10000000 -bor 0x40000000
    foreach ($r in $rules) {
        $who = $r.IdentityReference.Value
        if ($r.AccessControlType -eq 'Deny' -or $KeyOwners -contains $who) { continue }
        # CREATOR OWNER действует только на новые подразделы, а создать их может лишь доверенный.
        if ($who -eq 'S-1-3-0' -and ($r.PropagationFlags -band [Security.AccessControl.PropagationFlags]::InheritOnly)) { continue }
        if ([int]$r.RegistryRights -band $write) { throw "Раздел службы могут менять посторонние: $path ($who)" }
    }
}
# Удаление подразделов без перехода по ссылкам реестра (REG_LINK): RegistryKey.DeleteSubKeyTree открыл бы цель ссылки и
# стёр её содержимое. Add-Type — во временном подкаталоге каталога установки: туда пишут только SYSTEM и администраторы.
function Initialize-GuardianKey {
    if ('GuardianKey' -as [type]) { return }
    $tmp = Join-Path $progDir ('key-' + [guid]::NewGuid().ToString('N'))
    [IO.Directory]::CreateDirectory($tmp) | Out-Null
    $saved = $env:TMP, $env:TEMP
    try {
        $env:TMP = $tmp; $env:TEMP = $tmp
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class GuardianKey {
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegOpenKeyExW(SafeRegistryHandle key, string name, uint options, uint access, out SafeRegistryHandle h);
    [DllImport("advapi32.dll", CharSet = CharSet.Unicode)]
    static extern int RegEnumKeyExW(SafeRegistryHandle key, uint index, StringBuilder name, ref uint len, IntPtr reserved, IntPtr cls, IntPtr clsLen, IntPtr time);
    [DllImport("ntdll.dll")]
    static extern int NtDeleteKey(SafeRegistryHandle key);
    public static void RemoveChildren(SafeRegistryHandle key) {
        for (;;) {
            StringBuilder name = new StringBuilder(256);
            uint len = 256;
            int e = RegEnumKeyExW(key, 0, name, ref len, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (e == 259) return;  // ERROR_NO_MORE_ITEMS
            if (e != 0) throw new Win32Exception(e);
            SafeRegistryHandle h;
            // REG_OPTION_OPEN_LINK: открывается сама ссылка; DELETE | KEY_READ. Удаляется именно открытый раздел.
            e = RegOpenKeyExW(key, name.ToString(), 8, 0x30019, out h);
            if (e != 0) throw new Win32Exception(e, name.ToString());
            using (h) {
                RemoveChildren(h);
                int s = NtDeleteKey(h);
                if (s < 0) throw new InvalidOperationException(name + ": NTSTATUS 0x" + s.ToString("X8"));
            }
        }
    }
}
'@
    } finally {
        $env:TMP = $saved[0]; $env:TEMP = $saved[1]
        Remove-TempDir $tmp
    }
}
# Раздел службы — как у новой: наследуемые от Services права и только те значения, что бывают после чистой установки
# (их ниже задаёт или сбрасывает sc.exe). Подразделы удаляются все: Security заново создаст `sc sdset`. Сначала и ещё раз
# после смены прав: прежние могли пускать посторонних. Дескриптор, открытый ими раньше, прав не теряет:
# изменения через него до запуска ловит повторная сверка, после неё — ничто (docs/THREAT_MODEL.md, УГ-12).
$KeyValues = 'Type', 'Start', 'ErrorControl', 'ImagePath', 'DisplayName', 'Description', 'ObjectName', 'DependOnService',
    'DependOnGroup', 'Group', 'DelayedAutostart', 'ServiceSidType', 'RequiredPrivileges', 'FailureActions',
    'FailureActionsOnNonCrashFailures', 'FailureCommand', 'RebootMessage'
function Reset-ServiceKey {
    Initialize-GuardianKey
    $k = [Microsoft.Win32.Registry]::LocalMachine.OpenSubKey("SYSTEM\CurrentControlSet\Services\$name",
        [Microsoft.Win32.RegistryKeyPermissionCheck]::ReadWriteSubTree, [Security.AccessControl.RegistryRights]::FullControl)
    try {
        [GuardianKey]::RemoveChildren($k.Handle)
        $sec = New-Object Security.AccessControl.RegistrySecurity
        $sec.SetAccessRuleProtection($false, $false)
        $owner = $k.GetAccessControl([Security.AccessControl.AccessControlSections]::Owner).GetOwner([Security.Principal.SecurityIdentifier])
        if (-not $owner -or $KeyOwners -notcontains $owner.Value) { $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544'))) }
        $k.SetAccessControl($sec)
        [GuardianKey]::RemoveChildren($k.Handle)
        foreach ($v in $k.GetValueNames()) { if ($KeyValues -notcontains $v) { $k.DeleteValue($v) } }
    } finally { $k.Close() }
}
# Значения раздела, от которых зависят права процесса службы и действия при сбое, — с тем, что задаёт этот скрипт.
function Assert-ServiceValues($k) {
    foreach ($e in @(@('Type', 0x10), @('ServiceSidType', 3))) {
        if ($k.GetValue($e[0]) -isnot [int] -or $k.GetValue($e[0]) -ne $e[1]) { throw "Значение $($e[0]) службы не то" }
    }
    $p = $k.GetValue('RequiredPrivileges')
    if ($p -isnot [string[]] -or $p.Count -ne 1 -or $p[0] -cne $ServicePrivileges) { throw 'Значение RequiredPrivileges службы не то' }
    foreach ($n in 'FailureCommand', 'RebootMessage') { if ("$($k.GetValue($n))" -ne '') { throw "Значение $n службы не то" } }
    if ("$($k.GetValue('FailureActionsOnNonCrashFailures'))" -notin '', '0') { throw 'Значение FailureActionsOnNonCrashFailures службы не то' }
    # SERVICE_FAILURE_ACTIONS: срок сброса 86400 с; байты 4–11 (указатели) не значат ничего; 3 действия со смещения 20:
    # перезапуск (1) через 60000 мс.
    $f = $k.GetValue('FailureActions')
    $want = '128,81,1,0,3,0,0,0,20,0,0,0' + ',1,0,0,0,96,234,0,0' * 3
    if ($f -isnot [byte[]] -or $f.Count -ne 44 -or (($f[0..3] + $f[12..43]) -join ',') -cne $want) { throw 'Значение FailureActions службы не то' }
}
# Сверка настроенной службы: после настройки и ещё раз перед запуском. Реестр и SDDL, а не текст `sc qc`: он зависит от
# языка Windows.
function Assert-ServiceConfig {
    $k = Get-Item -LiteralPath $svcKey
    # Подразделы — до обхода их прав: обход пошёл бы и по ссылке реестра. Security создаёт `sc sdset`.
    $extra = @($k.GetValueNames() | Where-Object { $KeyValues -notcontains $_ }) + @($k.GetSubKeyNames() | Where-Object { $_ -ne 'Security' })
    if ($extra.Count) { throw "В разделе службы лишнее: $($extra -join ', ')" }
    # Как записано, без подстановки переменных.
    $path = $k.GetValue('ImagePath', '', [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
    if ([string]$path -cne $imagePath) { throw "ImagePath службы не тот: $path" }
    foreach ($key in @($k) + @(Get-ChildItem -LiteralPath $svcKey -Recurse)) { Assert-KeySecurity $key.Name $key.GetAccessControl() }
    $account = $k.GetValue('ObjectName')
    # По SID, а не по имени; имя, которое не разрешилось (LocalSystem), — тоже не та запись.
    $accountSid = try { (New-Object Security.Principal.NTAccount($account)).Translate([Security.Principal.SecurityIdentifier]).Value } catch { '' }
    if ($accountSid -ne 'S-1-5-19') { throw "Учётная запись службы не та: $account" }
    $depends = @($k.GetValue('DependOnService')) + @($k.GetValue('DependOnGroup')) | Where-Object { $_ }
    if ($depends) { throw "У службы есть зависимости: $depends" }
    Assert-ServiceValues $k
    $sddl = (& sc.exe sdshow $name) -join ''
    if ($LASTEXITCODE -ne 0) { throw 'sc sdshow' }
    if ((Get-DaclContent $sddl) -cne (Get-DaclContent $ServiceSddl)) { throw "DACL службы не тот: $sddl" }
}
# DACL объекта службы: SYSTEM и администраторы — полный доступ; остальные — только чтение состояния
# (без запуска, остановки и смены конфигурации).
$ServiceSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
$about = @{ DisplayName = 'Guardian AI'; Description = 'Фоновая служба Guardian AI: состояние защиты Windows (только чтение; из сети — только данные об уязвимостях с сайтов CISA и NVD и обновления программы, и только с согласия пользователя).' }
if ($svc) {
    # Обновление: всё, что задаёт New-Service, задаём заново — прежним настройкам не доверяем. Триггеры
    # сначала убирает SCM, затем раздел службы приводится к виду новой (Reset-ServiceKey). У службы без триггеров
    # `triggerinfo delete` — ошибка, поэтому сначала смотрим, есть ли они. Отложенный автозапуск сбрасывает `start= auto` в конце.
    if (Test-Path -Path "$svcKey\TriggerInfo\*") {
        & sc.exe triggerinfo $name delete | Out-Null
        if ($LASTEXITCODE -ne 0) { throw 'sc triggerinfo' }
    }
    Reset-ServiceKey
} else {
    New-Service -Name $name -BinaryPathName $imagePath -StartupType Disabled @about | Out-Null
}
# Сразу после Reset-ServiceKey: он удалил подраздел Security, и до sdset прав службы в реестре нет.
& sc.exe sdset $name $ServiceSddl | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sdset' }
if ($svc) {
    Invoke-Sc ('config {0} type= own start= disabled error= normal depend= / group= "" binPath= "\"{1}\" service"' -f $name, $dest) 'sc config binPath'
    Set-Service -Name $name @about
}

# Учётная запись: встроенная LocalService (минимум привилегий). Итоговая модель привилегий — открытый вопрос (docs/ARCHITECTURE.md).
& sc.exe config $name obj= 'NT AUTHORITY\LocalService' | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc config obj' }
# Recovery: только перезапуск самой службы; внешних команд (run) нет.
& sc.exe sidtype $name restricted | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc sidtype' }
# Проверка результата: ровно RESTRICTED (UNRESTRICTED тоже содержит эту подстроку). Иначе служба получит доступ
# к ресурсам как LocalService — установку прерываем (откат в catch).
if (((& sc.exe qsidtype $name) | Out-String) -notmatch '(?m)^\s*SERVICE_SID_TYPE:\s+RESTRICTED\s*$') { throw 'sidtype службы не RESTRICTED' }
# Явный список прав (ADR 0003, «Часы»): права не из списка Windows убирает из процесса службы при запуске. У LocalService по
# умолчанию есть SeSystemtimePrivilege — взломанная служба «оживила» бы просроченный манифест обновления. Службе хватает
# SeChangeNotifyPrivilege (обход проверки на промежуточных каталогах): IPC узнаёт клиента имперсонацией уровня
# «идентификация», для неё SeImpersonatePrivilege не нужен. Проверка результата — как у sidtype: список не тот → откат.
$ServicePrivileges = 'SeChangeNotifyPrivilege'
& sc.exe privs $name $ServicePrivileges | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc privs' }
$privs = [regex]::Matches(((& sc.exe qprivs $name) | Out-String), 'Se[A-Za-z]+Privilege') | ForEach-Object { $_.Value }
if (($privs -join '/') -cne $ServicePrivileges) { throw "Права службы не те: $($privs -join ', ')" }
Invoke-Sc "failure $name reset= 86400 reboot= `"`" command= `"`" actions= restart/60000/restart/60000/restart/60000" 'sc failure'
& sc.exe failureflag $name 0 | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc failureflag' }
Assert-ServiceConfig

# Каталог журналов: создаётся сразу с защищённым ACL (без окна, когда он доступен обычным пользователям): SYSTEM и
# администраторы — полный доступ, сама служба (её service SID) — запись. Служба каталог не создаёт.
# Каждому каталогу — свой объект: DirectorySecurity.SetAccessControl пишет только изменённые разделы, и после первой
# записи тот же объект для следующих каталогов ничего бы не менял.
$svcSid = (New-Object Security.Principal.NTAccount("NT SERVICE\$name")).Translate([Security.Principal.SecurityIdentifier])
function New-DataSecurity {
    $sec = New-Object Security.AccessControl.DirectorySecurity
    $sec.SetAccessRuleProtection($true, $false)
    $sec.SetOwner((New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    $flags = 'ContainerInherit,ObjectInherit'
    foreach ($who in 'S-1-5-18', 'S-1-5-32-544') {
        $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier($who)), 'FullControl', $flags, 'None', 'Allow')))
    }
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule($svcSid, 'Modify', $flags, 'None', 'Allow')))
    # OWNER RIGHTS (S-1-3-4): владелец файла получает только чтение прав, а не неявные WRITE_DAC/READ_CONTROL. Иначе файл,
    # созданный обычным пользователем при ослабленных правах, остался бы его собственностью, и он вернул бы себе доступ.
    # Службе хватает права Modify для её service SID (ключ restricted-токена); неявные права владельца ей не нужны.
    $sec.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier('S-1-3-4')), 'ReadPermissions', $flags, 'InheritOnly', 'Allow')))
    $sec
}
# Права каталогу задаём по удерживаемому и проверенному дескриптору (SetKernelObjectSecurity): путь после проверки не
# разрешается заново (права получает именно проверенный каталог), и права не
# распространяются на содержимое (права файла, на который ведёт жёсткая ссылка из каталога, не меняются). Своим
# файлам права сбрасывает Reset-DataFiles.
function Protect-DataDir([string]$d) {
    $h = Open-Pinned $d -Write
    try {
        Assert-Pinned $h $d
        [GuardianPin]::SetSecurity($h, (New-DataSecurity).GetSecurityDescriptorBinaryForm())
    } finally { $h.Dispose() }
}
# Add-Type компилирует во временном каталоге процесса (TMP/TEMP). $tmp — каталог, куда пишут только SYSTEM и
# администраторы; пусто — каталог процесса.
function Initialize-GuardianPin([string]$tmp) {
    if ('GuardianPin' -as [type]) { return }
    $saved = $env:TMP, $env:TEMP
    if ($tmp) { $env:TMP = $tmp; $env:TEMP = $tmp }
    try {
        Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Text;
using Microsoft.Win32.SafeHandles;
public static class GuardianPin {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info info);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder buf, uint len, uint flags);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool GetKernelObjectSecurity(SafeFileHandle h, uint info, byte[] sd, uint len, out uint needed);
    [DllImport("advapi32.dll", SetLastError = true)]
    static extern bool SetKernelObjectSecurity(SafeFileHandle h, uint info, byte[] sd);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, ref uint info, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, byte[] info, uint size);
    [StructLayout(LayoutKind.Sequential)]
    struct Info { public uint Attributes, C1, C2, A1, A2, W1, W2, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }
    // READ_CONTROL | FILE_READ_DATA | FILE_READ_ATTRIBUTES (без доступа к данным режим совместного доступа не действует и
    // переименование проходит), для write — ещё WRITE_DAC | WRITE_OWNER; FILE_SHARE_READ | FILE_SHARE_WRITE; OPEN_EXISTING;
    // OPEN_REPARSE_POINT, для каталога — ещё BACKUP_SEMANTICS (без него каталог не открыть). Файл — без BACKUP_SEMANTICS:
    // при включённых SeBackupPrivilege и SeRestorePrivilege (администратор, SYSTEM) он не учитывает режим совместного
    // доступа и DACL, и файл, открытый другим процессом без общего доступа, открылся бы.
    public static SafeFileHandle Open(string path, bool write, bool dir) {
        SafeFileHandle h = CreateFileW(path, 0x20081u | (write ? 0xC0000u : 0u), 3, IntPtr.Zero, 3, dir ? 0x02200000u : 0x00200000u, IntPtr.Zero);
        if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), path);
        return h;
    }
    public static bool Is(SafeFileHandle h, string expected, bool dir) {
        Info i;
        if (!GetFileInformationByHandle(h, out i)) return false;
        // 0x400 — FILE_ATTRIBUTE_REPARSE_POINT, 0x10 — FILE_ATTRIBUTE_DIRECTORY.
        if ((i.Attributes & 0x400) != 0 || ((i.Attributes & 0x10) != 0) != dir || (!dir && i.Links != 1)) return false;
        return PathIs(h, expected);
    }
    // Конечный путь объекта — ровно expected: ни один элемент пути (в том числе каталог, превращённый в junction на месте)
    // не увёл в другое место.
    static bool PathIs(SafeFileHandle h, string expected) {
        StringBuilder sb = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
        return n > 0 && n < sb.Capacity && string.Equals(sb.ToString(), @"\\?\" + expected, StringComparison.OrdinalIgnoreCase);
    }
    public static string Owner(SafeFileHandle h) {
        uint n;
        GetKernelObjectSecurity(h, 1, null, 0, out n);  // OWNER_SECURITY_INFORMATION: сначала размер
        byte[] sd = new byte[n];
        if (!GetKernelObjectSecurity(h, 1, sd, n, out n)) throw new Win32Exception();
        return new RawSecurityDescriptor(sd, 0).Owner.Value;
    }
    // Удаляет саму запись path (ссылку, а не её цель; у жёсткой ссылки — только это имя): DELETE, без перехода по ссылке.
    // POSIX-семантика — имя исчезает сразу, даже если объект держат открытым другие (с общим доступом на удаление).
    // Удаление ставится, только если конечный путь открытого объекта — ровно path (DELETE | FILE_READ_ATTRIBUTES).
    // Файл — OPEN_REPARSE_POINT без BACKUP_SEMANTICS, чтобы режим совместного доступа действовал (см. Open); dir — каталог
    // или ссылка на каталог: без BACKUP_SEMANTICS не открыть. Непустой каталог система не удаляет — исключение.
    public static void Remove(string path, bool dir) {
        using (SafeFileHandle h = CreateFileW(path, 0x10080, 7, IntPtr.Zero, 3, dir ? 0x02200000u : 0x00200000u, IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error(), path);
            if (!PathIs(h, path)) throw new InvalidOperationException(path + ": путь ведёт в другое место, запись не удалена.");
            // FileDispositionInfoEx: DELETE | POSIX_SEMANTICS (Windows 10 1709+) | IGNORE_READONLY_ATTRIBUTE (1809+). Атрибут
            // «только чтение» у жёсткой ссылки общий с целью: снять его перед удалением — изменить цель.
            uint posix = 0x13;
            uint plain = 1;  // FileDispositionInfo: DeleteFile
            if (!SetFileInformationByHandle(h, 21, ref posix, 4) && !SetFileInformationByHandle(h, 4, ref plain, 1))
                throw new Win32Exception(Marshal.GetLastWin32Error(), path);
        }
    }
    // Переименовывает каталог path в to (полный путь в том же каталоге) по дескриптору, с той же сверкой конечного пути, что
    // у Remove. Существующую запись не заменяет; содержимое и права не меняются.
    public static void RenameDir(string path, string to) {
        using (SafeFileHandle h = CreateFileW(path, 0x10080, 7, IntPtr.Zero, 3, 0x02200000, IntPtr.Zero)) {
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!Is(h, path, true)) throw new InvalidOperationException("путь ведёт в другое место.");
            // FILE_RENAME_INFO: ReplaceIfExists = 0, RootDirectory = 0 (каждое — в размер указателя), длина имени, имя.
            byte[] name = Encoding.Unicode.GetBytes(to);
            int at = IntPtr.Size * 2 + 4;
            byte[] info = new byte[at + name.Length + 2];
            BitConverter.GetBytes(name.Length).CopyTo(info, at - 4);
            name.CopyTo(info, at);
            if (!SetFileInformationByHandle(h, 3, info, (uint)info.Length)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
    // NtSetSecurityObject: только этот объект, без наследования от родителя и распространения на содержимое.
    // DACL | PROTECTED_DACL, владелец — если задан в sd.
    public static void SetSecurity(SafeFileHandle h, byte[] sd) {
        uint info = 0x80000004u | (new RawSecurityDescriptor(sd, 0).Owner != null ? 1u : 0u);
        if (!SetKernelObjectSecurity(h, info, sd)) throw new Win32Exception();
    }
}
'@
    } finally { $env:TMP = $saved[0]; $env:TEMP = $saved[1] }
}
function Open-Pinned([string]$p, [switch]$Write, [switch]$File) { Initialize-GuardianPin; [GuardianPin]::Open($p, [bool]$Write, -not $File) }
# Имя подходит под шаблон файлов данных. Только ASCII и без правил языка системы: сравнение без учёта регистра может приравнять к
# k и i похожие символы Юникода (знак кельвина U+212A, İ U+0130), а файловая система — нет.
function Test-DataName([string]$n, [string]$pattern) {
    $n -cmatch '^[\x00-\x7F]+$' -and [regex]::IsMatch($n, $pattern, 'IgnoreCase, CultureInvariant')
}
# Внутри каталога права сбрасываем только у обычных файлов с нашими именами на верхнем уровне. icacls /L не переходит
# по ссылке лишь в последнем элементе пути, поэтому каталог и файл держим открытыми (Open-Pinned) до конца icacls: путь
# ведёт к проверенным объектам до конца сброса.
# Запись с нашим именем, которая не обычный файл с одной ссылкой (ссылка, жёсткая ссылка, пустой каталог), удаляется сама,
# без изменения цели: служба такой файл не читает (agent/src/log.rs, open_checked). Непустой каталог с именем файла данных
# не останавливает обновление: он получает имя вне наших шаблонов, а не удалось — остаётся на месте; служба работает и так.
# Остальное, что не удалилось, — отказ и откат.
function Remove-DataEntry($f) {
    $p = $f.FullName
    try {
        [GuardianPin]::Remove($p, $f.PSIsContainer)
        if (Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue) { throw 'запись осталась на месте' }
    } catch {
        if (-not $f.PSIsContainer -or ($f.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "${p}: удалить не удалось. $_" }
        $new = "$p.moved-$([guid]::NewGuid().ToString('N'))"
        try { [GuardianPin]::RenameDir($p, $new); Write-Warning "Каталог с именем файла данных переименован: $p -> $new" }
        catch { Write-Warning "Каталог с именем файла данных остался на месте, переименовать не удалось: $p. $_" }
    }
}
# Учётные данные облака (T-0030, ADR 0004) и статус доступа (T-0160, ADR 0005): права файла не чиним, а удаляем его. Блоб DPAPI машинной области
# расшифрует любой, кто может прочитать файл, поэтому файл с чужими правами, ссылка или жёсткая ссылка недопустимы;
# служба просто зарегистрируется заново. $d удерживает вызывающий.
function Remove-CloudDevice([string]$d) {
    foreach ($f in Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue) {
        if (Test-DataName $f.Name '^(cloud-device|access-status)\.bin(\.tmp)?$') { Remove-DataEntry $f }
    }
}
function Reset-DataFiles([string]$d, [string]$pattern) {
    $dh = Open-Pinned $d
    try {
        if (-not [GuardianPin]::Is($dh, $d, $true)) { throw "$d изменился во время установки." }
        foreach ($f in Get-ChildItem -LiteralPath $d -Force -ErrorAction SilentlyContinue) {
            if (-not (Test-DataName $f.Name $pattern)) {
                Write-Warning "Права не сброшены (не наш файл): $($f.FullName)"
                continue
            }
            try { $fh = Open-Pinned $f.FullName -File:(-not $f.PSIsContainer) } catch {
                # Наш файл не открылся (держат открытым без общего доступа на чтение или его права не дают чтения):
                # удаляем саму запись в удерживаемом каталоге — пропуск оставил бы ему прежние права. Данные служба
                # создаст заново. Не удалилась — отказ и откат.
                Write-Warning "Не открылся для сброса прав: $($f.FullName)"
                Remove-DataEntry $f
                continue
            }
            try {
                $plain = [GuardianPin]::Is($fh, $f.FullName, $false)
                if ($plain) {
                    & icacls.exe $f.FullName /reset /L | Out-Null
                    if ($LASTEXITCODE -ne 0) { throw "icacls /reset: $($f.FullName)" }
                }
            } finally { $fh.Dispose() }
            # После Dispose: наш дескриптор открыт без FILE_SHARE_DELETE и не дал бы удалить запись.
            if (-not $plain) {
                Write-Warning "Не обычный файл с одной ссылкой: $($f.FullName)"
                Remove-DataEntry $f
            }
        }
    } finally { $dh.Dispose() }
}
# Источник событий GuardianAI в журнале Application (служба пишет в него запасные записи, см. agent/src/log.rs).
# Ключ наследует ACL родителя (запись — SYSTEM и администраторы). Удаляет его uninstall-service.ps1.
New-Item -Path $eventKey -Force | Out-Null
New-ItemProperty -Path $eventKey -Name EventMessageFile -Value $dest -PropertyType ExpandString -Force | Out-Null
New-ItemProperty -Path $eventKey -Name TypesSupported -Value 7 -PropertyType DWord -Force | Out-Null
# Add-Type для Open-Pinned — во временном подкаталоге каталога установки (его ACL защищён выше), а не в общем TEMP.
$pinTemp = Join-Path $progDir ('pin-' + [guid]::NewGuid().ToString('N'))
[IO.Directory]::CreateDirectory($pinTemp) | Out-Null
try { Initialize-GuardianPin $pinTemp } finally { Remove-TempDir $pinTemp }
if ($KeepData -and (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue)) {
    # Обновление: каталог данных уже есть. Принимаем, только если его создали мы (владелец — администратор, не ссылка).
    # Держим его открытым до конца ветки: пока задаём права и чистим содержимое, его нельзя переименовать или удалить.
    $dataPin = Open-Pinned $dataDir
    try {
        Assert-Pinned $dataPin $dataDir
        foreach ($d in $logDir, $reportDir, $updatesDir, $threatsDir) {
            if (Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue) { Assert-Trusted $d } else { [IO.Directory]::CreateDirectory($d, (New-DataSecurity)) | Out-Null }
        }
        # Владелец-администратор ещё не значит «ACL прежний»: заново задаём защищённый DACL на каталоги (Protect-DataDir:
        # по дескриптору, без распространения на содержимое). Внутри них права сбрасываем только у обычных файлов с нашими
        # именами на верхнем уровне (Reset-DataFiles): не каталог, не reparse point, ровно одна жёсткая ссылка. Без рекурсии
        # (/T заходит в junction), остальное не трогаем и предупреждаем. Скрипт идёт от SYSTEM, а ссылку создаёт любой
        # пользователь.
        foreach ($d in $dataDir, $logDir, $reportDir, $updatesDir, $threatsDir) { Protect-DataDir $d }
        Remove-CloudDevice $dataDir
        $ours = @{ $logDir = '^(agent|actions|notifications)\.log(\.old)?$'; $reportDir = '^(report-[0-9a-f-]{36}|baseline|notifications)\.json(\.tmp)?$'; $updatesDir = $UpdatesFiles; $threatsDir = $ThreatsFiles }
        foreach ($d in $logDir, $reportDir, $updatesDir, $threatsDir) { Reset-DataFiles $d $ours[$d] }
    } finally { $dataPin.Dispose() }
} else {
    if (Get-Item -LiteralPath $dataDir -Force -ErrorAction SilentlyContinue) { throw "$dataDir появился во время установки." }
    [IO.Directory]::CreateDirectory($dataDir, (New-DataSecurity)) | Out-Null
    $createdData = $true
    [IO.Directory]::CreateDirectory($logDir, (New-DataSecurity)) | Out-Null
    # Каталог отчётов (T-0011): тот же защищённый ACL; обычным пользователям доступа нет — отчёт им покажет приложение.
    [IO.Directory]::CreateDirectory($reportDir, (New-DataSecurity)) | Out-Null
    [IO.Directory]::CreateDirectory($updatesDir, (New-DataSecurity)) | Out-Null
    [IO.Directory]::CreateDirectory($threatsDir, (New-DataSecurity)) | Out-Null
}
# Проверка результата: каталоги — не ссылки и принадлежат SYSTEM/администраторам.
foreach ($d in $dataDir, $logDir, $reportDir, $updatesDir, $threatsDir) { Assert-Trusted $d }

# Автозапуск включаем последним: до этого служба не стартует сама, даже если установка оборвётся.
# `sc start= auto`, а не Set-Service: тот в PowerShell 5.1 отложенный автозапуск не сбрасывает.
& sc.exe config $name start= auto | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'sc config start' }
if ((Get-Item -LiteralPath $svcKey).GetValue('DelayedAutostart') -eq 1) { throw 'Отложенный автозапуск службы не сброшен' }
# Ещё раз, последним перед запуском: раздел мог изменить тот, кто открыл его до сброса прав.
Assert-ServiceConfig
if ($Start) { Start-Service -Name $name }
} catch {
    # Откат тем же uninstall-service.ps1: служба, источник событий, каталог установки; каталог данных — только если его
    # создали мы (при обновлении там история прошлой версии, её не трогаем).
    $err = $_
    $ErrorActionPreference = 'Continue'
    # При обновлении (-KeepData) -PurgeLogs нет никогда, даже если каталог данных создали мы: он убрал бы и staging (там пакет,
    # который сейчас ставит msiexec), и запись HKLM о принятых манифестах (защита от понижения версии).
    try { & "$PSScriptRoot\uninstall-service.ps1" -PurgeLogs:($createdData -and -not $KeepData) -KeepFiles:$KeepFiles -KeepService:([bool]$svc) 2>&1 | Out-Null } catch { Write-Warning "Откат не завершён: $_" }
    throw $err
}
Write-Host "Служба $name установлена."
