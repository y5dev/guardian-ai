#Requires -RunAsAdministrator
# Останавливает и удаляет службу GuardianAI, её каталог в Program Files, источник событий GuardianAI (журнал Application)
# и записи автозапуска GuardianAI. Данные (журналы, отчёты, входящие обновления, данные об уязвимостях и учётные данные облака в
# %ProgramData%\GuardianAI) остаются; -PurgeLogs — полное удаление: и их, и каталог staging подкоманды `update`, и её запись
# HKLM\SOFTWARE\GuardianAI\Update (при обновлении MSI флага нет: запись о принятых манифестах и staging остаются).
# Файлы в профилях пользователей (%LOCALAPPDATA%\GuardianAI\cli) не трогаем: см. installer/README.md.
# -KeepFiles — не удалять каталог установки (его файлы убирает и при откате восстанавливает MSI);
# -OnlyIfInstalled — ничего не делать, если службы нет (откат MSI: данные трогаем, только если установка дошла до конца);
# -KeepService — обновление: только остановить и отключить службу, ничего не удаляя. Настроит её заново install-service.ps1
# -KeepData. Удалять нельзя: пока дескриптор службы держит другой процесс (например, открыто services.msc), Windows лишь
# помечает её к удалению, службу с тем же именем не создать, а снять пометку невозможно.
param([switch]$PurgeLogs, [switch]$KeepFiles, [switch]$OnlyIfInstalled, [switch]$KeepService)
$ErrorActionPreference = 'Stop'
$name = 'GuardianAI'
# DeleteFlag ставит сам SCM; писать в ключ службы могут только администраторы.
function Test-DeletePending { [Microsoft.Win32.Registry]::GetValue("HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\$name", 'DeleteFlag', 0) -eq 1 }

$svc = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($OnlyIfInstalled -and -not $svc) { return }
if (-not $svc) { Write-Host "Службы $name нет." }
if ($KeepService -and $svc -and (Test-DeletePending)) {
    throw "Служба $name помечена к удалению, обновить её нельзя; ничего не изменено. Закройте программы, где она открыта (например, «Службы»), или перезагрузите компьютер и повторите."
}
if ($svc) {
    if ($svc.Status -ne 'Stopped') {
        Stop-Service -Name $name -Force
        $svc.WaitForStatus('Stopped', [TimeSpan]::FromSeconds(30))
    }
    if ($KeepService) {
        Set-Service -Name $name -StartupType Disabled
        Write-Host "Служба $name остановлена и отключена."
    } else {
        & sc.exe delete $name | Out-Null
        # 1072 — уже помечена к удалению; исчезла ли она, решает проверка итога ниже.
        if ($LASTEXITCODE -notin 0, 1072) { throw 'sc delete' }
        $global:LASTEXITCODE = 0  # иначе шаг pwsh в CI завершился бы с 1072
    }
}
if ($KeepService) { return }
# staging (agent/src/update.rs) создаёт `update` от администратора с доступом «только SYSTEM и администраторы». Уборка без
# перехода по ссылкам: ссылка (junction, symlink) удаляется сама, в неё не заходим; дальше — обычная рекурсия.
function Remove-NoFollow([IO.FileSystemInfo]$item) {
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        if ($item -is [IO.DirectoryInfo]) { [IO.Directory]::Delete($item.FullName, $false) } else { [IO.File]::Delete($item.FullName) }
        return
    }
    if ($item -is [IO.DirectoryInfo]) {
        foreach ($c in $item.EnumerateFileSystemInfos()) { Remove-NoFollow $c }
        [IO.Directory]::Delete($item.FullName, $false)
    } else {
        $item.Attributes = [IO.FileAttributes]::Normal
        [IO.File]::Delete($item.FullName)
    }
}
# Временный каталог Add-Type: не удалился (файл в нём держит, например, антивирус) — предупреждение с путём, не ошибка.
function Remove-TempDir([string]$p) {
    Remove-Item -LiteralPath $p -Recurse -Force -ErrorAction SilentlyContinue
    if (Test-Path -LiteralPath $p) { Write-Warning "Временный каталог не удалён: $p" }
}
# Уборка каталога данных по дескрипторам, без перехода по ссылкам. Каждая запись открывается сама (OPEN_REPARSE_POINT),
# конечный путь открытого объекта сверяется, и удаляется именно он; родительский каталог всё это время открыт без общего
# доступа на удаление, то есть его не переименовать и не подменить. Remove-Item -Recurse в Windows PowerShell 5.1 этого не
# обещает. Add-Type компилирует во временном каталоге процесса; $tmp — каталог, куда пишут только SYSTEM и администраторы.
function Initialize-GuardianPurge([string]$tmp) {
    if ('GuardianPurge' -as [type]) { return }
    $saved = $env:TMP, $env:TEMP
    if ($tmp) { $env:TMP = $tmp; $env:TEMP = $tmp }
    try {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
public static class GuardianPurge {
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sa, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info info);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandleEx(SafeFileHandle h, int cls, byte[] buf, uint size);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder buf, uint len, uint flags);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle h, int cls, ref uint info, uint size);
    [StructLayout(LayoutKind.Sequential)]
    struct Info { public uint Attributes, C1, C2, A1, A2, W1, W2, Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow; }
    struct Entry { public string Name; public uint Attributes; }
    // Пределы для содержимого одной записи верхнего уровня; сверх них каталог остаётся с предупреждением.
    public static int MaxDepth = 64, MaxEntries = 100000;
    // Общий предел на всю очистку (все вызовы Clean после Start): сверх него она останавливается, удаление программы идёт
    // дальше. Время проверяется между записями.
    public static int MaxTotal = 250000, MaxSeconds = 60;
    public static bool Stopped;
    static int used;
    static System.Diagnostics.Stopwatch clock = System.Diagnostics.Stopwatch.StartNew();
    const uint Directory = 0x10, Reparse = 0x400;  // FILE_ATTRIBUTE_*
    const uint List = 0x1, ReadAttributes = 0x80, Delete = 0x10000;

    static Exception Fail(string path) { return new InvalidOperationException(path + ": " + new Win32Exception(Marshal.GetLastWin32Error()).Message); }
    public static void Start() { Stopped = false; used = 0; clock = System.Diagnostics.Stopwatch.StartNew(); }
    static void Spend(string path, int entries) {
        used += entries;
        if (used <= MaxTotal && clock.Elapsed.TotalSeconds <= MaxSeconds) return;
        Stopped = true;
        throw new InvalidOperationException(path + ": очистка остановлена, превышен общий предел (записей: " + MaxTotal + ", секунд: " + MaxSeconds + ").");
    }
    // Имя целиком подходит под шаблон. Только ASCII: без учёта регистра .NET может приравнять к k и i похожие символы Юникода
    // (знак кельвина U+212A, İ U+0130), а файловая система — нет.
    static bool Named(string name, string pattern) {
        foreach (char c in name) if (c > 127) return false;
        return Regex.IsMatch(name, @"\A(?:" + pattern + @")\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
    }
    // OPEN_EXISTING, OPEN_REPARSE_POINT; каталог и ссылка на каталог — ещё BACKUP_SEMANTICS (без него не открыть).
    static SafeFileHandle Open(string path, uint access, uint share, bool dir) {
        SafeFileHandle h = CreateFileW(@"\\?\" + path, access | ReadAttributes, share, IntPtr.Zero, 3, dir ? 0x02200000u : 0x00200000u, IntPtr.Zero);
        if (h.IsInvalid) throw Fail(path);
        StringBuilder sb = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandleW(h, sb, (uint)sb.Capacity, 0);
        if (n > 0 && n < sb.Capacity && string.Equals(sb.ToString(), @"\\?\" + path, StringComparison.OrdinalIgnoreCase)) return h;
        h.Dispose();
        throw new InvalidOperationException(path + ": путь ведёт в другое место.");
    }
    static uint Attributes(SafeFileHandle h, string path) {
        Info i;
        if (!GetFileInformationByHandle(h, out i)) throw Fail(path);
        return i.Attributes;
    }
    // Каталог, не ссылка; FILE_SHARE_READ | FILE_SHARE_WRITE: пока дескриптор открыт, каталог не переименовать и не удалить.
    static SafeFileHandle OpenDir(string path, uint access) {
        SafeFileHandle h = Open(path, access, 3, true);
        try {
            if ((Attributes(h, path) & (Directory | Reparse)) != Directory) throw new InvalidOperationException(path + ": не каталог или ссылка.");
            return h;
        } catch { h.Dispose(); throw; }
    }
    public static SafeFileHandle Pin(string path) { return OpenDir(path, List); }
    // Удаляет открытый объект. FileDispositionInfoEx: DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE (атрибут у жёсткой
    // ссылки общий с целью, снимать его нельзя); на старых Windows — FileDispositionInfo. Непустой каталог — ошибка.
    static void Remove(SafeFileHandle h, string path) {
        uint posix = 0x13, plain = 1;
        if (!SetFileInformationByHandle(h, 21, ref posix, 4) && !SetFileInformationByHandle(h, 4, ref plain, 1)) throw Fail(path);
    }
    // Записи открытого каталога: FileFullDirectoryRestartInfo (15), затем FileFullDirectoryInfo (14).
    static List<Entry> Read(SafeFileHandle h, string path, ref int left) {
        List<Entry> found = new List<Entry>();
        byte[] buf = new byte[65536];
        for (int cls = 15; GetFileInformationByHandleEx(h, cls, buf, (uint)buf.Length); cls = 14) {
            for (int at = 0, next = -1; next != 0; at += next) {
                next = BitConverter.ToInt32(buf, at);
                Entry e;
                e.Attributes = BitConverter.ToUInt32(buf, at + 56);
                e.Name = Encoding.Unicode.GetString(buf, at + 68, BitConverter.ToInt32(buf, at + 60));
                if (e.Name == "." || e.Name == "..") continue;
                Spend(path, 1);
                if (--left < 0) throw new InvalidOperationException(path + ": превышен предел числа записей.");
                found.Add(e);
            }
        }
        if (Marshal.GetLastWin32Error() != 18) throw Fail(path);  // ERROR_NO_MORE_FILES
        return found;
    }
    static void RemoveEntry(string path, uint seen, int depth, ref int left, List<string> errors) {
        if (Stopped) return;
        try {
            Spend(path, 0);
            // Ссылка и файл: удаляется сама запись, содержимое и права цели не читаются и не меняются.
            if ((seen & Directory) == 0 || (seen & Reparse) != 0) {
                using (SafeFileHandle h = Open(path, Delete, 7, (seen & Directory) != 0)) Remove(h, path);
                return;
            }
            using (SafeFileHandle h = Open(path, Delete | List, 3, true)) {
                // Решает открытый объект, а не перечисление: каталог могли успеть заменить ссылкой.
                if ((Attributes(h, path) & Reparse) == 0) {
                    int before = errors.Count;
                    List<Entry> inside = Read(h, path, ref left);
                    if (inside.Count > 0 && depth > MaxDepth) throw new InvalidOperationException(path + ": превышен предел глубины.");
                    foreach (Entry e in inside) RemoveEntry(path + "\\" + e.Name, e.Attributes, depth + 1, ref left, errors);
                    if (errors.Count > before) return;
                }
                Remove(h, path);
            }
        } catch (Exception e) { errors.Add(e.Message); }
    }
    // Убирает из каталога dir записи любого вида с именами names и каталоги `<имя>.moved-<guid>` (их оставляет
    // install-service.ps1 при обновлении), затем, если self, сам каталог (он должен опустеть). Возвращает, что убрать не удалось.
    public static string[] Clean(string dir, string names, bool self) {
        List<string> errors = new List<string>();
        try {
            using (SafeFileHandle h = OpenDir(dir, self ? Delete | List : List)) {
                int all = int.MaxValue;
                foreach (Entry e in Read(h, dir, ref all)) {
                    bool ours = Named(e.Name, names) || ((e.Attributes & Directory) != 0 && Named(e.Name, "(?:" + names + @")\.moved-[0-9a-f]{32}"));
                    int left = MaxEntries;
                    if (ours) RemoveEntry(dir + "\\" + e.Name, e.Attributes, 1, ref left, errors);
                }
                if (self && !Stopped) try { Remove(h, dir); } catch (Exception e) { errors.Add(dir + " не удалён: " + e.Message); }
            }
        } catch (Exception e) { errors.Add(dir + " не удалён: " + e.Message); }
        return errors.ToArray();
    }
}
'@
    } finally { $env:TMP = $saved[0]; $env:TEMP = $saved[1] }
}
# Только записи с нашими именами: посторонние файлы остаются, а с ними и каталог. Имена — как в install-service.ps1
# ($ours, $UpdatesFiles, $ThreatsFiles, Remove-CloudDevice), меняйте вместе. Учётные данные облака (T-0030, ADR 0004) и статус доступа
# (T-0160, ADR 0005) удаляются вместе с приложением; при обновлении (без -PurgeLogs) скрипт данные не трогает.
function Clear-DataDir([string]$d) {
    $names = [ordered]@{
        logs    = '(agent|actions|notifications)\.log(\.old)?'
        reports = '(report-[0-9a-f-]{36}|baseline|notifications)\.json(\.tmp)?'
        updates = '(release-v1\.json(\.[a-z0-9]{1,16}\.minisig)?|GuardianAI-[0-9]+\.[0-9]+\.[0-9]+\.msi|state\.json|consent)(\.tmp)?'
        threats = 'consent|index\.(json|tmp)|(download|parsed)\.tmp|(kev|modified|[0-9]{4})-[0-9a-f]{64}\.jsonl'
    }
    [GuardianPurge]::Start()
    $pin = [GuardianPurge]::Pin($d)
    try {
        # Первыми — учётные данные и статус доступа: общий предел, исчерпанный на остальном, их не оставит.
        [GuardianPurge]::Clean($d, '(cloud-device|access-status)\.bin(\.tmp)?', $false) | ForEach-Object { Write-Warning $_ }
        foreach ($n in $names.Keys) {
            if ([GuardianPurge]::Stopped) { return }
            $dir = Join-Path $d $n
            $item = Get-Item -LiteralPath $dir -Force -ErrorAction SilentlyContinue
            # Ссылка на месте нашего каталога остаётся: об оставшемся каталоге данных предупредит проверка итога.
            if (-not $item -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { continue }
            [GuardianPurge]::Clean($dir, $names[$n], $true) | ForEach-Object { Write-Warning $_ }
        }
    } finally { $pin.Dispose() }
    if ([GuardianPurge]::Stopped) { return }
    # Сам каталог — когда $pin его уже не держит; '(?!)' не подходит ни под одно имя.
    [GuardianPurge]::Clean($d, '(?!)', $true) | ForEach-Object { Write-Warning $_ }
}
# Убирается при полном удалении и до удаления каталога установки (Remove-Item -Recurse ниже ссылки не различает).
$progDir = Join-Path ([Environment]::GetFolderPath('ProgramFiles')) 'GuardianAI'
if ($PurgeLogs -or -not $KeepFiles) {
    $s = Join-Path $progDir 'staging'
    $item = Get-Item -LiteralPath $s -Force -ErrorAction SilentlyContinue
    if ($item) { try { Remove-NoFollow $item } catch { Write-Warning "$s не удалён: $($_.Exception.Message)" } }
}
if ($PurgeLogs) {
    # Запись о принятых манифестах (64-битный раздел, как в update.rs). Подключей в ней нет: удаление без рекурсии;
    # SOFTWARE\GuardianAI — только если опустел.
    $hklm = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $hklm.DeleteSubKey('SOFTWARE\GuardianAI\Update', $false)
        $k = $hklm.OpenSubKey('SOFTWARE\GuardianAI')
        if ($k) {
            $empty = $k.SubKeyCount -eq 0 -and $k.ValueCount -eq 0
            $k.Close()
            if ($empty) { $hklm.DeleteSubKey('SOFTWARE\GuardianAI', $false) }
        }
    } catch { Write-Warning "Запись HKLM\SOFTWARE\GuardianAI\Update не удалена: $($_.Exception.Message)" } finally { $hklm.Close() }
}
if (-not $KeepFiles) { Remove-Item -LiteralPath $progDir -Recurse -Force -ErrorAction SilentlyContinue }
Remove-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI' -Recurse -Force -ErrorAction SilentlyContinue
# Автозапуск: значение GuardianAI в Run/RunOnce машины и всех загруженных профилей (v0 его не создаёт — чистим на будущее).
foreach ($hive in 'HKLM:', 'Registry::HKEY_USERS\*') {
    foreach ($k in 'SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce') {
        foreach ($key in Get-Item -Path (Join-Path $hive $k) -ErrorAction SilentlyContinue) {
            Remove-ItemProperty -LiteralPath $key.PSPath -Name 'GuardianAI' -ErrorAction SilentlyContinue
        }
    }
}
if ($PurgeLogs) {
    $d = Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'GuardianAI'
    $top = Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue
    if ($top -and ($top.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw "$d — ссылка, очистка отменена." }
    if ($top) {
        # Add-Type — во временном подкаталоге каталога установки, а не в общем TEMP: в Program Files пишут только SYSTEM и
        # администраторы. Каталога установки уже нет — создаём и убираем.
        $madeProg = -not (Test-Path -LiteralPath $progDir)
        $tmp = Join-Path $progDir ('purge-' + [guid]::NewGuid().ToString('N'))
        try {
            [IO.Directory]::CreateDirectory($tmp) | Out-Null
            Initialize-GuardianPurge $tmp
            Clear-DataDir $d
        } catch { Write-Warning "$d не очищен: $($_.Exception.Message)" } finally {
            Remove-TempDir $tmp
            if ($madeProg) { try { [IO.Directory]::Delete($progDir, $false) } catch { Write-Warning "$progDir не удалён: $($_.Exception.Message)" } }
        }
    }
}
# Проверка итога: остатки — сбой, а не предупреждение. SCM убирает запись службы, когда закрыты все её дескрипторы,
# exe только что остановленной службы может быть ещё занят — до 10 с на то и другое. Исключение одно — служба, помеченная
# к удалению: она остановлена, и Windows уберёт её сама.
$eventKey = 'HKLM:\SYSTEM\CurrentControlSet\Services\EventLog\Application\GuardianAI'
for ($i = 0; $i -lt 20; $i++) {
    $left = @()
    $pending = $false
    # Get-Service, а не sc.exe query: код 1060 остался бы в $LASTEXITCODE, и шаг pwsh в CI завершился бы с ним.
    if (Get-Service -Name $name -ErrorAction SilentlyContinue) {
        if (Test-DeletePending) { $pending = $true } else { $left += "служба $name" }
    }
    if (-not $KeepFiles -and (Test-Path -LiteralPath $progDir)) {
        Remove-Item -LiteralPath $progDir -Recurse -Force -ErrorAction SilentlyContinue
        if (Test-Path -LiteralPath $progDir) { $left += $progDir }
    }
    if (Test-Path -LiteralPath $eventKey) { $left += $eventKey }
    if (-not $left -and -not $pending) { break }
    Start-Sleep -Milliseconds 500
}
if ($left) { throw "Удаление не завершено, остались: $($left -join '; ')" }
if ($PurgeLogs -and (Get-Item -LiteralPath $d -Force -ErrorAction SilentlyContinue)) {
    Write-Warning "Каталог данных остался: $d. В нём посторонние файлы или ссылки; проверьте и удалите его вручную."
}
if ($pending) {
    Write-Warning "Служба $name остановлена и помечена к удалению: её держит открытой другая программа (например, «Службы»). Windows уберёт службу, когда программу закроют, или при перезагрузке."
} elseif ($svc) { Write-Host "Служба $name удалена." }
