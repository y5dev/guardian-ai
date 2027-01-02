# Ярлык «Guardian AI» в меню «Пуск» (T-0173): проверка таблиц готового MSI, вызывается из build.ps1. Ничего не устанавливает.
#   pwsh installer\check-shortcut.ps1 -Msi <файл> [-WithDesktop]
# Без -WithDesktop (MSI без окна приложения) ярлыков в пакете быть не должно.
param(
    [Parameter(Mandatory)][string]$Msi,
    [switch]$WithDesktop
)
$ErrorActionPreference = 'Stop'
$db = (New-Object -ComObject WindowsInstaller.Installer).OpenDatabase((Resolve-Path -LiteralPath $Msi).Path, 0)

# Строки запроса как «поле|поле|...». Запроса к отсутствующей таблице MSI не выполняет, поэтому сначала проверяется она.
function Get-MsiRows([string]$Table, [int]$Columns, [string]$Sql) {
    $view = $db.OpenView("SELECT Name FROM _Tables WHERE Name='$Table'")
    $null = $view.Execute()
    $exists = $view.Fetch()
    $null = $view.Close()
    if (-not $exists) { return }
    $view = $db.OpenView($Sql)
    $null = $view.Execute()
    while ($record = $view.Fetch()) { (1..$Columns | ForEach-Object { $record.StringData($_) }) -join '|' }
    $null = $view.Close()
    $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($view)
}

try {
    $shortcuts = @(Get-MsiRows 'Shortcut' 5 'SELECT Directory_, Name, Target, Arguments, WkDir FROM Shortcut')
    if (-not $WithDesktop) {
        if ($shortcuts) { throw "В MSI без приложения есть ярлык: $shortcuts" }
        return
    }
    # Name в MSI — «короткое|длинное».
    if ($shortcuts.Count -ne 1 -or $shortcuts[0] -notmatch '^ProgramMenuFolder\|([^|]*\|)?Guardian AI\|\[installfolder\]guardian-desktop\.exe\|\|installfolder$') {
        throw "Ожидался один ярлык «Guardian AI» в меню «Пуск» на guardian-desktop.exe в каталоге установки без аргументов, рабочий каталог installfolder. В MSI: $($shortcuts -join '; ')"
    }
    $target = @(Get-MsiRows 'File' 2 "SELECT File.FileName, Component.Directory_ FROM File, Component WHERE File.Component_=Component.Component AND File.File='DesktopExe'")
    if ($target.Count -ne 1 -or $target[0] -notmatch '^([^|]*\|)?guardian-desktop\.exe\|installfolder$') {
        throw "Цель ярлыка — не guardian-desktop.exe в каталоге установки: $target"
    }
    # Уведомления приложение шлёт с AppUserModelID = identifier из tauri.conf.json (tauri-plugin-notification).
    $appId = (Get-Content -Raw (Join-Path (Split-Path $PSScriptRoot) 'apps\desktop\src-tauri\tauri.conf.json') | ConvertFrom-Json).identifier
    $properties = @(Get-MsiRows 'MsiShortcutProperty' 2 'SELECT PropertyKey, PropVariantValue FROM MsiShortcutProperty')
    if ($properties.Count -ne 1 -or $properties[0] -cne "System.AppUserModel.ID|$appId") {
        throw "AppUserModelID ярлыка должен быть $appId. В MSI: $($properties -join '; ')"
    }
} finally {
    # Без этого MSI остаётся открытым, и build.ps1 не сможет удалить не прошедший проверку файл.
    $null = [Runtime.InteropServices.Marshal]::ReleaseComObject($db)
    [GC]::Collect()
    [GC]::WaitForPendingFinalizers()
}
