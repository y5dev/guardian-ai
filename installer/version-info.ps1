# Сверка VERSIONINFO exe, идущих в MSI (T-0218, T-0231): по ним «Свойства», диагностика и сравнение файлов Windows Installer.
# Подключается из build.ps1; тест — packages/shared-types/test/version-info.test.mjs.
# $Exes — объекты с Name (имя файла) и Info (VersionInfo). Любое стандартное поле не из таблицы — ошибка сборки.
function Assert-VersionInfo([object[]]$Exes, [string]$Version, [bool]$WithDesktop) {
    $descriptions = [ordered]@{ 'guardian-agent.exe' = 'Guardian AI: служба'; 'guardian-fix.exe' = 'Guardian AI: помощник исправлений' }
    if ($WithDesktop) { $descriptions['guardian-desktop.exe'] = 'Guardian AI' }
    $names = @($Exes | ForEach-Object Name)
    if (($names | Sort-Object) -join ', ' -cne (($descriptions.Keys | Sort-Object) -join ', ')) {
        throw "В MSI нужны $($descriptions.Count) exe ($($descriptions.Keys -join ', ')), а проверяются $($names.Count): $($names -join ', ')"
    }
    # Принятая формулировка — строка Copyright из NOTICE. Имён людей в ресурсе нет.
    $copyright = @(Get-Content -LiteralPath (Join-Path $PSScriptRoot '../NOTICE'))[1]
    if ($copyright -cnotmatch '^Copyright \S+ The Guardian AI Authors$') {
        throw "NOTICE: вторая строка '$copyright', а нужна 'Copyright <годы> The Guardian AI Authors'."
    }
    foreach ($exe in $Exes) {
        $base = $exe.Name -replace '\.exe$'
        # Поле -> допустимые значения; '' — поле пустое или отсутствует.
        $allowed = [ordered]@{
            FileVersion = @($Version); ProductVersion = @($Version); ProductName = @('Guardian AI')
            FileDescription = @($descriptions[$exe.Name]); CompanyName = @('', 'Guardian AI'); LegalCopyright = @('', $copyright)
            Comments = @(''); LegalTrademarks = @(''); PrivateBuild = @(''); SpecialBuild = @('')
            InternalName = @($base); OriginalFilename = @($exe.Name)
        }
        # Окно: tauri-build 2.8.1 не даёт задать InternalName и OriginalFilename, в его ресурсе их нет. Когда обновлённый
        # tauri-build позволит задать эти поля, вернуть требование «только имя файла» (убрать '' ниже).
        if ($base -eq 'guardian-desktop') { $allowed.InternalName += ''; $allowed.OriginalFilename += '' }
        foreach ($field in $allowed.Keys) {
            $value = "$($exe.Info.$field)"
            if ($value -cnotin $allowed[$field]) {
                throw "Сведения о версии $($exe.Name): $field='$value', а допустимо '$($allowed[$field] -join "' или '")'."
            }
        }
    }
}
