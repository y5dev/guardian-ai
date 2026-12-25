# Подготовка образа ВМ CI (docs/CI_VM.md, шаг 3). Запускать ТОЛЬКО в госте ВМ CI, в Windows PowerShell от
# администратора. Не на рабочем компьютере: в этой ВМ раннер с правами администратора ставит и удаляет службу.
# Раннер здесь только распаковывается, не регистрируется: регистрацию на одно задание (JIT) каждый раз выдаёт хост
# (host-cycle.ps1). Токенов GitHub в ВМ нет. Повторный запуск безопасен.
#Requires -RunAsAdministrator
param(
    [string]$ComputerName = 'ci-W01',
    [string]$User = 'ghrunner',
    # Версия и SHA-256 zip раннера (Windows x64). На хосте:
    #   gh api repos/actions/runner/releases/latest --jq '.tag_name, (.assets[]|select(.name|test("win-x64-[0-9.]+\\.zip$"))|.digest)'
    [string]$RunnerVersion = '2.339.1',
    [string]$RunnerSha256 = 'f9db00513c1fd98332b2a58c3a4ddc9598074e90f729f465c71a3057048ec54d',
    # Канал из rust-toolchain.toml репо: тулчейн ставится в образ, чтобы прогон не качал его каждый раз.
    [string]$RustToolchain = '1.100.1'
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Net.ServicePointManager]::SecurityProtocol = 'Tls12'
$Dir = 'C:\actions-runner'
$Hook = 'C:\guardian-runner\job-started.ps1'
$MarkerDir = 'C:\ProgramData\GuardianCI'

$cs = Get-CimInstance Win32_ComputerSystem
if ($cs.Model -ne 'Virtual Machine') { throw "Это не ВМ Hyper-V (Model=$($cs.Model)). Скрипт только для ВМ CI." }
if ($ComputerName -notlike 'ci-*') { throw 'Имя ВМ CI должно начинаться с ci- (TEST_POLICY, правило 5).' }
if ($cs.Name -ne $ComputerName) {
    Rename-Computer -NewName $ComputerName
    Write-Host "Имя изменено на $ComputerName. Перезагрузите ВМ (Restart-Computer) и запустите скрипт снова."
    return
}

Write-Host '== 1. Инструменты'
if (-not (Get-Command winget -ErrorAction SilentlyContinue)) { throw 'Нет winget: нужна Windows 11 или Windows Server 2025 с App Installer.' }
$common = '--exact', '--source', 'winget', '--silent', '--accept-package-agreements', '--accept-source-agreements'
foreach ($id in 'Git.Git', 'Microsoft.PowerShell', 'Microsoft.DotNet.SDK.8') { winget install --id $id --scope machine @common }
winget install --id Microsoft.VisualStudio.2022.BuildTools @common --override '--quiet --wait --norestart --add Microsoft.VisualStudio.Workload.VCTools --includeRecommended'
# Код winget ненулевой и для «уже установлено», поэтому проверяем результат, а не код.
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
foreach ($f in 'C:\Program Files\Git\bin\bash.exe', 'C:\Program Files\PowerShell\7\pwsh.exe', 'C:\Program Files\dotnet\dotnet.exe', $vswhere) {
    if (-not (Test-Path $f)) { throw "Не установилось: $f" }
}
if (-not (& $vswhere -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)) { throw 'Не установились MSVC Build Tools' }

Write-Host '== 2. Rust'
# rustup вне ~\.cargo\bin: этот каталог чистит кэш Rust в CI.
[Environment]::SetEnvironmentVariable('RUSTUP_HOME', 'C:\rust\rustup', 'Machine')
$env:RUSTUP_HOME = 'C:\rust\rustup'; $env:CARGO_HOME = 'C:\rust\cargo'
if (-not (Test-Path 'C:\rust\cargo\bin\cargo.exe')) {
    $init = "$env:TEMP\rustup-init.exe"
    Invoke-WebRequest -UseBasicParsing 'https://static.rust-lang.org/rustup/dist/x86_64-pc-windows-msvc/rustup-init.exe' -OutFile $init
    & $init -y --no-modify-path --default-toolchain none
    if ($LASTEXITCODE -ne 0) { throw "rustup-init: код $LASTEXITCODE" }
}
& 'C:\rust\cargo\bin\rustup.exe' toolchain install $RustToolchain --profile minimal --component rustfmt,clippy
if ($LASTEXITCODE -ne 0) { throw "rustup toolchain install: код $LASTEXITCODE" }
$path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
foreach ($p in 'C:\Program Files\Git\bin', 'C:\rust\cargo\bin') { if (($path -split ';') -notcontains $p) { $path = "$p;$path" } }
[Environment]::SetEnvironmentVariable('Path', $path, 'Machine')

Write-Host '== 3. Запрет заданий из форков (второй замок после условия в workflow)'
New-Item -ItemType Directory -Force (Split-Path $Hook) | Out-Null
@'
$ErrorActionPreference = 'Stop'
$e = Get-Content -Raw -LiteralPath $env:GITHUB_EVENT_PATH | ConvertFrom-Json
if (-not $e.repository.full_name) { Write-Host 'No repository in event'; exit 1 }
if ($e.pull_request -and $e.pull_request.head.repo.full_name -ne $e.repository.full_name) {
    Write-Host 'Fork PR: not allowed on self-hosted runner'
    exit 1
}
'@ | Set-Content -Encoding UTF8 $Hook

Write-Host '== 4. Учётная запись раннера'
# Пароль тот же, что владелец сохранил на хосте (docs/CI_VM.md, шаг 4): по нему хост входит через PowerShell Direct.
# Администратор нужен тесту службы (установка и удаление), поэтому раннер живёт только в этой ВМ.
$sec = Read-Host -AsSecureString "Пароль для $User (тот же, что в учётных данных на хосте)"
if (Get-LocalUser $User -ErrorAction SilentlyContinue) { Set-LocalUser $User -Password $sec } else { New-LocalUser $User -Password $sec -PasswordNeverExpires | Out-Null }
if (-not (Get-LocalGroupMember -SID 'S-1-5-32-544' | Where-Object Name -like "*\$User")) { Add-LocalGroupMember -SID 'S-1-5-32-544' -Member $User }

Write-Host '== 5. Раннер (только распаковка, без регистрации)'
if (-not (Test-Path "$Dir\run.cmd")) {
    $zip = "$env:TEMP\actions-runner.zip"
    Invoke-WebRequest -UseBasicParsing "https://github.com/actions/runner/releases/download/v$RunnerVersion/actions-runner-win-x64-$RunnerVersion.zip" -OutFile $zip
    if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $RunnerSha256) { Remove-Item $zip; throw 'SHA-256 zip раннера не совпал' }
    Expand-Archive $zip $Dir -Force
    Remove-Item $zip
}
if (Test-Path "$Dir\.runner") { throw "$Dir уже зарегистрирован: в образе регистрации быть не должно, разверните раннер заново." }
"ACTIONS_RUNNER_HOOK_JOB_STARTED=$Hook" | Set-Content -Encoding ASCII (Join-Path $Dir '.env')

Write-Host '== 6. Маркер ВМ CI'
# Каталог без наследования, доступ только «Администраторы» и SYSTEM: так его проверяет agent/tests/service_lifecycle.rs.
New-Item -ItemType Directory -Force $MarkerDir | Out-Null
icacls $MarkerDir /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' | Out-Null
if ($LASTEXITCODE -ne 0) { throw "icacls: код $LASTEXITCODE" }
Set-Content -Encoding ASCII "$MarkerDir\ci-vm.marker" 'guardian-ci-vm'
$a = Get-Acl $MarkerDir
$sids = @($a.GetAccessRules($true, $true, [Security.Principal.SecurityIdentifier]) | ForEach-Object { $_.IdentityReference.Value })
if (-not $a.AreAccessRulesProtected -or ($sids | Where-Object { $_ -notin 'S-1-5-32-544', 'S-1-5-18' })) { throw "ACL маркера не тот: $($sids -join ', ')" }

Write-Host '== 7. Не засыпать'
powercfg /change standby-timeout-ac 0

Write-Host '== 8. Изоляция сети (ожидается: GitHub — True, хост и LAN — False)'
$gw = (Get-NetRoute -DestinationPrefix '0.0.0.0/0' | Select-Object -First 1).NextHop
[pscustomobject]@{
    github = (Test-NetConnection github.com -Port 443 -WarningAction SilentlyContinue).TcpTestSucceeded
    host_gateway = (Test-NetConnection $gw -Port 445 -WarningAction SilentlyContinue).TcpTestSucceeded
} | Format-List

Write-Host '== Готово. Проверьте LAN вручную (docs/CI_VM.md, шаг 5), затем Stop-Computer и снимок на хосте.'
