# Цикл ВМ CI (docs/CI_VM.md, шаг 6). Запускать на ХОСТЕ в Windows PowerShell от администратора.
# Каждый прогон: выключить ВМ → откатить к снимку → проверить изоляцию сети → выдать одноразовую JIT-конфигурацию
# раннера → раннер берёт ОДНО задание → ВМ выключается и снова откатывается. Прогон всегда начинается с отката,
# поэтому прерванный прогон (отмена, таймаут, сбой хоста) следов не оставляет.
# Токен gh и учётные данные гостя остаются на хосте; в ВМ уходит только JIT-конфигурация (годится на одно задание).
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
param(
    [string]$VMName = 'ci-W01',
    [string]$Snapshot = 'clean',
    [string]$Switch = 'GuardianCI',
    [string]$Repo = 'y5dev/guardian-ai',
    # PSCredential гостевого ghrunner, Export-Clixml (DPAPI: прочитает только этот пользователь на этом хосте).
    [string]$CredFile = "$env:LOCALAPPDATA\GuardianCI\guest-cred.xml",
    [int]$JobTimeoutMinutes = 90,
    [switch]$Once
)
$ErrorActionPreference = 'Stop'
$Labels = 'self-hosted', 'windows', 'x64', 'guardian', 'guardian-ci-vm'
# Частные, CGNAT и link-local диапазоны: так ВМ не достаёт ни хост (шлюз NAT), ни локальную сеть.
$Denied = '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16'
$cred = Import-Clixml $CredFile

function Reset-CiVm {
    if ((Get-VM $VMName).State -ne 'Off') { Stop-VM -Name $VMName -TurnOff -Force }
    Restore-VMCheckpoint -VMName $VMName -Name $Snapshot -Confirm:$false
}

# Второй замок перед каждым стартом: ВМ на своём коммутаторе, ACL на месте, каналов с хостом нет.
function Assert-Isolation {
    $nics = @(Get-VMNetworkAdapter -VMName $VMName)
    if ($nics.Count -ne 1 -or $nics[0].SwitchName -ne $Switch) { throw "ВМ должна быть только на коммутаторе $Switch" }
    $acl = @(Get-VMNetworkAdapterAcl -VMName $VMName | Where-Object Action -eq 'Deny')
    foreach ($r in $Denied) {
        foreach ($d in 'Inbound', 'Outbound') {
            if (-not ($acl | Where-Object { "$($_.RemoteAddress)" -eq $r -and "$($_.Direction)" -in $d, 'Both' })) { throw "нет ACL Deny $d для $r" }
        }
    }
    if ((Get-VMIntegrationService -VMName $VMName -Name 'Guest Service Interface').Enabled) { throw 'Guest Service Interface должен быть выключен' }
    if ((Get-VMHost).EnableEnhancedSessionMode) { throw 'расширенный сеанс на хосте должен быть выключен' }
}

function Connect-Guest {
    $end = (Get-Date).AddMinutes(10)
    while ((Get-Date) -lt $end) {
        try { return New-PSSession -VMName $VMName -Credential $cred -ErrorAction Stop } catch { Start-Sleep 10 }
    }
    throw 'гость не ответил по PowerShell Direct за 10 минут'
}

do {
    Reset-CiVm
    Assert-Isolation
    $name = "$VMName-$(Get-Date -Format yyyyMMddHHmmss)"
    $req = @{ name = $name; runner_group_id = 1; labels = $Labels } | ConvertTo-Json -Compress
    $jit = $req | gh api -X POST "repos/$Repo/actions/runners/generate-jitconfig" --input - | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $jit.encoded_jit_config) { throw 'generate-jitconfig не удался' }
    $s = $null
    try {
        Start-VM $VMName
        $s = Connect-Guest
        $job = Invoke-Command -Session $s -AsJob -ArgumentList $jit.encoded_jit_config -ScriptBlock {
            param($cfg)
            $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
            if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'сеанс в госте без прав администратора' }
            & C:\actions-runner\run.cmd --jitconfig $cfg
            "run.cmd: код $LASTEXITCODE"
        }
        if (-not (Wait-Job $job -Timeout ($JobTimeoutMinutes * 60))) { Write-Warning "$name`: таймаут $JobTimeoutMinutes мин, ВМ выключается" }
        Receive-Job $job -ErrorAction Continue | Select-Object -Last 5
        Remove-Job $job -Force
    } finally {
        if ($s) { Remove-PSSession $s -ErrorAction SilentlyContinue }
        Reset-CiVm
        # Эфемерный раннер удаляется сам после задания; если задания не было, убираем его, чтобы не копился офлайн.
        # 404 (уже удалён) — норма; try: в Windows PowerShell stderr нативной команды при Stop становится исключением.
        try { gh api -X DELETE "repos/$Repo/actions/runners/$($jit.runner.id)" 2>$null | Out-Null } catch { }
    }
} while (-not $Once)
