# Цикл ВМ CI (docs/CI_VM.md, шаг 6). Запускать на ХОСТЕ в Windows PowerShell от администратора.
# Каждый прогон: выключить ВМ → откатить к снимку → проверить изоляцию сети → выдать одноразовую JIT-конфигурацию
# раннера → раннер берёт ОДНО задание → ВМ выключается и снова откатывается. Прогон всегда начинается с отката,
# поэтому прерванный прогон (отмена, таймаут, сбой хоста) следов не оставляет.
# Токен GitHub и учётные данные гостя остаются на хосте; в ВМ уходит только JIT-конфигурация (годится на одно задание),
# а из ВМ на хост — только код выхода раннера целым числом.
#Requires -RunAsAdministrator
#Requires -Modules Hyper-V
param(
    [string]$VMName = 'ci-W01',
    [string]$Snapshot = 'clean',
    [string]$Switch = 'GuardianCI',
    [string]$Repo = 'y5dev/guardian-ai',
    # Группы раннеров есть только у организаций; у репо личного аккаунта — только Default (id 1). См. docs/CI_VM.md, шаг 7.
    [int]$RunnerGroupId = 1,
    # PSCredential гостевого ghrunner, Export-Clixml (DPAPI: прочитает только этот пользователь на этом хосте).
    [string]$CredFile = "$env:LOCALAPPDATA\GuardianCI\guest-cred.xml",
    # Fine-grained токен только на этот репо, Administration: write, со сроком; SecureString, Export-Clixml (DPAPI).
    [string]$TokenFile = "$env:LOCALAPPDATA\GuardianCI\gh-token.xml",
    [int]$JobTimeoutMinutes = 90,
    [switch]$Once
)
$ErrorActionPreference = 'Stop'
$Labels = 'self-hosted', 'windows', 'x64', 'guardian', 'guardian-ci-vm'
# Частные, CGNAT, link-local и ULA-диапазоны IPv4 и IPv6: так ВМ не достаёт ни хост (шлюз NAT), ни локальную сеть.
$Denied = '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', '169.254.0.0/16', 'fe80::/10', 'fc00::/7'
# Службы интеграции, которые должны быть выключены: по Id, а не по имени — имена локализованы.
$OffIntegration = @{
    '6C09BB55-D683-4DA0-8931-C9BF705F6480' = 'Guest Service Interface'
    '2A34B1C2-FD73-4043-8A5B-DD2159BC743F' = 'Key-Value Pair Exchange'
    '5CED1297-4598-4915-A5FC-AD21BB4D02A4' = 'VSS'
}
$cred = Import-Clixml $CredFile
# Только для gh в этом процессе: вошедший в gh основной токен владельца здесь не используется. В ВМ не передаётся.
$env:GH_TOKEN = [Net.NetworkCredential]::new('', (Import-Clixml $TokenFile)).Password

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
    $ics = @(Get-VMIntegrationService -VMName $VMName)
    foreach ($g in $OffIntegration.Keys) {
        $ic = @($ics | Where-Object { ($_.Id -split '\\')[-1] -eq $g })
        if ($ic.Count -ne 1) { throw "служба интеграции $($OffIntegration[$g]) не найдена по Id" }
        if ($ic[0].Enabled) { throw "служба интеграции $($OffIntegration[$g]) должна быть выключена" }
    }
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
    $req = @{ name = $name; runner_group_id = $RunnerGroupId; labels = $Labels } | ConvertTo-Json -Compress
    $jit = $req | gh api -X POST "repos/$Repo/actions/runners/generate-jitconfig" --input - | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0 -or -not $jit.encoded_jit_config) { throw 'generate-jitconfig не удался' }
    $s = $null
    try {
        Start-VM $VMName
        $s = Connect-Guest
        # Из гостя возвращается только код выхода [int]: вывод раннера и ошибки остаются в ВМ (их пишет и журнал
        # задания в GitHub). -2 — сеанс без прав администратора, -1 — сбой до запуска раннера.
        # Continue, а не Stop: в Windows PowerShell stderr нативной команды при Stop становится исключением.
        $job = Invoke-Command -Session $s -AsJob -ArgumentList $jit.encoded_jit_config -ScriptBlock {
            param($cfg)
            $ErrorActionPreference = 'Continue'
            try {
                $me = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
                if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { return [int]-2 }
                & C:\actions-runner\run.cmd --jitconfig $cfg *> $null
                return [int]$LASTEXITCODE
            } catch { return [int]-1 }
        }
        if (Wait-Job $job -Timeout ($JobTimeoutMinutes * 60)) {
            # На хосте принимается только одно целое число; всё прочее из гостя отбрасывается без вывода.
            $out = @(Receive-Job $job -ErrorAction Ignore)
            if ($out.Count -eq 1 -and $out[0] -is [int]) { "$name`: код $([int]$out[0])" } else { Write-Warning "$name`: ответ гостя не число, отброшен" }
        } else {
            Write-Warning "$name`: таймаут $JobTimeoutMinutes мин, ВМ выключается"
        }
        Remove-Job $job -Force
    } finally {
        if ($s) { Remove-PSSession $s -ErrorAction SilentlyContinue }
        Reset-CiVm
        # Эфемерный раннер удаляется сам после задания; если задания не было, убираем его, чтобы не копился офлайн.
        # 404 (уже удалён) — норма; try: в Windows PowerShell stderr нативной команды при Stop становится исключением.
        try { gh api -X DELETE "repos/$Repo/actions/runners/$($jit.runner.id)" 2>$null | Out-Null } catch { }
    }
} while (-not $Once)
