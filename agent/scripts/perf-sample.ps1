<#
.SYNOPSIS
  Замер CPU и памяти процесса службы GuardianAI (T-0017): сэмплирует раз в секунду, пока не появится файл -StopFile
  (или не пройдёт -MaxSeconds), и пишет сводку в -OutFile. Службу не ставит и не запускает — только смотрит
  уже работающий процесс (в CI это служба из agent/tests/service_lifecycle.rs).
  В результат попадают только числа: ни имён пользователей, ни путей профиля, ни данных отчёта.
.NOTES
  Пороги — предупреждения (::warning:: в CI), код выхода всегда 0: на раннере GitHub числа шумные
  (см. docs/PERF_BASELINE.md).
#>
param(
  [Parameter(Mandatory)][string]$OutFile,
  [string]$StopFile = '',
  [int]$MaxSeconds = 900,
  [string]$InstallDir = "$env:ProgramFiles\GuardianAI",
  # Грубые первые пороги; пересматриваются по данным (docs/PERF_BASELINE.md).
  [double]$WarnIdleWsMb = 150, [double]$WarnPeakWsMb = 500,
  [double]$WarnIdleCpuPct = 5, [double]$WarnPeakCpuPct = 400
)
$ErrorActionPreference = 'Stop'
$ws = [System.Collections.Generic.List[double]]::new()
$cpu = [System.Collections.Generic.List[double]]::new()
$prevCpu = $null; $prevT = $null
$end = (Get-Date).AddSeconds($MaxSeconds)
while ((Get-Date) -lt $end -and -not ($StopFile -and (Test-Path -LiteralPath $StopFile))) {
  # Служба — guardian-agent.exe из каталога установки; одноимённый тестовый exe из target\ не считаем.
  # Читаем только счётчики собственной службы (память, CPU) — это замер, а не сбор данных о системе пользователя.
  $p = [System.Diagnostics.Process]::GetProcessesByName('guardian-agent') |
    Where-Object { try { $_.MainModule.FileName -like "$InstallDir\*" } catch { $false } } | Select-Object -First 1
  if ($p) {
    try {
      $t = Get-Date; $c = $p.TotalProcessorTime.TotalSeconds
      $m = [math]::Round($p.WorkingSet64 / 1MB, 1)
      # CPU в % одного ядра за прошлый интервал; у нового процесса (после перезапуска службы) счётчик сбрасывается.
      if ($null -ne $prevCpu -and $c -ge $prevCpu) {
        $cpu.Add([math]::Round(($c - $prevCpu) / ($t - $prevT).TotalSeconds * 100, 1))
      }
      $ws.Add($m)
      $prevCpu = $c; $prevT = $t
    } catch { $prevCpu = $null }  # процесс закончился между поиском и чтением
  } else { $prevCpu = $null }
  Start-Sleep -Seconds 1
}
function Get-Quantile($a, $q) {
  if ($a.Count -eq 0) { return $null }
  $s = @($a | Sort-Object)
  $s[[math]::Min($s.Count - 1, [int][math]::Floor($q * $s.Count))]
}
# «Простой» — медиана за весь прогон (большую часть времени служба ничего не проверяет); «проверка» — максимум.
$r = [ordered]@{
  samples             = $ws.Count
  ws_mb_idle_median   = Get-Quantile $ws 0.5
  ws_mb_peak          = ($ws | Measure-Object -Maximum).Maximum
  cpu_pct_idle_median = Get-Quantile $cpu 0.5
  cpu_pct_p95         = Get-Quantile $cpu 0.95
  cpu_pct_peak        = ($cpu | Measure-Object -Maximum).Maximum
}
$json = $r | ConvertTo-Json
$json | Set-Content -LiteralPath $OutFile -Encoding utf8
$json
if ($ws.Count -eq 0) { Write-Host '::warning::perf: процесс службы не найден, замера нет'; exit 0 }
$chk = @(
  @('ws_mb_idle_median', $r.ws_mb_idle_median, $WarnIdleWsMb), @('ws_mb_peak', $r.ws_mb_peak, $WarnPeakWsMb),
  @('cpu_pct_idle_median', $r.cpu_pct_idle_median, $WarnIdleCpuPct), @('cpu_pct_peak', $r.cpu_pct_peak, $WarnPeakCpuPct))
foreach ($c in $chk) {
  if ($null -ne $c[1] -and $c[1] -gt $c[2]) { Write-Host "::warning::perf: $($c[0]) = $($c[1]) выше ориентира $($c[2])" }
}
exit 0
