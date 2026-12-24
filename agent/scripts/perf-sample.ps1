<#
.SYNOPSIS
  Замер CPU и памяти процесса службы GuardianAI (T-0017): сэмплирует раз в секунду, пока не появится файл -StopFile
  (или не пройдёт -MaxSeconds), и пишет сводку в -OutFile. Службу не ставит и не запускает — только смотрит
  уже работающий процесс (в CI это служба из agent/tests/service_lifecycle.rs).
  Две фазы: «проверка» — от старта процесса службы до появления файла -ReadyFile (его пишет тест, когда отчёт готов);
  «простой» — после него. Без -ReadyFile или если файл не появился, «простой» не измерен (idle_* = null).
  Проверка меряется не частыми сэмплами (она короче секунды), а итогами процесса: первая точка после маркера читает
  PeakWorkingSet64 (пик памяти за жизнь процесса) и TotalProcessorTime (CPU-секунды от старта процесса).
  Старый -ReadyFile при старте удаляется.
  В результат попадают только числа: ни имён пользователей, ни путей профиля, ни данных отчёта.
.NOTES
  Пороги — предупреждения (::warning::); скрипт не роняет шаг: любая ошибка превращается в предупреждение и код 0
  (см. docs/PERF_BASELINE.md).
#>
param(
  [Parameter(Mandatory)][string]$OutFile,
  [string]$StopFile = '',
  [string]$ReadyFile = '',
  [int]$MaxSeconds = 900,
  [string]$InstallDir = "$env:ProgramFiles\GuardianAI",
  # Грубые первые пороги; пересматриваются по данным (docs/PERF_BASELINE.md).
  [double]$WarnIdleWsMb = 150, [double]$WarnPeakWsMb = 500,
  [double]$WarnIdleCpuPct = 5, [double]$WarnScanCpuSec = 120
)
function New-Phase { @{ ws = [System.Collections.Generic.List[double]]::new(); cpu = [System.Collections.Generic.List[double]]::new() } }
function Get-Quantile($a, $q) {
  if ($a.Count -eq 0) { return $null }
  $s = @($a | Sort-Object)
  $s[[math]::Min($s.Count - 1, [int][math]::Floor($q * $s.Count))]
}
function Get-Max($a) { if ($a.Count -eq 0) { $null } else { ($a | Measure-Object -Maximum).Maximum } }
try {
  if ($ReadyFile) { Remove-Item -LiteralPath $ReadyFile -Force -ErrorAction SilentlyContinue }
  $scan = New-Phase; $idle = New-Phase; $scanId = $null; $scanPeakMb = $null; $scanCpuSec = $null; $scanDone = $false
  $prevId = $null; $prevCpu = 0.0; $prevT = $null
  $end = (Get-Date).AddSeconds($MaxSeconds)
  while ((Get-Date) -lt $end -and -not ($StopFile -and (Test-Path -LiteralPath $StopFile))) {
    # Служба — guardian-agent.exe из каталога установки; одноимённый тестовый exe из target\ не считаем.
    # Читаем только счётчики собственной службы (память, CPU) — это замер, а не сбор данных о системе пользователя.
    $p = [System.Diagnostics.Process]::GetProcessesByName('guardian-agent') |
      Where-Object { try { $_.MainModule.FileName -like "$InstallDir\*" } catch { $false } } | Select-Object -First 1
    if ($p) {
      try {
        $t = Get-Date; $c = $p.TotalProcessorTime.TotalSeconds; $m = [math]::Round($p.WorkingSet64 / 1MB, 1)
        $ready = $ReadyFile -and (Test-Path -LiteralPath $ReadyFile)
        $ph = if ($ready) { $idle } else { $scan }
        if ($ready -and -not $scanDone) {
          # Итоги проверки — из процесса, в котором она шла (если его уже нет, поля останутся null).
          $scanDone = $true
          if ($p.Id -eq $scanId) { $scanPeakMb = [math]::Round($p.PeakWorkingSet64 / 1MB, 1); $scanCpuSec = [math]::Round($c, 2) }
        }
        if (-not $ready) { $scanId = $p.Id }
        if ($p.Id -ne $prevId) {
          # Служба перезапущена (новый процесс): «проверка» — только последний процесс до готового отчёта.
          if (-not $ready) { $scan = New-Phase; $ph = $scan }
        } else {
          # CPU в % одного ядра за прошлый интервал.
          $ph.cpu.Add([math]::Round(($c - $prevCpu) / ($t - $prevT).TotalSeconds * 100, 1))
        }
        $ph.ws.Add($m)
        $prevId = $p.Id; $prevCpu = $c; $prevT = $t
      } catch { $prevId = $null }  # процесс закончился между поиском и чтением
    } else { $prevId = $null }
    Start-Sleep -Seconds 1
  }
  $r = [ordered]@{
    scan_ws_mb_peak   = $scanPeakMb
    scan_cpu_seconds  = $scanCpuSec
    idle_samples      = $idle.ws.Count
    idle_ws_mb_median = Get-Quantile $idle.ws 0.5
    idle_ws_mb_peak   = Get-Max $idle.ws
    idle_cpu_pct_median = Get-Quantile $idle.cpu 0.5
    idle_cpu_pct_p95  = Get-Quantile $idle.cpu 0.95
    idle_cpu_pct_peak = Get-Max $idle.cpu
  }
  $json = $r | ConvertTo-Json
  $json | Set-Content -LiteralPath $OutFile -Encoding utf8
  $json
  if ($null -eq $scanCpuSec) { Write-Host '::warning::perf: итоги проверки не получены (нет маркера или процесс уже завершён)' }
  if ($scan.ws.Count + $idle.ws.Count -eq 0) { Write-Host '::warning::perf: процесс службы не найден, замера нет' }
  if ($idle.ws.Count -eq 0) { Write-Host '::warning::perf: фаза «простой» не измерена (нет маркера готового отчёта)' }
  foreach ($c in @(
      @('scan_ws_mb_peak', $r.scan_ws_mb_peak, $WarnPeakWsMb), @('scan_cpu_seconds', $r.scan_cpu_seconds, $WarnScanCpuSec),
      @('idle_ws_mb_median', $r.idle_ws_mb_median, $WarnIdleWsMb), @('idle_ws_mb_peak', $r.idle_ws_mb_peak, $WarnPeakWsMb),
      @('idle_cpu_pct_median', $r.idle_cpu_pct_median, $WarnIdleCpuPct))) {
    if ($null -ne $c[1] -and $c[1] -gt $c[2]) { Write-Host "::warning::perf: $($c[0]) = $($c[1]) выше ориентира $($c[2])" }
  }
} catch {
  # Замер не должен ронять CI: пишем пустой результат, чтобы артефакт был, и предупреждаем (без текста ошибки: он может нести пути).
  Write-Host '::warning::perf: сэмплер упал, замера нет'
  try { '{"error": true}' | Set-Content -LiteralPath $OutFile -Encoding utf8 } catch { }
}
exit 0
