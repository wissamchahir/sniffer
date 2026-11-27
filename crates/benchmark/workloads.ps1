param(
  [Parameter(Mandatory)][string]$Exe,
  [Parameter(Mandatory)][string]$Recording,
  [string]$Benchmark = '',
  [string[]]$Only = @(),
  [int]$Runs = 5,
  [int]$WatchSeconds = 30,
  [int]$LongSeconds = 600
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$data = Join-Path $env:LOCALAPPDATA 'Sniffer'
$roaming = Join-Path $env:APPDATA 'Sniffer'

function Get-FolderBytes([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return 0 }
  $sum = (Get-ChildItem -LiteralPath $Path -Recurse -File -ErrorAction SilentlyContinue | Measure-Object -Property Length -Sum).Sum
  if ($null -eq $sum) { 0 } else { [long]$sum }
}

function Get-ContextSwitches([int]$ProcessId) {
  $threads = Get-CimInstance Win32_PerfRawData_PerfProc_Thread -Filter "IDProcess = $ProcessId" -ErrorAction SilentlyContinue
  ($threads | Measure-Object -Property ContextSwitchesPersec -Sum).Sum
}

function Measure-Run([string[]]$Arguments, [double]$IdleFrom = -1, [double]$IdleTo = -1) {
  $info = [Diagnostics.ProcessStartInfo]::new($Exe, (($Arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '))
  $info.RedirectStandardOutput = $true
  $info.RedirectStandardError = $true
  $info.RedirectStandardInput = $true
  $info.UseShellExecute = $false
  $lines = [Collections.Concurrent.ConcurrentQueue[double]]::new()
  $clock = [Diagnostics.Stopwatch]::StartNew()
  $process = [Diagnostics.Process]::new()
  $process.StartInfo = $info
  $handler = Register-ObjectEvent -InputObject $process -EventName OutputDataReceived -MessageData @{ Lines = $lines; Clock = $clock } -Action {
    if ($null -ne $EventArgs.Data) { $Event.MessageData.Lines.Enqueue($Event.MessageData.Clock.Elapsed.TotalSeconds) }
  }
  $diskBefore = (Get-FolderBytes $data) + (Get-FolderBytes $roaming)
  $clock.Restart()
  [void]$process.Start()
  $process.BeginOutputReadLine()
  $errors = $process.StandardError.ReadToEndAsync()
  $process.StandardInput.Close()
  $peakWorkingSet = 0L
  $peakPrivate = 0L
  $threads = 0
  $handles = 0
  $lastWorkingSet = 0L
  $switchesFrom = $null
  $switchesTo = $null
  $cpuFrom = $null
  $cpuTo = $null
  while (-not $process.HasExited) {
    try {
      $process.Refresh()
      $peakWorkingSet = [Math]::Max($peakWorkingSet, $process.PeakWorkingSet64)
      $peakPrivate = [Math]::Max($peakPrivate, $process.PrivateMemorySize64)
      $lastWorkingSet = $process.WorkingSet64
      $threads = [Math]::Max($threads, $process.Threads.Count)
      $handles = [Math]::Max($handles, $process.HandleCount)
      $now = $clock.Elapsed.TotalSeconds
      if ($IdleFrom -ge 0 -and $null -eq $switchesFrom -and $now -ge $IdleFrom) {
        $switchesFrom = @($now, (Get-ContextSwitches $process.Id))
        $cpuFrom = @($now, $process.TotalProcessorTime.TotalSeconds)
      }
      if ($IdleTo -ge 0 -and $null -eq $switchesTo -and $now -ge $IdleTo) {
        $switchesTo = @($now, (Get-ContextSwitches $process.Id))
        $cpuTo = @($now, $process.TotalProcessorTime.TotalSeconds)
      }
    } catch [InvalidOperationException] {}
    Start-Sleep -Milliseconds 20
  }
  $process.WaitForExit()
  $wall = $clock.Elapsed.TotalSeconds
  $cpu = $process.TotalProcessorTime.TotalSeconds
  Unregister-Event -SourceIdentifier $handler.Name
  $times = @($lines.ToArray())
  $diskAfter = (Get-FolderBytes $data) + (Get-FolderBytes $roaming)
  $result = [ordered]@{
    exit = $process.ExitCode
    wall_s = [Math]::Round($wall, 3)
    first_output_s = if ($times.Count) { [Math]::Round($times[0], 3) } else { $null }
    last_output_s = if ($times.Count) { [Math]::Round($times[-1], 3) } else { $null }
    exit_after_last_output_s = if ($times.Count) { [Math]::Round($wall - $times[-1], 3) } else { $null }
    output_lines = $times.Count
    cpu_s = [Math]::Round($cpu, 3)
    cpu_share_of_one_core_percent = [Math]::Round(100 * $cpu / $wall, 3)
    peak_working_set_mb = [Math]::Round($peakWorkingSet / 1MB, 1)
    peak_private_mb = [Math]::Round($peakPrivate / 1MB, 1)
    last_working_set_mb = [Math]::Round($lastWorkingSet / 1MB, 1)
    threads = $threads
    handles = $handles
    disk_written_bytes = $diskAfter - $diskBefore
    stderr_bytes = $errors.Result.Length
  }
  if ($null -ne $switchesFrom -and $null -ne $switchesTo) {
    $span = $switchesTo[0] - $switchesFrom[0]
    $result.idle_context_switches_per_s = [Math]::Round(($switchesTo[1] - $switchesFrom[1]) / $span, 1)
    $result.idle_cpu_share_of_one_core_percent = [Math]::Round(100 * ($cpuTo[1] - $cpuFrom[1]) / $span, 3)
  }
  [pscustomobject]$result
}

function Measure-Workload([string]$Name, [string[]]$Arguments, [int]$Count, [double]$IdleFrom = -1, [double]$IdleTo = -1) {
  if ($Only.Count -and $Name -notin $Only) { return }
  for ($run = 1; $run -le $Count; $run++) {
    $measured = Measure-Run $Arguments $IdleFrom $IdleTo
    $measured | Add-Member -NotePropertyName workload -NotePropertyValue $Name -PassThru |
      Add-Member -NotePropertyName run -NotePropertyValue $run -PassThru |
      ConvertTo-Json -Compress
  }
}

[pscustomobject]@{
  workload = 'binary'
  sniffer_exe_bytes = (Get-Item -LiteralPath $Exe).Length
  logical_processors = [Environment]::ProcessorCount
  cpu = (Get-CimInstance Win32_Processor | Select-Object -First 1).Name
} | ConvertTo-Json -Compress

Measure-Workload 'start' @('about') $Runs
Measure-Workload 'status' @('status', '--json') $Runs
Measure-Workload 'lists' @('lists', '--json') $Runs
Measure-Workload 'analyse' @('analyse', $Recording) $Runs
Measure-Workload 'watch' @('watch', '--for', "$WatchSeconds", '--json') $Runs ($WatchSeconds / 2) ($WatchSeconds - 2)
Measure-Workload 'watch-long' @('watch', '--for', "$LongSeconds", '--json') 1 ($LongSeconds - 60) ($LongSeconds - 2)

if ($Benchmark -and (-not $Only.Count -or 'benchmark' -in $Only)) {
  for ($run = 1; $run -le $Runs; $run++) {
    $output = & $Benchmark $Recording 2>&1 | Out-String
    [pscustomobject]@{ workload = 'benchmark'; run = $run; table = $output } | ConvertTo-Json -Compress
  }
}
