param(
  [string]$Harness = '',
  [string]$Sniffer = '',
  [string]$Tshark = '',
  [string]$SessionSniffer = '',
  [string]$Adapter = '{BDB65D87-5C07-41B0-8525-48A4D0B89D94}',
  [string]$InterfaceAlias = 'Ethernet 3',
  [string[]]$Tools = @('sniffer', 'tshark', 'session'),
  [string[]]$Only = @(),
  [int]$Runs = 5,
  [int[]]$Rates = @(1000, 10000, 50000),
  [string]$Output = '',
  [string]$Summarize = ''
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$neighbourAddress = '192.168.56.77'
$neighbourHardware = '0a0027000077'
$routePrefix = '1.0.0.128/25'
$idleAddress = '1.0.0.128'
$longAddress = '1.0.0.160'
$longRate = 1000
$limits = @{ idle = 120; rate = 120; start = 90; newpeer = 90; long = 720 }
$strays = 'Session_Sniffer', 'tshark', 'dumpcap', 'sniffer'

function Get-Median([double[]]$Values) {
  $sorted = @($Values | Sort-Object)
  $count = $sorted.Count
  if ($count -eq 0) { return $null }
  if ($count % 2) { return $sorted[($count - 1) / 2] }
  ($sorted[$count / 2 - 1] + $sorted[$count / 2]) / 2
}

function Get-Cells($Lines) {
  foreach ($line in $Lines) {
    if (-not $line.Trim()) { continue }
    $result = $line | ConvertFrom-Json
    if ($result.PSObject.Properties.Name -contains 'done') { continue }
    $result
  }
}

function Get-Metrics($Result) {
  $metrics = [ordered]@{}
  switch ($Result.scenario) {
    { $_ -in 'idle', 'rate' } {
      $metrics['processor %'] = $Result.busy.cpu_percent_of_one_core
      $metrics['private MB'] = $Result.busy.peak_private_mb
      $metrics['working MB'] = $Result.busy.peak_working_mb
      if ($Result.scenario -eq 'rate') { $metrics['dropped %'] = 100 * $Result.dropped / $Result.sent }
    }
    'start' { $metrics['start s'] = $Result.first_shown_seconds }
    'newpeer' { $metrics['new peer s'] = $Result.listed_after_seconds }
    'long' {
      $metrics['private MB first minute'] = $Result.first_minute.peak_private_mb
      $metrics['private MB last minute'] = $Result.last_minute.peak_private_mb
      $metrics['growth MB'] = $Result.last_minute.peak_private_mb - $Result.first_minute.peak_private_mb
      $metrics['processor % first minute'] = $Result.first_minute.cpu_percent_of_one_core
      $metrics['processor % last minute'] = $Result.last_minute.cpu_percent_of_one_core
      $metrics['dropped'] = $Result.dropped
    }
  }
  $metrics
}

function Show-Summary([string]$Path) {
  $groups = [ordered]@{}
  $failures = @{}
  foreach ($result in Get-Cells (Get-Content -LiteralPath $Path)) {
    $cell = if ($result.scenario -in 'rate', 'long') { "$($result.scenario) $($result.rate)" } else { "$($result.scenario)" }
    $key = "$($result.tool)|$cell"
    if ($result.PSObject.Properties.Name -contains 'failed') {
      $failures[$key] = 1 + [int]$failures[$key]
      continue
    }
    if (-not $groups.Contains($key)) { $groups[$key] = [ordered]@{ tool = $result.tool; cell = $cell; runs = 0; metrics = [ordered]@{} } }
    $group = $groups[$key]
    $group.runs++
    foreach ($metric in (Get-Metrics $result).GetEnumerator()) {
      if ($null -eq $metric.Value) { continue }
      if (-not $group.metrics.Contains($metric.Key)) { $group.metrics[$metric.Key] = @() }
      $group.metrics[$metric.Key] += [double]$metric.Value
    }
  }
  $rows = foreach ($group in $groups.Values) {
    foreach ($metric in $group.metrics.GetEnumerator()) {
      [pscustomobject]@{
        tool = $group.tool
        cell = $group.cell
        metric = $metric.Key
        runs = $group.runs
        failed = [int]$failures["$($group.tool)|$($group.cell)"]
        median = [Math]::Round((Get-Median $metric.Value), 3)
        worst = [Math]::Round(($metric.Value | Measure-Object -Maximum).Maximum, 3)
      }
    }
  }
  $rows | Format-Table -AutoSize | Out-String -Width 200
  foreach ($key in $failures.Keys) {
    if (-not $groups.Contains($key)) { "$key failed $($failures[$key]) times and has no run to summarise" }
  }
}

if ($Summarize) {
  Show-Summary $Summarize
  return
}

foreach ($name in 'Harness', 'Sniffer', 'Tshark', 'SessionSniffer') {
  $path = Get-Variable -Name $name -ValueOnly
  if (-not $path -or -not (Test-Path -LiteralPath $path)) { throw "-$name must name an existing file, and '$path' is not one" }
}
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw 'The route needs an administrator PowerShell'
}
if ($Runs -lt 1 -or $Runs -gt 5) { throw '-Runs must be from 1 to 5, the most the addresses in 1.0.0.128/25 hold' }
if ($Rates.Count -gt 3) { throw '-Rates takes at most 3 rates, the most the addresses in 1.0.0.128/25 hold' }
if (-not $Output) { $Output = Join-Path (Get-Location) ('rivals-' + (Get-Date -Format 'yyyyMMdd-HHmmss') + '.jsonl') }
$utf8 = [Text.UTF8Encoding]::new($false)

function Write-Result([string]$Line) {
  [IO.File]::AppendAllText($Output, $Line + "`n", $utf8)
}

function Test-Wanted([string]$Scenario) {
  (-not $Only.Count) -or ($Scenario -in $Only)
}

function Invoke-Cell([string]$Tool, [string]$Scenario, [string]$Address, [int]$Rate, [string]$Second = '') {
  if (-not (Test-Wanted $Scenario)) { return }
  $limit = $limits[$Scenario]
  $arguments = @('--sniffer', $Sniffer, '--tshark', $Tshark, '--session-sniffer', $SessionSniffer, '--adapter', $Adapter, $Tool, $Scenario, $Address, "$Rate")
  if ($Second) { $arguments += $Second }
  $quoted = ($arguments | ForEach-Object { '"' + $_ + '"' }) -join ' '
  $standardOutput = [IO.Path]::GetTempFileName()
  $standardError = [IO.Path]::GetTempFileName()
  $failure = $null
  $process = Start-Process -FilePath $Harness -ArgumentList $quoted -RedirectStandardOutput $standardOutput -RedirectStandardError $standardError -NoNewWindow -PassThru
  $null = $process.Handle
  if (-not $process.WaitForExit($limit * 1000)) {
    taskkill /PID $process.Id /T /F | Out-Null
    Get-Process $strays -ErrorAction SilentlyContinue | Stop-Process -Force
    $failure = "no answer in $limit seconds"
  } else {
    $process.WaitForExit()
    $text = (Get-Content -LiteralPath $standardOutput -Raw)
    if ($process.ExitCode -ne 0 -or -not $text -or -not $text.Trim()) {
      Get-Process $strays -ErrorAction SilentlyContinue | Stop-Process -Force
      $failure = "exit code $($process.ExitCode): $((Get-Content -LiteralPath $standardError -Raw))".Trim()
    } else {
      Write-Result $text.Trim()
      Write-Host "$Tool $Scenario $Address $Rate done"
    }
  }
  if ($failure) {
    Write-Result (@{ failed = $true; tool = $Tool; scenario = $Scenario; address = $Address; rate = $Rate; arguments = ($arguments -join ' '); limit = $limit; reason = $failure } | ConvertTo-Json -Compress)
    Write-Host "$Tool $Scenario $Address $Rate failed, $failure"
  }
  Remove-Item -LiteralPath $standardOutput, $standardError
}

try {
  New-NetNeighbor -InterfaceAlias $InterfaceAlias -IPAddress $neighbourAddress -LinkLayerAddress $neighbourHardware -State Permanent -PolicyStore ActiveStore | Out-Null
  New-NetRoute -DestinationPrefix $routePrefix -InterfaceAlias $InterfaceAlias -NextHop $neighbourAddress -PolicyStore ActiveStore | Out-Null
  $newPeerTools = @($Tools | Where-Object { $_ -in 'sniffer', 'session' })
  foreach ($run in 1..$Runs) {
    foreach ($tool in $Tools) { Invoke-Cell $tool 'idle' $idleAddress 0 }
    for ($index = 0; $index -lt $Rates.Count; $index++) {
      foreach ($tool in $Tools) { Invoke-Cell $tool 'rate' "1.0.0.$(209 + 10 * $index + $run)" $Rates[$index] }
    }
    foreach ($tool in $Tools) { Invoke-Cell $tool 'start' "1.0.0.$(239 + $run)" 0 }
    foreach ($tool in $newPeerTools) { Invoke-Cell $tool 'newpeer' "1.0.0.$(244 + $run)" 0 "1.0.0.$(249 + $run)" }
  }
  foreach ($tool in $Tools) { Invoke-Cell $tool 'long' $longAddress $longRate }
  Write-Result '{"done":true}'
} finally {
  Remove-NetRoute -DestinationPrefix $routePrefix -InterfaceAlias $InterfaceAlias -NextHop $neighbourAddress -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
  Remove-NetNeighbor -InterfaceAlias $InterfaceAlias -IPAddress $neighbourAddress -PolicyStore ActiveStore -Confirm:$false -ErrorAction SilentlyContinue
}

Show-Summary $Output
