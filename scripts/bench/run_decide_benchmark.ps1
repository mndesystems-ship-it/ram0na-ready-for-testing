param(
  [string]$PolicyPath = "C:\Users\hanna\mnde\acrl\src\policy\policy.json",
  [string]$AllowPayloadPath = "C:\Users\hanna\mnde\acrl\src\tools\demo_requests\allow.json",
  [string]$RefusePayloadPath = "C:\Users\hanna\mnde\acrl\src\tools\demo_requests\refuse_gpu.json",
  [string]$OutDir = "C:\Users\hanna\mnde\reports\ram0na-decision-bench-2026-03-10"
)

$ErrorActionPreference = "Stop"

if (!(Test-Path $OutDir)) {
  New-Item -ItemType Directory -Path $OutDir -Force | Out-Null
}

$profiles = @(
  @{ name = "profile1_200c_60s"; connections = 200; duration = 60 },
  @{ name = "profile2_200c_120s"; connections = 200; duration = 120 },
  @{ name = "profile3_400c_120s"; connections = 400; duration = 120 },
  @{ name = "profile4_800c_120s"; connections = 800; duration = 120 }
)

$builds = @(
  @{ name = "baseline"; entry = "dist/index.js"; port = 19151 },
  @{ name = "optimized"; entry = "dist/experimental/index_verifier.js"; port = 19152 }
)

$logicalCpu = [Environment]::ProcessorCount

function Wait-Health([int]$Port) {
  for ($i = 0; $i -lt 80; $i++) {
    try {
      $r = Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$Port/healthz" -TimeoutSec 2
      if ($r.StatusCode -eq 200) { return $true }
    } catch {}
    Start-Sleep -Milliseconds 500
  }
  return $false
}

function Start-Sampler([int]$Pid, [string]$OutCsv) {
  $cmd = @"
`$ErrorActionPreference = 'SilentlyContinue'
while (`$true) {
  try {
    `$p = Get-Process -Id $Pid -ErrorAction Stop
    [pscustomobject]@{
      ts = (Get-Date).ToString('o')
      cpu = [double]`$p.CPU
      ws = [int64]`$p.WorkingSet64
      pm = [int64]`$p.PagedMemorySize64
    } | Export-Csv -NoTypeInformation -Append -Path '$OutCsv'
  } catch {
    break
  }
  Start-Sleep -Milliseconds 1000
}
"@
  return Start-Job -ScriptBlock { param($inner) powershell -NoProfile -Command $inner } -ArgumentList $cmd
}

function Get-UtilFromSamples([string]$CsvPath, [double]$WallSeconds, [int]$CpuCount) {
  if (!(Test-Path $CsvPath)) {
    return @{
      cpu_avg_percent = $null
      mem_ws_avg_mb = $null
      mem_ws_p95_mb = $null
      mem_ws_peak_mb = $null
      samples = 0
    }
  }

  $rows = Import-Csv $CsvPath
  if ($rows.Count -lt 2) {
    return @{
      cpu_avg_percent = $null
      mem_ws_avg_mb = $null
      mem_ws_p95_mb = $null
      mem_ws_peak_mb = $null
      samples = $rows.Count
    }
  }

  $firstCpu = [double]$rows[0].cpu
  $lastCpu = [double]$rows[$rows.Count - 1].cpu
  $cpuPct = (($lastCpu - $firstCpu) / ([Math]::Max($WallSeconds, 1.0) * [Math]::Max($CpuCount, 1))) * 100.0

  $wsMb = $rows | ForEach-Object { ([double]$_.ws) / 1MB } | Sort-Object
  $avg = ($wsMb | Measure-Object -Average).Average
  $peak = ($wsMb | Measure-Object -Maximum).Maximum
  $idx = [Math]::Floor(0.95 * ($wsMb.Count - 1))
  $p95 = $wsMb[[int]$idx]

  return @{
    cpu_avg_percent = [Math]::Round($cpuPct, 2)
    mem_ws_avg_mb = [Math]::Round($avg, 2)
    mem_ws_p95_mb = [Math]::Round($p95, 2)
    mem_ws_peak_mb = [Math]::Round($peak, 2)
    samples = $rows.Count
  }
}

function Parse-Autocannon([string]$JsonText) {
  $j = $JsonText | ConvertFrom-Json
  return @{
    requests_per_sec_avg = [Math]::Round([double]$j.requests.average, 2)
    latency_p50_ms = [Math]::Round([double]$j.latency.p50, 2)
    latency_p95_ms = [Math]::Round([double]$j.latency.p95, 2)
    latency_p99_ms = [Math]::Round([double]$j.latency.p99, 2)
    errors = [int]$j.errors
    timeouts = [int]$j.timeouts
    non2xx = [int]$j.non2xx
    total_requests = [int]$j.requests.total
  }
}

function Run-Correctness([int]$Port, [string]$AllowPayload, [string]$RefusePayload) {
  $allowRaw = Get-Content -Path $AllowPayload -Raw
  $refuseRaw = Get-Content -Path $RefusePayload -Raw

  $allowSet = New-Object System.Collections.Generic.HashSet[string]
  $refuseSet = New-Object System.Collections.Generic.HashSet[string]
  $ok = $true

  for ($i = 0; $i -lt 50; $i++) {
    $a = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Port/v1/decide" -ContentType "application/json" -Body $allowRaw
    $r = Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$Port/v1/decide" -ContentType "application/json" -Body $refuseRaw
    [void]$allowSet.Add("$($a.allow)|$($a.reason)|$($a.request_hash)")
    [void]$refuseSet.Add("$($r.allow)|$($r.reason)|$($r.request_hash)")
  }

  if ($allowSet.Count -ne 1) { $ok = $false }
  if ($refuseSet.Count -ne 1) { $ok = $false }

  return @{
    deterministic = $ok
    allow_unique_outcomes = $allowSet.Count
    refuse_unique_outcomes = $refuseSet.Count
    allow_outcome = ($allowSet | Select-Object -First 1)
    refuse_outcome = ($refuseSet | Select-Object -First 1)
  }
}

function Run-FailClosed([int]$Port) {
  $cases = @()

  try {
    $bad1 = Invoke-WebRequest -Method Post -Uri "http://127.0.0.1:$Port/v1/decide" -ContentType "application/json" -Body '{"foo":"bar"}' -UseBasicParsing
    $status1 = $bad1.StatusCode
  } catch {
    $status1 = $_.Exception.Response.StatusCode.value__
  }
  $cases += @{ name = "schema_invalid"; status = $status1; pass = ($status1 -ge 400) }

  try {
    $bad2 = Invoke-WebRequest -Method Post -Uri "http://127.0.0.1:$Port/v1/decide" -ContentType "application/json" -Body '{"ram0na":' -UseBasicParsing
    $status2 = $bad2.StatusCode
  } catch {
    $status2 = $_.Exception.Response.StatusCode.value__
  }
  $cases += @{ name = "malformed_json"; status = $status2; pass = ($status2 -ge 400) }

  $allPass = ($cases | Where-Object { -not $_.pass }).Count -eq 0
  return @{
    fail_closed = $allPass
    cases = $cases
  }
}

$summary = @{
  generated_at = (Get-Date).ToString("o")
  host = $env:COMPUTERNAME
  logical_cpu = $logicalCpu
  builds = @{}
}

foreach ($b in $builds) {
  $name = $b.name
  $port = [int]$b.port
  $entry = $b.entry
  $buildOutDir = Join-Path $OutDir $name
  if (!(Test-Path $buildOutDir)) { New-Item -ItemType Directory -Path $buildOutDir -Force | Out-Null }

  $stdoutPath = Join-Path $buildOutDir "server.stdout.log"
  $stderrPath = Join-Path $buildOutDir "server.stderr.log"

  $cmdArgs = "/c set PORT=$port && set POLICY_PATH=$PolicyPath && node $entry"
  $server = Start-Process -FilePath "cmd.exe" -ArgumentList $cmdArgs -WorkingDirectory "C:\Users\hanna\mnde\acrl" -PassThru -RedirectStandardOutput $stdoutPath -RedirectStandardError $stderrPath

  if (!(Wait-Health -Port $port)) {
    try { Stop-Process -Id $server.Id -Force } catch {}
    throw "Server failed health check for build '$name' on port $port"
  }

  $buildResult = @{
    build = $name
    port = $port
    entry = $entry
    profiles = @{}
    determinism = $null
    fail_closed = $null
  }

  foreach ($p in $profiles) {
    $label = $p.name
    $jsonOut = Join-Path $buildOutDir "$label.autocannon.json"
    $sampleCsv = Join-Path $buildOutDir "$label.samples.csv"
    if (Test-Path $sampleCsv) { Remove-Item $sampleCsv -Force }

    $sampler = Start-Sampler -Pid $server.Id -OutCsv $sampleCsv

    $allowBody = (Get-Content -Path $AllowPayloadPath -Raw).Replace('"', '\"')
    $url = "http://127.0.0.1:$port/v1/decide"
    $cmd = "node .\node_modules\autocannon\autocannon.js -c $($p.connections) -d $($p.duration) -m POST -H ""content-type: application/json"" -b ""$allowBody"" --json $url"
    $raw = cmd /c $cmd
    $raw | Set-Content -Path $jsonOut -Encoding UTF8

    try { Stop-Job $sampler -ErrorAction SilentlyContinue } catch {}
    try { Receive-Job $sampler -ErrorAction SilentlyContinue | Out-Null } catch {}
    try { Remove-Job $sampler -Force -ErrorAction SilentlyContinue } catch {}

    $core = Parse-Autocannon -JsonText $raw
    $util = Get-UtilFromSamples -CsvPath $sampleCsv -WallSeconds $p.duration -CpuCount $logicalCpu

    $buildResult.profiles[$label] = @{
      connections = $p.connections
      duration_sec = $p.duration
      requests_per_sec_avg = $core.requests_per_sec_avg
      latency_p50_ms = $core.latency_p50_ms
      latency_p95_ms = $core.latency_p95_ms
      latency_p99_ms = $core.latency_p99_ms
      error_rate = [Math]::Round((($core.errors + $core.timeouts + $core.non2xx) / [Math]::Max($core.total_requests, 1)) * 100.0, 4)
      errors = $core.errors
      timeouts = $core.timeouts
      non2xx = $core.non2xx
      total_requests = $core.total_requests
      cpu_avg_percent = $util.cpu_avg_percent
      mem_ws_avg_mb = $util.mem_ws_avg_mb
      mem_ws_p95_mb = $util.mem_ws_p95_mb
      mem_ws_peak_mb = $util.mem_ws_peak_mb
      sample_points = $util.samples
    }
  }

  $buildResult.determinism = Run-Correctness -Port $port -AllowPayload $AllowPayloadPath -RefusePayload $RefusePayloadPath
  $buildResult.fail_closed = Run-FailClosed -Port $port

  $summary.builds[$name] = $buildResult

  try { Stop-Process -Id $server.Id -Force } catch {}
}

$summaryPath = Join-Path $OutDir "summary.json"
$summary | ConvertTo-Json -Depth 8 | Set-Content -Path $summaryPath -Encoding UTF8
Write-Output "WROTE $summaryPath"


