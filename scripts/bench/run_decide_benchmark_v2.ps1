param([string]$OutDir = "C:\Users\hanna\mnde\reports\ram0na-decision-bench-2026-03-10-v2")
$ErrorActionPreference='Stop'
$root='C:\Users\hanna\mnde\acrl'
$policy='C:\Users\hanna\mnde\acrl\src\policy\policy.json'
$allowBody=Get-Content -Raw 'C:\Users\hanna\mnde\acrl\src\tools\demo_requests\allow.json'
$refuseBody=Get-Content -Raw 'C:\Users\hanna\mnde\acrl\src\tools\demo_requests\refuse_gpu.json'
if(!(Test-Path $OutDir)){New-Item -ItemType Directory -Path $OutDir -Force|Out-Null}

$profiles=@(
 @{name='profile1_200c_60s';c=200;d=60},
 @{name='profile2_200c_120s';c=200;d=120},
 @{name='profile3_400c_120s';c=400;d=120},
 @{name='profile4_800c_120s';c=800;d=120}
)
$builds=@(
 @{name='baseline';entry='dist/index.js';port=19161},
 @{name='optimized';entry='dist/experimental/index_verifier.js';port=19162}
)
$cpuCount=[Environment]::ProcessorCount

function Wait-Health([int]$port){
 for($i=0;$i -lt 80;$i++){
  try{$r=Invoke-WebRequest -UseBasicParsing -Uri "http://127.0.0.1:$port/healthz" -TimeoutSec 2; if($r.StatusCode -eq 200){return $true}}catch{}
  Start-Sleep -Milliseconds 500
 }
 return $false
}

function Start-Server([string]$entry,[int]$port,[string]$policyPath){
 $psi=New-Object System.Diagnostics.ProcessStartInfo
 $psi.FileName='cmd.exe'
 $psi.Arguments="/c set PORT=$port && set POLICY_PATH=$policyPath && node $entry"
 $psi.WorkingDirectory=$root
 $psi.UseShellExecute=$false
 $psi.RedirectStandardOutput=$true
 $psi.RedirectStandardError=$true
 $p=New-Object System.Diagnostics.Process
 $p.StartInfo=$psi
 $null=$p.Start()
 return $p
}

function Run-Autocannon([int]$port,[int]$c,[int]$d,[string]$body,[string]$outJson){
 $escaped=$body.Replace('"','\"').Replace("`r",'').Replace("`n",'')
 $args=".\node_modules\autocannon\autocannon.js -c $c -d $d -m POST -H ""content-type: application/json"" -b ""$escaped"" --json http://127.0.0.1:$port/v1/decide"
 $psi=New-Object System.Diagnostics.ProcessStartInfo
 $psi.FileName='node'
 $psi.Arguments=$args
 $psi.WorkingDirectory=$root
 $psi.UseShellExecute=$false
 $psi.RedirectStandardOutput=$true
 $psi.RedirectStandardError=$true
 $p=New-Object System.Diagnostics.Process
 $p.StartInfo=$psi
 $null=$p.Start()

 $samples=@()
 while(-not $p.HasExited){
  try{
   $gp=Get-Process -Id $p.Id -ErrorAction Stop
   $samples += [pscustomobject]@{ts=(Get-Date).ToString('o');cpu=[double]$gp.CPU;ws=[double]$gp.WorkingSet64}
  }catch{}
  Start-Sleep -Milliseconds 1000
 }
 $stdout=$p.StandardOutput.ReadToEnd()
 $stderr=$p.StandardError.ReadToEnd()
 if($stderr){ Add-Content -Path ($outJson + '.stderr.log') -Value $stderr }
 $stdout | Set-Content -Path $outJson -Encoding UTF8
 $j=$stdout | ConvertFrom-Json

 $lat=$j.latency
 $p95 = [double]$lat.p90 + (([double]$lat.p97_5 - [double]$lat.p90) * (5.0/7.5))

 $cpuPct=$null; $memAvg=$null; $memP95=$null; $memPeak=$null
 if($samples.Count -ge 2){
  $deltaCpu=[double]$samples[$samples.Count-1].cpu - [double]$samples[0].cpu
  $cpuPct=[Math]::Round(($deltaCpu / ([Math]::Max($d,1) * [Math]::Max($cpuCount,1))) * 100.0,2)
  $wsMb=$samples | ForEach-Object { $_.ws / 1MB } | Sort-Object
  $memAvg=[Math]::Round((($wsMb | Measure-Object -Average).Average),2)
  $memPeak=[Math]::Round((($wsMb | Measure-Object -Maximum).Maximum),2)
  $memP95=[Math]::Round($wsMb[[int][Math]::Floor(0.95*($wsMb.Count-1))],2)
 }

 return @{
  requests_per_sec_avg=[Math]::Round([double]$j.requests.average,2)
  latency_p50_ms=[Math]::Round([double]$lat.p50,2)
  latency_p95_ms=[Math]::Round($p95,2)
  latency_p99_ms=[Math]::Round([double]$lat.p99,2)
  errors=[int]$j.errors
  timeouts=[int]$j.timeouts
  non2xx=[int]$j.non2xx
  total_requests=[int]$j.requests.total
  error_rate=[Math]::Round((([double]$j.errors+[double]$j.timeouts+[double]$j.non2xx)/[Math]::Max([double]$j.requests.total,1))*100,4)
  cpu_avg_percent=$cpuPct
  mem_ws_avg_mb=$memAvg
  mem_ws_p95_mb=$memP95
  mem_ws_peak_mb=$memPeak
  sample_points=$samples.Count
 }
}

function Determinism([int]$port){
 $a=New-Object System.Collections.Generic.HashSet[string]
 $r=New-Object System.Collections.Generic.HashSet[string]
 for($i=0;$i -lt 50;$i++){
  $x=Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$port/v1/decide" -ContentType 'application/json' -Body $allowBody
  $y=Invoke-RestMethod -Method Post -Uri "http://127.0.0.1:$port/v1/decide" -ContentType 'application/json' -Body $refuseBody
  [void]$a.Add("$($x.allow)|$($x.reason)|$($x.request_hash)")
  [void]$r.Add("$($y.allow)|$($y.reason)|$($y.request_hash)")
 }
 return @{
  deterministic=($a.Count -eq 1 -and $r.Count -eq 1)
  allow_unique_outcomes=$a.Count
  refuse_unique_outcomes=$r.Count
  allow_outcome=($a|Select-Object -First 1)
  refuse_outcome=($r|Select-Object -First 1)
 }
}

function FailClosed([int]$port){
 $cases=@()
 try{$z=Invoke-WebRequest -Method Post -Uri "http://127.0.0.1:$port/v1/decide" -ContentType 'application/json' -Body '{"foo":"bar"}' -UseBasicParsing; $s1=$z.StatusCode}catch{$s1=$_.Exception.Response.StatusCode.value__}
 $cases+=@{name='schema_invalid';status=$s1;pass=($s1 -ge 400)}
 try{$z=Invoke-WebRequest -Method Post -Uri "http://127.0.0.1:$port/v1/decide" -ContentType 'application/json' -Body '{"ram0na":' -UseBasicParsing; $s2=$z.StatusCode}catch{$s2=$_.Exception.Response.StatusCode.value__}
 $cases+=@{name='malformed_json';status=$s2;pass=($s2 -ge 400)}
 return @{fail_closed=(($cases|Where-Object{-not $_.pass}).Count -eq 0);cases=$cases}
}

$summary=@{generated_at=(Get-Date).ToString('o');logical_cpu=$cpuCount;builds=@{}}

foreach($b in $builds){
 $dir=Join-Path $OutDir $b.name; if(!(Test-Path $dir)){New-Item -ItemType Directory -Path $dir -Force|Out-Null}
 $server=Start-Server -entry $b.entry -port $b.port -policyPath $policy
 try{
  if(!(Wait-Health -port $b.port)){ throw "health failed for $($b.name)" }
  $res=@{build=$b.name;entry=$b.entry;port=$b.port;profiles=@{};determinism=$null;fail_closed=$null}
  foreach($p in $profiles){
   $m=Run-Autocannon -port $b.port -c $p.c -d $p.d -body $allowBody -outJson (Join-Path $dir "$($p.name).autocannon.json")
   $res.profiles[$p.name]=@{connections=$p.c;duration_sec=$p.d}+ $m
  }
  $res.determinism=Determinism -port $b.port
  $res.fail_closed=FailClosed -port $b.port
  $summary.builds[$b.name]=$res
 } finally {
  try{$server.Kill()}catch{}
 }
}

$summary | ConvertTo-Json -Depth 8 | Set-Content -Path (Join-Path $OutDir 'summary.json') -Encoding UTF8
Write-Output "WROTE $(Join-Path $OutDir 'summary.json')"
