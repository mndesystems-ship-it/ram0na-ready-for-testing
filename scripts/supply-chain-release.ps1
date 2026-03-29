$ErrorActionPreference='Stop'

$repo = (Get-Item -Path ".\" ).FullName
$scDir = Join-Path $repo 'docs\supply-chain'
$releaseId = 'release_' + (Get-Date -Format 'yyyyMMdd_HHmmss')
$outDir = Join-Path $scDir $releaseId
New-Item -ItemType Directory -Path $outDir -Force | Out-Null

function Sha256File([string]$p){ (Get-FileHash $p -Algorithm SHA256).Hash.ToLower() }
function Rel([string]$base,[string]$full){ $full.Substring($base.Length+1).Replace('\\','/') }

Set-Location $repo

# Build fresh release artifacts
if(Test-Path 'dist'){ Remove-Item 'dist' -Recurse -Force }
npm run build | Out-Null

$dist = Join-Path $repo 'dist'
if(!(Test-Path $dist)){ throw 'dist missing after build' }

# Artifact manifest
$arts = Get-ChildItem $dist -Recurse -File | Sort-Object FullName | ForEach-Object {
  [ordered]@{
    path = Rel $repo $_.FullName
    sha256 = Sha256File $_.FullName
    bytes = $_.Length
  }
}
$artifactManifestPath = Join-Path $outDir 'artifact_manifest.json'
$arts | ConvertTo-Json -Depth 8 | Set-Content $artifactManifestPath -Encoding UTF8
$artifactManifestHash = Sha256File $artifactManifestPath

# Provenance attestation
$lockfiles = @()
foreach($lf in @('package-lock.json','go.mod','go.sum')){
  $p = Join-Path $repo $lf
  if(Test-Path $p){
    $lockfiles += [ordered]@{ path=$lf; sha256=(Sha256File $p) }
  }
}

$os = Get-CimInstance Win32_OperatingSystem
$attestation = [ordered]@{
  attestation_version = '1.0.0'
  commit_sha = ((git rev-parse HEAD) -join '').Trim()
  repo_path = $repo
  toolchain = [ordered]@{
    node = ((node -v) -join '').Trim()
    npm = ((npm -v) -join '').Trim()
    os_build = $os.BuildNumber
  }
  lockfile_hashes = $lockfiles
  artifact_manifest_hash = 'sha256:' + $artifactManifestHash
  build_commands = @(
    'Remove-Item dist -Recurse -Force',
    'npm run build'
  )
}
$attPath = Join-Path $outDir 'provenance_attestation.v1.json'
$attestation | ConvertTo-Json -Depth 8 | Set-Content $attPath -Encoding UTF8

# Detached signatures + verification transcripts via node crypto
$nodeScript = @'
const fs=require('fs');
const crypto=require('crypto');
const file=process.argv[2];
const sigOut=process.argv[3];
const verifyOut=process.argv[4];
const priv=process.argv[5];
const pub=process.argv[6];
const data=fs.readFileSync(file);
const privPem=fs.readFileSync(priv,'utf8');
const pubPem=fs.readFileSync(pub,'utf8');
const sig=crypto.sign(null,data,privPem);
fs.writeFileSync(sigOut,sig.toString('base64')+'\n','utf8');
const ok=crypto.verify(null,data,pubPem,sig);
const out={file:file,sha256:crypto.createHash('sha256').update(data).digest('hex'),signature_file:sigOut,signature_valid:ok,verified_at:new Date().toISOString()};
fs.writeFileSync(verifyOut,JSON.stringify(out,null,2)+'\n','utf8');
if(!ok) process.exit(2);
'@
$helper = Join-Path $outDir 'sign_verify.cjs'
Set-Content $helper $nodeScript -Encoding UTF8

$priv = Join-Path $repo 'data\keys\ed25519-private.pem'
$pub  = Join-Path $repo 'data\keys\ed25519-public.pem'
if(!(Test-Path $priv) -or !(Test-Path $pub)){ throw 'Signing keys missing' }

$attSig = Join-Path $outDir 'provenance_attestation.v1.sig.b64'
$attVer = Join-Path $outDir 'provenance_attestation.verify.json'
node $helper $attPath $attSig $attVer $priv $pub | Out-Null

# Release checksum manifest for dist
$checksumLines = @()
foreach($a in $arts){ $checksumLines += ("{0}  {1}" -f $a.sha256, $a.path) }
$checksumsPath = Join-Path $outDir 'release_checksums.sha256'
$checksumLines | Set-Content $checksumsPath -Encoding UTF8

$chkSig = Join-Path $outDir 'release_checksums.sig.b64'
$chkVer = Join-Path $outDir 'release_checksums.verify.json'
node $helper $checksumsPath $chkSig $chkVer $priv $pub | Out-Null

# verification workflow doc
$verifyDoc = @"
# Offline Verification Workflow

1. Verify provenance attestation signature:
   - file: provenance_attestation.v1.json
   - signature: provenance_attestation.v1.sig.b64
   - transcript: provenance_attestation.verify.json

2. Verify release checksums signature:
   - file: release_checksums.sha256
   - signature: release_checksums.sig.b64
   - transcript: release_checksums.verify.json

3. Verify each dist artifact hash matches release_checksums.sha256.

4. Trust root public key:
   - data/keys/ed25519-public.pem
"@
Set-Content (Join-Path $outDir 'OFFLINE_VERIFICATION_WORKFLOW.md') -Value $verifyDoc -Encoding UTF8

Remove-Item $helper -Force -ErrorAction SilentlyContinue

Write-Host "SUPPLY_CHAIN_RELEASE_OUT=$outDir"
Write-Host "STATUS=PASS"
