param(
  [string]$Root = "."
)

$ErrorActionPreference = "Stop"
$rootPath = Resolve-Path $Root
Write-Host "Preparing offline RAM0NA bundle from $rootPath"

$required = @(
  "dist\index.js",
  "dist\runtime\verifyReceipt.js",
  "dist\tools\verify_policy_standalone.js",
  "policy.bundle.json",
  "schema.v1.json"
)

foreach ($item in $required) {
  $full = Join-Path $rootPath $item
  if (-not (Test-Path $full)) {
    throw "Missing required artifact: $item"
  }
}

Write-Host "Offline bundle prerequisites present."
