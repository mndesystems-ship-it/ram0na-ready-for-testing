Write-Host "🚀 INITIALIZING FULL RAM0NA TEST SUITE" -ForegroundColor Blue
Write-Host "------------------------------------------------" -ForegroundColor White

# 1. Build and Schema Verification
Write-Host "[1/4] BUILDING & VERIFYING SCHEMA INTEGRITY..." -ForegroundColor Cyan
npm run build
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ BUILD FAILED: Schema Integrity Corrupted." -ForegroundColor Red
    exit 1
}

# 2. Logic & Determinism (Unit)
Write-Host "[2/4] EXECUTING UNIT & DETERMINISM TESTS..." -ForegroundColor Cyan
node --test test/unit/*.test.ts test/replay/*.test.ts
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ LOGIC FAILURE: Determinism or Evaluation Invariants Breached." -ForegroundColor Red
    exit 1
}

# 3. Fail-Closed Invariants (Integrity)
Write-Host "[3/4] EXECUTING STARTUP INTEGRITY TESTS..." -ForegroundColor Cyan
node --test test/integrity/*.test.ts
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ INTEGRITY FAILURE: Server failed to refuse corrupted start." -ForegroundColor Red
    exit 1
}

# 4. End-to-End REST API (Integration)
Write-Host "[4/4] EXECUTING END-TO-END SERVER INTEGRATION..." -ForegroundColor Cyan
node --test test/integration/*.test.ts
if ($LASTEXITCODE -ne 0) {
    Write-Host "❌ INTEGRATION FAILURE: API or Metrics Mismatch." -ForegroundColor Red
    exit 1
}

Write-Host "------------------------------------------------" -ForegroundColor White
Write-Host "✅ ALL TESTS PASSED: RAM0NA v1.1.0-STABLE IS VERIFIED" -ForegroundColor Green
Write-Host "------------------------------------------------" -ForegroundColor White
