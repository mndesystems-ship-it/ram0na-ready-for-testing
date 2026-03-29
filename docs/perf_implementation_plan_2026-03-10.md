# RAM0NA Performance Implementation (2026-03-10)

## Implemented Changes

### 1) Multi-worker runtime foundation
- Added cluster entrypoint: `src/experimental/index_cluster.ts`
- Added npm script: `start:cluster-exp`
- Worker count controlled by `RAM0NA_WORKERS` (default = logical CPU count)

Run:
```powershell
$env:PORT='19142'
$env:POLICY_PATH='src/policy/policy.json'
$env:RAM0NA_WORKERS='4'
npm run start:cluster-exp
```

### 2) A/B/C measurement endpoints
Implemented in shared runtime app (`src/runtime/verifierApp.ts`):
- `POST /v1/decide_static` (Endpoint A)
- `POST /v1/decide_policy` (Endpoint B)
- `POST /v1/decide_full` (Endpoint C)
- `POST /v1/decide` aliases to full path

### 3) Telemetry endpoint
Added `GET /diag/perf` with:
- process memory (`rss`, heap metrics)
- process CPU usage (`user`, `system`)
- event-loop lag histogram (`p50`, `p95`, `p99` ms)

### 4) Shared runtime refactor
- Added `src/runtime/verifierApp.ts` to centralize verifier runtime logic.
- `src/experimental/index_verifier.ts` now bootstraps via shared runtime.

### 5) Policy runtime optimization
Updated `src/policy_verifier/index.ts`:
- Added normalization step with precomputed numeric codes for action/gpu/region.
- Added indexed allow sets (`allowedActionCodes`, `allowedGpuCodes`, `allowedRegionCodes`).
- Compiled predicates now evaluate normalized numeric context where possible.

### 6) Hash-path optimization
Updated `src/crypto/hash.ts`:
- Added fixed-field canonicalization fast path for RAM0NA request schema.
- Falls back to generic stable canonicalization for non-matching payloads.

### 7) Benchmark harness for endpoint isolation
Added script: `scripts/bench/run_abc_benchmark.mjs`
- Runs autocannon against A/B/C endpoints.
- Profiles: 200c/60s, 200c/120s, 400c/120s, 800c/120s.
- Captures throughput, latency, error stats, and `/diag/perf` snapshots.
- Writes artifact to `reports/ram0na-abc-benchmark-2026-03-10/summary.json`.

Run:
```powershell
npm run bench:abc
```

## Measurement Mapping
- A -> B delta: policy evaluation + schema parse cost
- B -> C delta: hash + sign + audit side-effect cost

## Notes on Environment Constraints
- In this sandbox, direct child process spawning for cluster/test workers may return `EPERM`.
- Single-process verifier runtime and A/B/C endpoints were validated.
- Cluster boot path compiles but cannot be fully load-tested here due spawn restrictions.

## Files Added
- `src/runtime/verifierApp.ts`
- `src/experimental/index_cluster.ts`
- `scripts/bench/run_abc_benchmark.mjs`

## Files Updated
- `src/experimental/index_verifier.ts`
- `src/policy_verifier/index.ts`
- `src/crypto/hash.ts`
- `package.json`
