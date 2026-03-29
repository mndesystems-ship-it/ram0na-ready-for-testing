# RAM0NA Policy Verifier Experiment

## Scope
This experiment keeps the production runtime in `src/index.ts` unchanged and adds a separate verifier-enabled runtime in `src/experimental/index_verifier.ts` backed by `src/runtime/verifierApp.ts`.

## Module
- Module: `src/policy_verifier/index.ts`
- Internal representation: deterministic rule graph (`PolicyVerifierIr`)
- Compiled representation: prebuilt instruction sequence with precomputed code maps for action, GPU, and region lookups

## Verification Stages
1. Policy ingestion
- Load the existing RAM0NA policy bundle JSON.
- Validate policy shape before any activation.
- Convert the bundle into `PolicyVerifierIr`; the verifier only operates on this internal graph.

2. Static verification
- Structural validity: graph must be acyclic. Any unbounded cycle is rejected as `UNBOUNDED_CYCLE:*`.
- Field safety: every request attribute referenced by the graph must exist in the RAM0NA request schema.
- Type safety: every comparison target must match the declared schema type.
- Decision coverage: every branch must terminate in explicit `allow` or `refuse`.
- Complexity bound: `ruleCount + (branchDepth * 3) + (lookupOps * 2)` must stay under `POLICY_VERIFIER_MAX_COMPLEXITY` or the supplied threshold.

3. Policy compilation
- Verified policies compile into a deterministic instruction array.
- Runtime parsing of policy logic is avoided on the hot path.

4. Execution integration
- Experimental path: request -> compiled policy -> deterministic evaluation -> allow/refuse.
- No production evaluator changes are required.

5. Fail-closed behavior
- Missing policy bundle, corrupted JSON, missing signature, invalid signature, verification failure, and compilation failure all leave the experimental runtime online in fail-closed mode.
- In fail-closed mode every decision request is refused with the verifier failure reason.

## Diagnostics
Verifier reports expose:
- `ruleCount`
- `branchDepth`
- `lookupOps`
- `complexityScore`
- `complexityThreshold`
- `pass`
- `reason`

Runtime endpoints:
- `GET /verifierz`
- `GET /readyz`
- `GET /diag/perf`

## Example Policies
- Pass: `src/policy_verifier/examples/policy_pass.json`
- Fail: `src/policy_verifier/examples/policy_fail_type.json`

## Validation
Unit coverage:
- `test/unit/policy_verifier.test.ts`

Existing suites to preserve:
- determinism tests in `test/replay`
- fail-closed tests in `test/integrity`
- integration tests in `test/integration`

## Benchmark Harness
Run the baseline vs verifier comparison with the requested profiles:
- allow burst: 80 concurrency, 60 seconds
- refuse burst: 80 concurrency, 60 seconds
- allow soak: 40 concurrency, 120 seconds

Command:
```powershell
npm run bench:verifier
```

Artifacts:
- `reports/ram0na-policy-verifier-bench-2026-03-10/summary.json`
- `reports/ram0na-policy-verifier-bench-2026-03-10/comparison.md`
