# Policy Verifier Experiment

## Scope

This is an experimental RAM0NA execution path that adds a static policy verifier before policy activation. It is isolated from the production runtime and is served through `src/experimental/index_verifier.ts` and `src/runtime/verifierApp.ts`.

## Activation Model

1. Load the signed policy bundle.
2. Verify signature and canonical bundle integrity.
3. Convert the policy bundle into an internal verifier representation.
4. Run static verification before activation.
5. Compile the verified representation into a no-runtime-parse evaluation form.
6. If any activation step fails, the verifier runtime stays online in fail-closed mode and refuses all requests.

## Ingestion Modes

### Derived Mode

If the policy bundle contains no `verifier` section, the experimental runtime derives a rule graph from the current RAM0NA policy semantics.

### Graph Mode

If the policy bundle contains a `verifier` section, the verifier consumes that graph exclusively.

Supported graph condition forms:

- `compare`
- `set_contains`
- `starts_with_any`
- `array_length_compare`
- `truthy`
- `all`
- `any`

## Static Verification Rules

The verifier rejects activation when any of the following fail:

- Structural validity: unknown graph targets or unbounded cycles.
- Field safety: request fields not declared in `src/schemas/ram0na-request.schema.json`.
- Policy field safety: graph references to missing policy fields.
- Type safety: incompatible comparisons such as string vs integer.
- Decision coverage: reachable paths without explicit allow or refuse outcomes.
- Evaluation complexity: graph complexity above `POLICY_VERIFIER_MAX_COMPLEXITY`.

## Complexity Model

The current experimental complexity score is:

`rule_count + (branch_depth * 3) + (lookup_ops * 2) + (loop_penalty * 5)`

Where `loop_penalty` is the sum of explicit bounded-loop expansions beyond a single visit.

## Runtime Behavior

- Requests are evaluated only against the compiled verifier representation.
- No policy parsing occurs during request evaluation.
- If activation failed, decisions refuse with the verifier failure reason.
- `/verifierz` exposes verifier activity and the latest verification report.
- `/readyz` exposes fail-closed readiness state when the verifier could not activate.

## Example Policies

- Passing graph policy: `src/policy_verifier/examples/policy_graph_pass.json`
- Failing type policy: `src/policy_verifier/examples/policy_graph_fail_type.json`
- Failing cycle policy: `src/policy_verifier/examples/policy_graph_fail_cycle.json`

## Benchmark

Use:

```powershell
node scripts/bench/run_policy_verifier_benchmark.mjs
```

Default profiles:

- `allow_burst`: 80 concurrency, 60 seconds
- `refuse_burst`: 80 concurrency, 60 seconds
- `allow_soak`: 40 concurrency, 120 seconds

The script compares baseline `dist/index.js` against verifier-enabled `dist/experimental/index_verifier.js` and records throughput plus p50, p95, and p99 latency.
