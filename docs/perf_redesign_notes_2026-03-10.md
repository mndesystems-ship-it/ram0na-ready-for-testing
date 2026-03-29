# RAM0NA Hot Path Redesign Notes

## Signer Queue Design
- Module: `src/crypto/signerPool.ts`
- Worker script: `src/crypto/signerWorker.ts`
- Worker count default: `min(floor(cpu/2), 4)`, minimum 1.
- Hard queue limit: `RAM0NA_SIGNER_QUEUE_MAX` (default 20000).
- Behavior on queue full or unhealthy workers: fail closed (`SIGNER_QUEUE_FULL` or `SIGNER_UNAVAILABLE`).

## Audit Queue Design
- Module: `src/audit/appendOnlyLog.ts`
- In-memory queue with fixed capacity: `RAM0NA_AUDIT_QUEUE_MAX` (default 50000).
- Batch drain size: `RAM0NA_AUDIT_BATCH_SIZE` (default 256).
- Non-blocking append path in request thread.
- Writer health state tracked.
- Fail-closed behavior on queue full / unhealthy writer:
  - `AUDIT_QUEUE_FULL`
  - `AUDIT_WRITER_UNHEALTHY`

## Request Path Behavior
- Endpoint: `POST /v1/decide_full`
- Main thread work:
  1. Parse + validate
  2. Policy decision
  3. Build decision core (`request_hash`, allow/refuse, reason, policy_version, `decision_id`)
  4. Submit sign job to signer pool
  5. Enqueue audit
  6. Return response
- If signer/audit backpressure is hit: explicit fail-closed refusal (HTTP 503).

## Failure Modes
- Signer queue saturation: refuses request with `SIGNER_QUEUE_FULL`.
- Signer worker failure: refuses request with `SIGNER_UNAVAILABLE`.
- Audit queue saturation: refuses request with `AUDIT_QUEUE_FULL`.
- Audit writer error: refuses request with `AUDIT_WRITER_UNHEALTHY`.

## Determinism Notes
- Policy outcome remains deterministic for identical inputs in normal conditions.
- Hash canonicalization uses fixed schema fast path with stable fallback.
- Overload behavior is deterministic for infrastructure state and always fail-closed.
