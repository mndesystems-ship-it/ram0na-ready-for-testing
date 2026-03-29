# Audit Log Spec

Properties
- Append-only binary log written through the async audit queue.
- Decision path computes the outcome before audit flush completion.
- Flush is required on shutdown via `flushAuditQueueSync()`.

Each entry must bind
- `request_hash`
- `decision_hash`
- `entry_hash`
- `allow`
- `reason`
- `policy_version`
- `signed`
- optional `ssig` for refused structural signatures

Operational rules
- Audit write failure must not mutate the decision result.
- Audit health is surfaced separately from decision logic.
- Queue depth and health are exported through metrics and diagnostics.
