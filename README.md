RAM0NA blocks execution until a signed policy bundle proves the request is safe. Every decision produces a deterministic receipt that can be verified outside the system, including the request hash, policy hash, decision hash, and prevented cost.

What it does
- Validates a frozen request contract.
- Fails closed if policy activation, signing, or readiness is degraded.
- Computes reproducible cost totals and prevented spend per rejected request.

What it refuses
- Requests with unknown or missing fields.
- Requests under invalid API versions.
- Requests that violate signed policy rules or exceed cost constraints.

How it proves it
- Canonical hashes.
- Signed receipts.
- Standalone verification paths.
