# Receipt Spec

Receipt fields
- `decision`, `reason`
- `request_hash`, `decision_hash`, `entry_hash`
- `policy_hash`, `canonicalization_version`
- `policy_key_ids_used`, `policy_signature_count`
- `total_cost_usd`, `allowed_cost_usd`, `prevented_cost_usd`
- `signed`

Integrity rules
- `request_hash` is `sha256` of stable canonical JSON for the submitted request.
- `decision_hash` binds request hash, decision, reason, policy identity, signature set, and pricing-derived cost totals.
- `entry_hash` binds request hash and decision hash.
- `signed.token.entry_hash` must exactly equal the receipt `entry_hash`.
- Verification must recompute request, decision, and entry hashes independently from the policy and request.

Independent verification
- Node: `dist/runtime/verifyReceipt.js`
- Standalone policy verifier: `dist/tools/verify_policy_standalone.js`

Launch rule
- A receipt is valid only if all hashes, policy metadata, cost totals, and signature material recompute identically.
