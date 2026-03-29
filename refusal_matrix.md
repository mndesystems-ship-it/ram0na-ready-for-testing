# Refusal Matrix

Contract refusals
- `ERR_API_VERSION_MISSING`: request omitted `x-ram0na-api-version`
- `ERR_API_VERSION_INVALID`: request provided a non-`v1` API version
- `ERR_REQUEST_SCHEMA_MISSING_FIELD`: JSON schema required-property violation
- `ERR_REQUEST_SCHEMA_UNKNOWN_FIELD`: JSON schema additional-properties violation
- `ERR_REQUEST_SCHEMA_INVALID`: all other schema keyword failures such as type, enum, pattern, minimum, or format
- `ERR_CANONICALIZATION`: request could not be canonically hashed

Policy and runtime refusals
- `ERR_POLICY_SIGNATURE_INVALID`: runtime not ready because the signed policy bundle failed verification
- `ERR_RUNTIME_NOT_READY`: runtime failed closed for a non-signature activation or readiness reason
- `ERR_COST_MODEL_INVALID`: cost model or resource pricing could not be evaluated deterministically
- `ERR_SIGNER_UNAVAILABLE`: receipt signer failed after decision computation
- `ERR_VERIFIER_EXECUTION_INVALID`: compiled verifier hit an invalid execution state
- `ERR_POLICY_VIOLATION`: compiled policy refused the request with a specific policy reason code

Coverage status
- No schema fallthrough remains to `ERR_INTERNAL`.
- Remaining launch gap: policy-rule reasons are deterministic but not yet exhaustively enumerated into a generated matrix artifact.
