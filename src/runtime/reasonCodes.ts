export enum ReceiptReasonCode {
  ERR_API_VERSION_MISSING = "ERR_API_VERSION_MISSING",
  ERR_API_VERSION_INVALID = "ERR_API_VERSION_INVALID",
  ERR_CANONICALIZATION = "ERR_CANONICALIZATION",
  ERR_POLICY_CANONICALIZATION_FAILED = "ERR_POLICY_CANONICALIZATION_FAILED",
  ERR_REQUEST_SCHEMA_MISSING_FIELD = "ERR_REQUEST_SCHEMA_MISSING_FIELD",
  ERR_REQUEST_SCHEMA_UNKNOWN_FIELD = "ERR_REQUEST_SCHEMA_UNKNOWN_FIELD",
  ERR_REQUEST_SCHEMA_INVALID = "ERR_REQUEST_SCHEMA_INVALID",
  ERR_POLICY_VIOLATION = "ERR_POLICY_VIOLATION",
  ERR_POLICY_SIGNATURE_INVALID = "ERR_POLICY_SIGNATURE_INVALID",
  ERR_RUNTIME_NOT_READY = "ERR_RUNTIME_NOT_READY",
  ERR_SIGNER_UNAVAILABLE = "ERR_SIGNER_UNAVAILABLE",
  ERR_VERIFIER_EXECUTION_INVALID = "ERR_VERIFIER_EXECUTION_INVALID",
  ERR_INTERNAL = "ERR_INTERNAL",
  ERR_COST_MODEL_INVALID = "ERR_COST_MODEL_INVALID"
}

export type RuntimeDecisionReason = "POLICY_ALLOW" | ReceiptReasonCode;

export function normalizeRequestSchemaReason(keyword: string | undefined): ReceiptReasonCode {
  if (keyword === "additionalProperties") {
    return ReceiptReasonCode.ERR_REQUEST_SCHEMA_UNKNOWN_FIELD;
  }
  if (keyword === "required") {
    return ReceiptReasonCode.ERR_REQUEST_SCHEMA_MISSING_FIELD;
  }
  return ReceiptReasonCode.ERR_REQUEST_SCHEMA_INVALID;
}

export function normalizeRuntimeRejectReason(rawReason: string): ReceiptReasonCode {
  if (rawReason === ReceiptReasonCode.ERR_API_VERSION_MISSING) {
    return ReceiptReasonCode.ERR_API_VERSION_MISSING;
  }
  if (rawReason === ReceiptReasonCode.ERR_API_VERSION_INVALID) {
    return ReceiptReasonCode.ERR_API_VERSION_INVALID;
  }
  if (rawReason === ReceiptReasonCode.ERR_CANONICALIZATION) {
    return ReceiptReasonCode.ERR_CANONICALIZATION;
  }
  if (rawReason === ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED) {
    return ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED;
  }
  if (rawReason === ReceiptReasonCode.ERR_COST_MODEL_INVALID) {
    return ReceiptReasonCode.ERR_COST_MODEL_INVALID;
  }
  if (rawReason === ReceiptReasonCode.ERR_REQUEST_SCHEMA_MISSING_FIELD) {
    return ReceiptReasonCode.ERR_REQUEST_SCHEMA_MISSING_FIELD;
  }
  if (rawReason === ReceiptReasonCode.ERR_REQUEST_SCHEMA_UNKNOWN_FIELD) {
    return ReceiptReasonCode.ERR_REQUEST_SCHEMA_UNKNOWN_FIELD;
  }
  if (rawReason === ReceiptReasonCode.ERR_REQUEST_SCHEMA_INVALID) {
    return ReceiptReasonCode.ERR_REQUEST_SCHEMA_INVALID;
  }
  if (rawReason === "POLICY_SIGNATURE_INVALID" || rawReason === ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID) {
    return ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID;
  }
  if (rawReason === "VERIFIER_UNBOUNDED_CYCLE" || rawReason === "INVALID_COMPILED_DECISION") {
    return ReceiptReasonCode.ERR_VERIFIER_EXECUTION_INVALID;
  }
  if (rawReason === ReceiptReasonCode.ERR_RUNTIME_NOT_READY) {
    return ReceiptReasonCode.ERR_RUNTIME_NOT_READY;
  }
  if (rawReason === ReceiptReasonCode.ERR_SIGNER_UNAVAILABLE) {
    return ReceiptReasonCode.ERR_SIGNER_UNAVAILABLE;
  }
  return ReceiptReasonCode.ERR_POLICY_VIOLATION;
}

