import { computeCost, readPricingSnapshot, zeroCostBreakdown, zeroPricingSnapshot } from "../decision/costMeter.js";
import { computePolicyHash, POLICY_CANONICALIZATION_VERSION } from "../crypto/policyCanonical.js";
import { computeDecisionHash, computeEntryHash, sha256HexStableJson } from "../crypto/hash.js";
import { SignedToken, verifySignedToken } from "../crypto/sign.js";
import { buildIr } from "../policy/compiler/buildIr.js";
import { compileIr } from "../policy/compiler/compileIr.js";
import { parsePolicy } from "../policy/compiler/parsePolicy.js";
import { evaluateCompiled } from "../policy/runtime/evaluateCompiled.js";
import { Ram0naRequest } from "../policy/runtime/types.js";
import { ReceiptReasonCode, normalizeRuntimeRejectReason } from "./reasonCodes.js";
import { validateRam0naRequest } from "../validate/validateRequest.js";

export type ReceiptToVerify = {
  decision: "ALLOW" | "REJECT";
  reason: string;
  request_hash: string;
  decision_hash: string;
  entry_hash: string;
  policy_hash: string;
  canonicalization_version: string;
  policy_key_ids_used: string[];
  policy_signature_count: number;
  total_cost_usd: number;
  allowed_cost_usd: number;
  prevented_cost_usd: number;
  signed: SignedToken;
};

export function verifyReceipt(input: unknown, policy: unknown, receipt: ReceiptToVerify): boolean {
  if (!receipt || typeof receipt !== "object") return false;
  if (!Array.isArray(receipt.policy_key_ids_used)) return false;
  if (typeof receipt.policy_hash !== "string") return false;
  if (typeof receipt.canonicalization_version !== "string") return false;
  if (!Number.isInteger(receipt.policy_signature_count) || receipt.policy_signature_count < 1) return false;

  const requestHash = `sha256:${sha256HexStableJson(input)}`;
  if (requestHash !== receipt.request_hash) {
    return false;
  }

  const parsed = parsePolicy(policy);
  if (!parsed.ok) {
    return false;
  }

  const ir = buildIr(parsed.artifact);
  if (!ir.ok) {
    return false;
  }

  const compiled = compileIr({ artifact: parsed.artifact, ir: ir.ir });
  if (!compiled.ok) {
    return false;
  }

  let decision: "ALLOW" | "REJECT" = "REJECT";
  let reason = ReceiptReasonCode.ERR_INTERNAL as string;
  let cost = zeroCostBreakdown();
  let pricing = zeroPricingSnapshot();
  const validation = validateRam0naRequest(input);

  if (!validation.ok) {
    reason = validation.code;
  } else {
    const request = input as Ram0naRequest;
    try {
      pricing = readPricingSnapshot(request.payload.resources, parsed.artifact.rules.cost_model);
      cost = computeCost(request.payload.resources, request.payload.limits, parsed.artifact.rules.cost_model);
      const evaluated = evaluateCompiled(compiled.compiled, request);
      decision = evaluated.allow ? "ALLOW" : "REJECT";
      reason = evaluated.allow ? "POLICY_ALLOW" : normalizeRuntimeRejectReason(evaluated.reason);
    } catch {
      decision = "REJECT";
      reason = ReceiptReasonCode.ERR_COST_MODEL_INVALID;
      try {
        pricing = readPricingSnapshot((input as Ram0naRequest).payload?.resources as any, parsed.artifact.rules.cost_model);
      } catch {
        pricing = zeroPricingSnapshot();
      }
      cost = zeroCostBreakdown();
    }
  }

  const allowedCostUsd = decision === "ALLOW" ? cost.total_cost_usd : 0;
  const preventedCostUsd = decision === "REJECT" ? cost.total_cost_usd : 0;
  const policyHash = computePolicyHash(parsed.artifact);
  const canonicalizationVersion = parsed.artifact.canonicalization_version || POLICY_CANONICALIZATION_VERSION;
  const policyKeyIdsUsed = [...new Set(parsed.artifact.signatures.map((entry) => entry.key_id))].sort();
  const policySignatureCount = policyKeyIdsUsed.length;
  if (policySignatureCount < 1) return false;
  if (policySignatureCount > parsed.artifact.allowed_key_ids.length) return false;

  const decisionHash = computeDecisionHash({
    request_hash: requestHash,
    decision,
    reason,
    policy_version: parsed.artifact.version,
    policy_hash: policyHash,
    canonicalization_version: canonicalizationVersion,
    policy_key_ids_used: policyKeyIdsUsed,
    policy_signature_count: policySignatureCount,
    usd_per_gpu_hour: pricing.usd_per_gpu_hour,
    usd_per_cpu_hour: pricing.usd_per_cpu_hour,
    usd_per_gb_ram_hour: pricing.usd_per_gb_ram_hour,
    total_cost_usd: cost.total_cost_usd,
    allowed_cost_usd: allowedCostUsd,
    prevented_cost_usd: preventedCostUsd
  });
  const entryHash = computeEntryHash({ request_hash: requestHash, decision_hash: decisionHash });

  if (receipt.decision !== decision) return false;
  if (receipt.reason !== reason) return false;
  if (receipt.policy_hash !== policyHash) return false;
  if (receipt.canonicalization_version !== canonicalizationVersion) return false;
  if (JSON.stringify([...receipt.policy_key_ids_used].sort()) !== JSON.stringify(policyKeyIdsUsed)) return false;
  if (receipt.policy_signature_count !== policySignatureCount) return false;
  if (receipt.total_cost_usd !== cost.total_cost_usd) return false;
  if (receipt.allowed_cost_usd !== allowedCostUsd) return false;
  if (receipt.prevented_cost_usd !== preventedCostUsd) return false;
  if (receipt.decision_hash !== decisionHash) return false;
  if (receipt.entry_hash !== entryHash) return false;
  if (!receipt.signed) return false;
  if (receipt.signed.token.entry_hash !== entryHash) return false;

  return verifySignedToken(receipt.signed);
}
