import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { computeCost } from "../../dist/decision/costMeter.js";
import { computeDecisionHash, computeEntryHash, sha256HexStableJson } from "../../dist/crypto/hash.js";
import { computePolicyHash, POLICY_CANONICALIZATION_VERSION } from "../../dist/crypto/policyCanonical.js";
import { signDecision } from "../../dist/crypto/sign.js";
import { verifyReceipt } from "../../dist/runtime/verifyReceipt.js";

const policy = JSON.parse(readFileSync("src/policy/policy.json", "utf8"));
const request = {
  ram0na: "ram0na-request",
  id: "verify-receipt-001",
  submitted_at: "2026-03-24T12:00:00Z",
  submitter: { principal: "engineer-alpha" },
  action: "TRAIN",
  payload: {
    workload: { kind: "ML_TRAINING", name: "mnist-base", project_id: "p-001" },
    artifacts: {
      container_image: "ghcr.io/mnde-systems/pytorch:stable",
      code_hash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      dataset_hashes: ["sha256:abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"],
      cve_score_max: 0,
      is_attested: true,
      contains_secrets: false,
      is_deprecated_data: false
    },
    resources: { cpu_cores: 4, ram_gb: 16, gpu: "A100", gpu_count: 1, region: "us-east-1", expected_gpu_utilization: 70 },
    limits: { max_runtime_minutes: 30, max_parallelism: 1, max_retries: 0, has_convergence_guards: true, batch_size: 32 },
    budget: { max_usd: 10, currency: "USD", cost_center: "research-01" }
  }
};

test("RAM0NA Receipt Verification: verifyReceipt accepts a matching deterministic receipt", () => {
  const cost = computeCost(request.payload.resources, request.payload.limits, policy.rules.cost_model);
  const request_hash = `sha256:${sha256HexStableJson(request)}`;
  const policy_hash = computePolicyHash(policy);
  const policy_key_ids_used = [...policy.signatures.map((entry: { key_id: string }) => entry.key_id)].sort();
  const policy_signature_count = policy.signatures.length;
  const decision_hash = computeDecisionHash({
    request_hash,
    decision: "ALLOW",
    reason: "POLICY_ALLOW",
    policy_version: policy.version,
    policy_hash,
    canonicalization_version: policy.canonicalization_version || POLICY_CANONICALIZATION_VERSION,
    policy_key_ids_used,
    policy_signature_count,
    usd_per_gpu_hour: cost.usd_per_gpu_hour,
    usd_per_cpu_hour: cost.usd_per_cpu_hour,
    usd_per_gb_ram_hour: cost.usd_per_gb_ram_hour,
    total_cost_usd: cost.total_cost_usd,
    allowed_cost_usd: cost.total_cost_usd,
    prevented_cost_usd: 0
  });
  const entry_hash = computeEntryHash({ request_hash, decision_hash });
  const signed = signDecision({ entry_hash });

  assert.equal(verifyReceipt(request, policy, {
    decision: "ALLOW",
    reason: "POLICY_ALLOW",
    request_hash,
    decision_hash,
    entry_hash,
    total_cost_usd: cost.total_cost_usd,
    allowed_cost_usd: cost.total_cost_usd,
    prevented_cost_usd: 0,
    policy_hash,
    signed
  }), true);
});
