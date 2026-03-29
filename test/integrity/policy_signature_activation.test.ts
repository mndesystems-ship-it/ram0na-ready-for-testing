import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { buildRuntimeState, createVerifierApp } from "../../dist/runtime/verifierApp.js";
import { computePolicyHash, signPolicyCanonical, verifyPolicyCanonical } from "../../dist/crypto/policyCanonical.js";

const VERSION_HEADERS = { "x-ram0na-api-version": "v1" };

const policy = JSON.parse(readFileSync("src/policy/policy.json", "utf8"));
const privateKeyPem = readFileSync("data/keys/ed25519-private.pem", "utf8");
const publicKeyPem = readFileSync("data/keys/ed25519-public.pem", "utf8");
const request = {
  ram0na: "ram0na-request",
  id: "activation-test-001",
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

function writeSignedPolicy(dir: string, artifact: unknown, signatureB64: string) {
  const policyPath = path.join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(artifact, null, 2), "utf8");
  writeFileSync(`${policyPath}.sig`, signatureB64 + "\n", "utf8");
  return policyPath;
}

test("RAM0NA Policy Signature: valid signed artifact activates and matches policy hash", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-ok-"));
  try {
    const signed = signPolicyCanonical(policy, privateKeyPem);
    const policyPath = writeSignedPolicy(tempDir, policy, signed.signature_b64);
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    const app = createVerifierApp(state);
    await app.ready();

    assert.equal(state.activationCode, "VERIFICATION_PASS");
    assert.equal(state.verifiedPolicyMeta.policyHash, computePolicyHash(policy));
    assert.equal(verifyPolicyCanonical(policy, signed.signature_b64, publicKeyPem), true);

    const response = JSON.parse((await app.inject({ method: "POST", url: "/v1/decide", headers: VERSION_HEADERS, payload: request })).body);
    assert.notEqual(response.reason, "ERR_POLICY_SIGNATURE_INVALID");

    await app.close();
    await state.signerPool.close();
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("RAM0NA Policy Signature: tampered policy fails activation with ERR_POLICY_SIGNATURE_INVALID", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-bad-"));
  try {
    const signed = signPolicyCanonical(policy, privateKeyPem);
    const tampered = JSON.parse(JSON.stringify(policy));
    tampered.version = "1.2";
    const policyPath = writeSignedPolicy(tempDir, tampered, signed.signature_b64);
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    const app = createVerifierApp(state);
    await app.ready();

    assert.equal(state.activationCode, "POLICY_SIGNATURE_INVALID");

    const response = JSON.parse((await app.inject({ method: "POST", url: "/v1/decide", headers: VERSION_HEADERS, payload: request })).body);
    assert.equal(response.reason, "ERR_POLICY_SIGNATURE_INVALID");

    await app.close();
    await state.signerPool.close();
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});




