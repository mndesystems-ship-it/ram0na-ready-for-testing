import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

import { buildRuntimeState } from "../../dist/runtime/verifierApp.js";
import { computePolicyHash, computePublicKeyId, signPolicyCanonical } from "../../dist/crypto/policyCanonical.js";
import { verifyPolicyStandalone } from "../../dist/tools/verify_policy_standalone.js";

const basePolicy = JSON.parse(readFileSync("src/policy/policy.json", "utf8"));
const privateKeyPem = readFileSync("data/keys/ed25519-private.pem", "utf8");
const publicKeyPem = readFileSync("data/keys/ed25519-public.pem", "utf8");
const keyId = computePublicKeyId(publicKeyPem);

function signedPolicyArtifact(policy: any) {
  const artifact = JSON.parse(JSON.stringify(policy));
  artifact.canonicalization_version = "JCS-RFC8785-v1";
  artifact.allowed_key_ids = [keyId];
  artifact.required_signatures = artifact.required_signatures || 1;
  artifact.key_set_version = artifact.key_set_version || "keyset-v1";
  artifact.signatures = [];
  const signed = signPolicyCanonical(artifact, privateKeyPem, keyId);
  artifact.signatures = [{ key_id: keyId, algorithm: "ed25519", signature: signed.signature_b64 }];
  return artifact;
}

function writePolicy(dir: string, policy: any) {
  const policyPath = path.join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(policy, null, 2) + "\n", "utf8");
  return policyPath;
}

test("RAM0NA Policy Signature Adversarial: wrong key id fails closed", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-wrong-key-"));
  try {
    const policy = signedPolicyArtifact(basePolicy);
    policy.allowed_key_ids = ["sha256:deadbeef"];
    const policyPath = writePolicy(tempDir, policy);
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    try {
      assert.equal(state.activationCode, "POLICY_SIGNATURE_INVALID");
    } finally {
      await state.signerPool.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("RAM0NA Policy Signature Adversarial: threshold not met fails closed", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-threshold-"));
  try {
    const policy = signedPolicyArtifact(basePolicy);
    policy.required_signatures = 2;
    const policyPath = writePolicy(tempDir, policy);
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    try {
      assert.equal(state.activationCode, "POLICY_SIGNATURE_INVALID");
    } finally {
      await state.signerPool.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("RAM0NA Policy Signature Adversarial: JSON key ordering does not change policy hash", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-order-"));
  try {
    const policy = signedPolicyArtifact(basePolicy);
    const reordered = {
      signatures: policy.signatures,
      key_set_version: policy.key_set_version,
      allowed_key_ids: policy.allowed_key_ids,
      required_signatures: policy.required_signatures,
      canonicalization_version: policy.canonicalization_version,
      verifier: policy.verifier,
      rules: policy.rules,
      issued_at: policy.issued_at,
      version: policy.version,
      ram0na: policy.ram0na
    };
    const policyPath = writePolicy(tempDir, reordered);
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    try {
      assert.equal(state.activationCode, "VERIFICATION_PASS");
      assert.equal(state.verifiedPolicyMeta.policyHash, computePolicyHash(policy));
    } finally {
      await state.signerPool.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("RAM0NA Policy Signature Adversarial: extra fields fail closed", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-extra-"));
  try {
    const policy = signedPolicyArtifact(basePolicy);
    policy.unexpected = true;
    const policyPath = writePolicy(tempDir, policy);
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    try {
      assert.equal(state.activationCode, "POLICY_SIGNATURE_INVALID");
    } finally {
      await state.signerPool.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("RAM0NA Policy Signature Adversarial: duplicate keys fail closed", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-dup-"));
  try {
    const policy = signedPolicyArtifact(basePolicy);
    const raw = JSON.stringify(policy, null, 2);
    const tampered = raw.replace('"version": "1.1",', '"version": "1.1",\n  "version": "1.1",');
    const policyPath = path.join(tempDir, "policy.json");
    writeFileSync(policyPath, tampered, "utf8");
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    try {
      assert.equal(state.activationCode, "POLICY_SIGNATURE_INVALID");
    } finally {
      await state.signerPool.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("RAM0NA Policy Signature Adversarial: standalone verifier matches main verifier", async () => {
  const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-policy-standalone-"));
  try {
    const policy = signedPolicyArtifact(basePolicy);
    const policyPath = writePolicy(tempDir, policy);
    const state = buildRuntimeState(policyPath, "baseline_compiled");
    try {
      const standalone = verifyPolicyStandalone(policyPath);
      assert.equal(state.activationCode, "VERIFICATION_PASS");
      assert.equal(standalone.ok, true);
      if (standalone.ok) {
        assert.equal(standalone.policy_hash, state.verifiedPolicyMeta.policyHash);
      }
    } finally {
      await state.signerPool.close();
    }
  } finally {
    rmSync(tempDir, { recursive: true, force: true });
  }
});
