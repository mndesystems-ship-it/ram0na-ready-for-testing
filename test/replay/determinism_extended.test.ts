import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { sha256HexStableJson } from "../../dist/crypto/hash.js";
import { buildIr } from "../../dist/policy/compiler/buildIr.js";
import { compileIr } from "../../dist/policy/compiler/compileIr.js";
import { parsePolicy } from "../../dist/policy/compiler/parsePolicy.js";
import { evaluate } from "../../dist/decision/evaluator.js";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const POLICY_PATH = path.join(ROOT, "src/policy/policy.json");

function compilePolicy() {
  const artifact = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
  const parsed = parsePolicy(artifact);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) {
    throw new Error(parsed.code);
  }
  const irResult = buildIr(parsed.artifact);
  assert.equal(irResult.ok, true);
  if (!irResult.ok) {
    throw new Error(irResult.code);
  }
  const compiled = compileIr({ artifact: parsed.artifact, ir: irResult.ir });
  assert.equal(compiled.ok, true);
  if (!compiled.ok) {
    throw new Error(compiled.code);
  }
  return compiled.compiled;
}

const compiledPolicy = compilePolicy();
const baseRequest: any = {
  ram0na: "ram0na-request",
  id: "det-001",
  submitted_at: "2026-03-12T00:00:00Z",
  submitter: { principal: "tester" },
  action: "TRAIN",
  payload: {
    workload: { kind: "ML_TRAINING", name: "mnist-base", project_id: "proj-1" },
    artifacts: {
      container_image: "ghcr.io/mnde-systems/model:v1",
      dataset_hashes: ["sha256:abc"],
      cve_score_max: 0,
      is_attested: true,
      contains_secrets: false,
      is_deprecated_data: false
    },
    resources: { gpu: "H100", gpu_count: 1, region: "us-east-1" },
    limits: { max_runtime_minutes: 30, max_parallelism: 1, has_convergence_guards: true, batch_size: 32 },
    budget: { max_usd: 10, currency: "USD", cost_center: "test" }
  }
};

test("RAM0NA Determinism: Whitespace Invariance", () => {
  const hash1 = sha256HexStableJson(baseRequest);
  const withWhitespace = JSON.stringify(baseRequest, null, 4);
  const hash2 = sha256HexStableJson(JSON.parse(withWhitespace));
  assert.equal(hash1, hash2, "Hashing must be invariant to input whitespace");
});

test("RAM0NA Boundary: Currency Refusal", () => {
  const req = JSON.parse(JSON.stringify(baseRequest));
  req.payload.budget.currency = "EUR";

  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "CURRENCY_NOT_ALLOWED");
});

test("RAM0NA Boundary: Semantic Change Detection", () => {
  const hash1 = sha256HexStableJson(baseRequest);

  const req = JSON.parse(JSON.stringify(baseRequest));
  req.payload.budget.max_usd = 10.01;

  const hash2 = sha256HexStableJson(req);
  assert.notEqual(hash1, hash2, "Digest must change on semantic value updates");
});
