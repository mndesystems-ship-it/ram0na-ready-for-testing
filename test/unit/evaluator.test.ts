import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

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
  action: "TRAIN",
  payload: {
    workload: { kind: "ML_TRAINING", name: "mnist-base", project_id: "p-001" },
    artifacts: {
      container_image: "ghcr.io/mnde-systems/pytorch:stable",
      dataset_hashes: ["sha256:abc"],
      cve_score_max: 0,
      is_attested: true,
      contains_secrets: false,
      is_deprecated_data: false
    },
    resources: { gpu: "A100", gpu_count: 1, region: "us-east-1", queue: "default", expected_gpu_utilization: 70 },
    limits: { max_runtime_minutes: 30, max_parallelism: 1, has_convergence_guards: true, batch_size: 32 },
    budget: { max_usd: 10, currency: "USD", cost_center: "research-01" }
  }
};

test("RAM0NA Evaluator: PASS on valid request", () => {
  const d = evaluate(compiledPolicy, baseRequest);
  assert.equal(d.allow, true);
  assert.equal(d.reason, "POLICY_ALLOW");
});

test("RAM0NA Evaluator: REFUSE on disallowed action", () => {
  const req = { ...baseRequest, action: "DELETE" };
  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "ACTION_NOT_ALLOWED");
});

test("RAM0NA Evaluator: REFUSE on critical CVE", () => {
  const req = {
    ...baseRequest,
    payload: {
      ...baseRequest.payload,
      artifacts: { ...baseRequest.payload.artifacts, cve_score_max: 9 }
    }
  };
  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "ARTIFACT_CRITICAL_CVE");
});

test("RAM0NA Evaluator: REFUSE on disallowed image prefix", () => {
  const req = {
    ...baseRequest,
    payload: {
      ...baseRequest.payload,
      artifacts: { ...baseRequest.payload.artifacts, container_image: "malicious.io/payload:latest" }
    }
  };
  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "ARTIFACT_UNAUTHORIZED_REGISTRY");
});

test("RAM0NA Evaluator: REFUSE on GPU count over budget", () => {
  const req = {
    ...baseRequest,
    payload: {
      ...baseRequest.payload,
      resources: { ...baseRequest.payload.resources, gpu_count: 16 }
    }
  };
  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "GPU_COUNT_EXCEEDS_POLICY");
});

test("RAM0NA Evaluator: REFUSE on USD cost over budget", () => {
  const req = {
    ...baseRequest,
    payload: {
      ...baseRequest.payload,
      budget: { ...baseRequest.payload.budget, max_usd: 1000 }
    }
  };
  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "BUDGET_EXCEEDED");
});

test("RAM0NA Evaluator: REFUSE on runtime over limit", () => {
  const req = {
    ...baseRequest,
    payload: {
      ...baseRequest.payload,
      limits: { ...baseRequest.payload.limits, max_runtime_minutes: 121 }
    }
  };
  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "RUNTIME_LIMIT_EXCEEDED");
});

test("RAM0NA Evaluator: REFUSE on disallowed region", () => {
  const req = {
    ...baseRequest,
    payload: {
      ...baseRequest.payload,
      resources: { ...baseRequest.payload.resources, region: "eu-west-1" }
    }
  };
  const d = evaluate(compiledPolicy, req);
  assert.equal(d.allow, false);
  assert.equal(d.reason, "REGION_NOT_ALLOWED");
});
