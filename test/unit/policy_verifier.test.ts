import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { buildPolicyIr, evaluateCompiledPolicy, verifyAndCompilePolicyBundle } from "../../dist/policy_verifier/index.js";

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const REQUEST_SCHEMA = path.join(ROOT, "src/schemas/ram0na-request.schema.json");
const POLICY_PATH = path.join(ROOT, "src/policy/policy.json");
const REFUSE_REQUEST_PATH = path.join(ROOT, "src/tools/demo_requests/refuse_gpu.json");

const allowedRequest: any = {
  ram0na: "ram0na-request",
  id: "req-allow-001",
  submitted_at: "2026-03-10T15:00:00Z",
  submitter: { principal: "engineer-alpha" },
  action: "TRAIN",
  payload: {
    workload: {
      kind: "ML_TRAINING",
      name: "mnist-base",
      project_id: "project-01"
    },
    artifacts: {
      container_image: "ghcr.io/mnde-systems/pytorch:stable",
      code_hash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      dataset_hashes: ["sha256:fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"],
      cve_score_max: 0,
      is_attested: true,
      contains_secrets: false,
      is_deprecated_data: false
    },
    resources: {
      cpu_cores: 4,
      ram_gb: 16,
      gpu: "A100",
      gpu_count: 1,
      region: "us-east-1"
    },
    limits: {
      max_runtime_minutes: 30,
      max_parallelism: 1,
      max_retries: 0,
      has_convergence_guards: true,
      batch_size: 32
    },
    budget: {
      max_usd: 5,
      currency: "USD",
      cost_center: "research-01"
    }
  }
};

function makeExperimentalPolicy(overrides = {}) {
  const base = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
  return {
    ...base,
    verifier: {
      mode: "compiled_graph_v1",
      entrypoint: "budget_guard",
      complexity_threshold: 500,
      graph: {
        nodes: [
          {
            id: "budget_guard",
            condition: {
              kind: "compare",
              left: { source: "request", path: "payload.budget.max_usd" },
              op: "lte",
              right: { kind: "field", field: { source: "policy", path: "rules.budgets.max_usd_per_request" } }
            },
            on_true: { kind: "node", node: "registry_guard" },
            on_false: { kind: "decision", allow: false, reason: "BUDGET_EXCEEDED" }
          },
          {
            id: "registry_guard",
            condition: {
              kind: "starts_with_any",
              field: { source: "request", path: "payload.artifacts.container_image" },
              policyPath: "rules.allow.images_prefix"
            },
            on_true: { kind: "decision", allow: true, reason: "POLICY_ALLOW" },
            on_false: { kind: "decision", allow: false, reason: "ARTIFACT_UNAUTHORIZED_REGISTRY" }
          }
        ]
      }
    },
    ...overrides
  };
}

function withTempPolicy(policyObject: any, run: (policyPath: string) => void) {
  const dir = mkdtempSync(path.join(tmpdir(), "ram0na-policy-verifier-"));
  const policyPath = path.join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(policyObject, null, 2), "utf8");
  try {
    return run(policyPath);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("policy verifier builds an internal IR from the policy bundle", () => {
  const policy = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
  const ir = buildPolicyIr(policy);

  assert.equal(ir.policyVersion, "1.1");
  assert.equal(ir.entrypoint, "currency_not_usd");
  assert.ok(ir.nodes.length >= 20);
  assert.equal(ir.nodes[0]?.loopBound, 1);
});

test("policy verifier compiles and preserves allow/refuse outcomes for derived policies", () => {
  const result = verifyAndCompilePolicyBundle({
    policyPath: POLICY_PATH,
    requestSchemaPath: REQUEST_SCHEMA
  });

  assert.equal(result.ok, true);
  if (!result.ok) return;

  const refuseReq = JSON.parse(readFileSync(REFUSE_REQUEST_PATH, "utf8"));

  assert.deepEqual(evaluateCompiledPolicy(result.compiled, allowedRequest), {
    allow: true,
    reason: "POLICY_ALLOW"
  });
  assert.deepEqual(evaluateCompiledPolicy(result.compiled, refuseReq), {
    allow: false,
    reason: "ECON_MISSING_CONVERGENCE_GUARDS"
  });
  assert.equal(result.report.pass, true);
  assert.ok(result.report.complexityScore > 0);
});

test("experimental verifier compiles graph policies and evaluates deterministically", () => {
  withTempPolicy(makeExperimentalPolicy(), (policyPath) => {
    const result = verifyAndCompilePolicyBundle({
      policyPath,
      requestSchemaPath: REQUEST_SCHEMA
    });

    assert.equal(result.ok, true);
    if (!result.ok) return;

    const deniedImage = structuredClone(allowedRequest);
    deniedImage.payload.artifacts.container_image = "docker.io/library/pytorch:latest";

    assert.deepEqual(evaluateCompiledPolicy(result.compiled, allowedRequest), {
      allow: true,
      reason: "POLICY_ALLOW"
    });
    assert.deepEqual(evaluateCompiledPolicy(result.compiled, deniedImage), {
      allow: false,
      reason: "ARTIFACT_UNAUTHORIZED_REGISTRY"
    });
  });
});

test("policy verifier rejects missing verifier contract", () => {
  const policy = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
  delete policy.verifier;

  withTempPolicy(policy, (policyPath) => {
    const result = verifyAndCompilePolicyBundle({ policyPath, requestSchemaPath: REQUEST_SCHEMA });
    assert.equal(result.ok, false);
    assert.equal(result.report.reason, "VERIFIER_SECTION_MISSING");
  });
});

test("experimental verifier rejects unknown request attributes", () => {
  const policy = makeExperimentalPolicy();
  policy.verifier.graph.nodes[0].condition.left.path = "payload.budget.ghost_field";

  withTempPolicy(policy, (policyPath) => {
    const result = verifyAndCompilePolicyBundle({
      policyPath,
      requestSchemaPath: REQUEST_SCHEMA
    });

    assert.equal(result.ok, false);
    assert.equal(result.report.reason, "VERIFIER_GRAPH_INVALID");
  });
});

test("experimental verifier rejects type mismatches", () => {
  const policy = makeExperimentalPolicy();
  policy.verifier.graph.nodes[0].condition.right = { kind: "literal", value: "50" };

  withTempPolicy(policy, (policyPath) => {
    const result = verifyAndCompilePolicyBundle({
      policyPath,
      requestSchemaPath: REQUEST_SCHEMA
    });

    assert.equal(result.ok, false);
    assert.equal(result.report.reason, "VERIFIER_GRAPH_INVALID");
  });
});

test("experimental verifier rejects unbounded cycles", () => {
  const policy = makeExperimentalPolicy({
    verifier: {
      mode: "compiled_graph_v1",
      entrypoint: "loop_a",
      complexity_threshold: 500,
      graph: {
        nodes: [
          {
            id: "loop_a",
            condition: { kind: "truthy", field: { source: "request", path: "payload.workload.project_id" } },
            on_true: { kind: "node", node: "loop_b" },
            on_false: { kind: "decision", allow: false, reason: "NO_PROJECT" },
            loop_bound: 0
          },
          {
            id: "loop_b",
            condition: { kind: "truthy", field: { source: "request", path: "payload.workload.project_id" } },
            on_true: { kind: "node", node: "loop_a" },
            on_false: { kind: "decision", allow: true, reason: "POLICY_ALLOW" },
            loop_bound: 0
          }
        ]
      }
    }
  });

  withTempPolicy(policy, (policyPath) => {
    const result = verifyAndCompilePolicyBundle({
      policyPath,
      requestSchemaPath: REQUEST_SCHEMA
    });

    assert.equal(result.ok, false);
    assert.equal(result.report.reason, "VERIFIER_UNBOUNDED_CYCLE");
  });
});

test("policy verifier rejects bundles that exceed the complexity threshold", () => {
  const policy = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
  policy.verifier.complexity_threshold = 10;

  withTempPolicy(policy, (policyPath) => {
    const result = verifyAndCompilePolicyBundle({
      policyPath,
      requestSchemaPath: REQUEST_SCHEMA
    });

    assert.equal(result.ok, false);
    assert.equal(result.report.reason, "VERIFIER_COMPLEXITY_EXCEEDED");
  });
});

test("policy verifier rejects corrupted bundles fail-closed", () => {
  const dir = mkdtempSync(path.join(tmpdir(), "ram0na-policy-verifier-"));
  const badPolicyPath = path.join(dir, "policy.json");
  writeFileSync(badPolicyPath, "{not-json", "utf8");

  try {
    const result = verifyAndCompilePolicyBundle({
      policyPath: badPolicyPath,
      requestSchemaPath: REQUEST_SCHEMA
    });

    assert.equal(result.ok, false);
    assert.equal(result.report.reason, "POLICY_BUNDLE_CORRUPTED");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
