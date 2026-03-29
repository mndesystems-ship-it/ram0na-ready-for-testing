import { test } from "node:test";
import assert from "node:assert/strict";
import { buildRuntimeState, createVerifierApp } from "../../dist/runtime/verifierApp.js";

const VERSION_HEADERS = { "x-ram0na-api-version": "v1" };

const baseRequest = {
  ram0na: "ram0na-request",
  id: "cost-test-001",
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
    resources: {
      cpu_cores: 4,
      ram_gb: 16,
      gpu: "A100",
      gpu_count: 1,
      region: "us-east-1",
      expected_gpu_utilization: 70
    },
    limits: {
      max_runtime_minutes: 30,
      max_parallelism: 1,
      max_retries: 0,
      has_convergence_guards: true,
      batch_size: 32
    },
    budget: { max_usd: 10, currency: "USD", cost_center: "research-01" }
  }
};

test("RAM0NA Receipt: request hash dedupe and canonical key order invariance", async () => {
  const state = buildRuntimeState("src/policy/policy.json", "baseline_compiled");
  const app = createVerifierApp(state);
  await app.ready();

  const reordered = {
    action: baseRequest.action,
    submitter: baseRequest.submitter,
    submitted_at: baseRequest.submitted_at,
    id: baseRequest.id,
    ram0na: baseRequest.ram0na,
    payload: {
      budget: baseRequest.payload.budget,
      limits: { max_parallelism: 1, batch_size: 32, has_convergence_guards: true, max_retries: 0, max_runtime_minutes: 30 },
      resources: { expected_gpu_utilization: 70, region: "us-east-1", gpu_count: 1, gpu: "A100", ram_gb: 16, cpu_cores: 4 },
      artifacts: baseRequest.payload.artifacts,
      workload: baseRequest.payload.workload
    }
  };

  const first = JSON.parse((await app.inject({ method: "POST", url: "/v1/decide", headers: VERSION_HEADERS, payload: structuredClone(baseRequest) })).body);
  const second = JSON.parse((await app.inject({ method: "POST", url: "/v1/decide", headers: VERSION_HEADERS, payload: structuredClone(baseRequest) })).body);
  const third = JSON.parse((await app.inject({ method: "POST", url: "/v1/decide", headers: VERSION_HEADERS, payload: reordered })).body);

  assert.equal(first.request_hash, second.request_hash);
  assert.equal(first.decision_hash, second.decision_hash);
  assert.equal(first.entry_hash, second.entry_hash);
  assert.equal(first.decision_id, second.decision_id);
  assert.equal(first.signature, second.signature);

  assert.equal(first.request_hash, third.request_hash);
  assert.equal(first.decision_hash, third.decision_hash);
  assert.equal(first.entry_hash, third.entry_hash);
  assert.equal(first.policy_hash, third.policy_hash);

  await app.close();
  await state.signerPool.close();
  process.exit(0);
});

