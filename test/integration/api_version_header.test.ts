import { test } from "node:test";
import assert from "node:assert/strict";

import { buildRuntimeState, createVerifierApp } from "../../dist/runtime/verifierApp.js";

const VERSION_HEADERS = { "x-ram0na-api-version": "v1" };

const request = {
  ram0na: "ram0na-request",
  id: "version-header-001",
  submitted_at: "2026-03-28T12:00:00Z",
  submitter: { principal: "contract-tester" },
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

test("RAM0NA API contract: /v1 routes require and echo the version header", async () => {
  const state = buildRuntimeState("src/policy/policy.json", "baseline_compiled");
  const app = createVerifierApp(state);
  await app.ready();

  const missing = await app.inject({ method: "POST", url: "/v1/decide", payload: request });
  assert.equal(missing.statusCode, 400);
  assert.equal(missing.headers["x-ram0na-api-version"], "v1");
  assert.equal(JSON.parse(missing.body).reason, "ERR_API_VERSION_MISSING");

  const wrong = await app.inject({ method: "POST", url: "/v1/decide", headers: { "x-ram0na-api-version": "v2" }, payload: request });
  assert.equal(wrong.statusCode, 400);
  assert.equal(JSON.parse(wrong.body).reason, "ERR_API_VERSION_INVALID");

  const accepted = await app.inject({ method: "POST", url: "/v1/decide", headers: VERSION_HEADERS, payload: request });
  assert.equal(accepted.headers["x-ram0na-api-version"], "v1");
  assert.notEqual(JSON.parse(accepted.body).reason, "ERR_API_VERSION_MISSING");

  await app.close();
  await state.signerPool.close();
});
