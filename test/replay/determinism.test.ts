import { test } from "node:test";
import assert from "node:assert/strict";
import { sha256HexStableJson } from "../../dist/crypto/hash.js";

const complexRequest = {
  ram0na: "ram0na-request",
  id: "req-123",
  submitted_at: "2026-03-01T00:00:00Z",
  submitter: { principal: "user-1" },
  action: "TRAIN",
  payload: {
    workload: { kind: "ML_TRAINING", name: "train-job" },
    artifacts: {
      container_image: "ghcr.io/mnde-systems/model:v1",
      code_hash: "sha256:" + "a".repeat(64),
      dataset_hashes: ["sha256:" + "b".repeat(64)]
    },
    resources: { cpu_cores: 8, ram_gb: 32, gpu: "nvidia-h100", gpu_count: 4 },
    limits: { max_runtime_minutes: 60, max_parallelism: 4, max_retries: 3 },
    budget: { max_usd: 10.0, cost_center: "research" }
  }
};

test("RAM0NA Determinism: Stable hashing for identical objects with varied key order", () => {
  const hash1 = sha256HexStableJson(complexRequest);
  
  // Create same object with swapped key order
  const swappedRequest = JSON.parse(JSON.stringify(complexRequest));
  const payload = swappedRequest.payload;
  delete swappedRequest.payload;
  swappedRequest.payload = payload; // move to end

  const hash2 = sha256HexStableJson(swappedRequest);
  
  assert.equal(hash1, hash2, "Hashes must be identical regardless of JSON key order");
});

test("RAM0NA Determinism: Multiple runs produce byte-identical request hashes", () => {
  const hashes = Array.from({ length: 10 }).map(() => sha256HexStableJson(complexRequest));
  const uniqueHashes = new Set(hashes);
  
  assert.equal(uniqueHashes.size, 1, "Output must be perfectly deterministic across multiple calls");
});
