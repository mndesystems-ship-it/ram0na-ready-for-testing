import { test } from "node:test";
import assert from "node:assert/strict";
import { computeCost, toMicroUsd } from "../../dist/decision/costMeter.js";
import { computeDecisionHash, sha256HexStableJson } from "../../dist/crypto/hash.js";

const baseResources = {
  gpu: "A100",
  gpu_count: 2,
  cpu_cores: 4,
  ram_gb: 16
};

const baseLimits = {
  max_runtime_minutes: 30,
  max_parallelism: 2
};

const baseCostModel = {
  usd_per_gpu_hour: { A100: 4.0 },
  usd_per_cpu_hour: 0.25,
  usd_per_gb_ram_hour: 0.05
};

test("RAM0NA Cost Meter: same input twice yields identical micro costs", () => {
  const first = computeCost(baseResources, baseLimits, baseCostModel);
  const second = computeCost(baseResources, baseLimits, baseCostModel);

  assert.equal(first.gpu_cost_micro_usd, second.gpu_cost_micro_usd);
  assert.equal(first.cpu_cost_micro_usd, second.cpu_cost_micro_usd);
  assert.equal(first.ram_cost_micro_usd, second.ram_cost_micro_usd);
  assert.equal(first.total_cost_micro_usd, second.total_cost_micro_usd);
});

test("RAM0NA Cost Meter: different key order yields identical results", () => {
  const ordered = {
    ram0na: "ram0na-request",
    payload: {
      resources: { gpu: "A100", gpu_count: 2, cpu_cores: 4, ram_gb: 16 },
      limits: { max_runtime_minutes: 30, max_parallelism: 2 }
    }
  };
  const reordered = {
    payload: {
      limits: { max_parallelism: 2, max_runtime_minutes: 30 },
      resources: { ram_gb: 16, cpu_cores: 4, gpu_count: 2, gpu: "A100" }
    },
    ram0na: "ram0na-request"
  };

  assert.equal(sha256HexStableJson(ordered), sha256HexStableJson(reordered));
  assert.deepEqual(computeCost(ordered.payload.resources, ordered.payload.limits, baseCostModel), computeCost(reordered.payload.resources, reordered.payload.limits, baseCostModel));
});

test("RAM0NA Cost Meter: decimal edge cases convert to stable micro usd integers", () => {
  assert.equal(toMicroUsd(0.1), 100000n);
  assert.equal(toMicroUsd(0.01), 10000n);
  assert.equal(toMicroUsd(0.3333335), 333334n);
});

test("RAM0NA Cost Meter: pricing change changes decision hash", () => {
  const cost = computeCost(baseResources, baseLimits, baseCostModel);
  const hashA = computeDecisionHash({
    request_hash: "sha256:req-a",
    decision: "ALLOW",
    reason: "POLICY_ALLOW",
    policy_version: "1.1",
    usd_per_gpu_hour: 4,
    usd_per_cpu_hour: 0.25,
    usd_per_gb_ram_hour: 0.05,
    total_cost_usd: cost.total_cost_usd,
    allowed_cost_usd: cost.total_cost_usd,
    prevented_cost_usd: 0
  });
  const hashB = computeDecisionHash({
    request_hash: "sha256:req-a",
    decision: "ALLOW",
    reason: "POLICY_ALLOW",
    policy_version: "1.1",
    usd_per_gpu_hour: 4,
    usd_per_cpu_hour: 0.5,
    usd_per_gb_ram_hour: 0.05,
    total_cost_usd: cost.total_cost_usd,
    allowed_cost_usd: cost.total_cost_usd,
    prevented_cost_usd: 0
  });

  assert.notEqual(hashA, hashB);
});

test("RAM0NA Cost Meter: missing pricing field fails closed", () => {
  assert.throws(
    () => computeCost(baseResources, baseLimits, {
      usd_per_gpu_hour: { A100: 4.0 },
      usd_per_cpu_hour: 0.25
    } as any),
    /ERR_COST_MODEL_INVALID/
  );
});
