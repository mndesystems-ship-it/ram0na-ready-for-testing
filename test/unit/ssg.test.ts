import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { generateStructuralSignature } from "../../dist/crypto/ssg.js";

function getBaseRequest(): any {
  return {
    action: "TRAIN",
    payload: {
      artifacts: {
        container_image: "ghcr.io/mnde-systems/model:v1",
        dataset_hashes: ["sha256:abc"]
      },
      resources: {
        gpu: "H100",
        gpu_count: 4,
        region: "us-east-1"
      },
      limits: {
        max_runtime_minutes: 30,
        max_parallelism: 2
      },
      budget: {
        max_usd: 10.0
      }
    }
  };
}

test("SSG: Determinism - Same request yields identical SSIG", () => {
  const req1 = getBaseRequest();
  const req2 = getBaseRequest();
  
  const res1 = generateStructuralSignature(req1, "GLOBAL");
  const res2 = generateStructuralSignature(req2, "GLOBAL");

  assert.equal("ssig" in res1, true);
  assert.equal("ssig" in res2, true);
  if ("ssig" in res1 && "ssig" in res2) {
    assert.equal(res1.ssig, res2.ssig);
  }
});

test("SSG: Literal Mutation - Changing tag preserves SSIG", () => {
  const req1 = getBaseRequest();
  const req2 = getBaseRequest();
  req2.payload.artifacts.container_image = "ghcr.io/mnde-systems/model:v2";
  
  const res1 = generateStructuralSignature(req1, "GLOBAL");
  const res2 = generateStructuralSignature(req2, "GLOBAL");

  if ("ssig" in res1 && "ssig" in res2) {
    assert.equal(res1.ssig, res2.ssig);
  } else {
    assert.fail("SSG generation failed");
  }
});

test("SSG: Structural Mutation - Changing bucket alters SSIG", () => {
  const req1 = getBaseRequest();
  const req2 = getBaseRequest();
  req2.payload.resources.gpu_count = 17; // cross bucket boundary
  
  const res1 = generateStructuralSignature(req1, "GLOBAL");
  const res2 = generateStructuralSignature(req2, "GLOBAL");

  if ("ssig" in res1 && "ssig" in res2) {
    assert.notEqual(res1.ssig, res2.ssig);
  } else {
    assert.fail("SSG generation failed");
  }
});

test("SSG: Failure - Malformed container prefix", () => {
  const req = getBaseRequest();
  req.payload.artifacts.container_image = "malformed_no_slash";
  
  const res = generateStructuralSignature(req, "GLOBAL");
  assert.equal("code" in res, true);
  if ("code" in res) {
    assert.equal(res.code, "SSG_NORMALIZATION_FAILURE");
    assert.equal(res.reason, "INVALID_CONTAINER_IMAGE");
  }
});

test("SSG: Golden Vectors Match", () => {
  const vectorsRaw = readFileSync(join(process.cwd(), "golden_vectors.v1.jsonl"), "utf8");
  const lines = vectorsRaw.trim().split(/\r?\n/);
  
  for (const line of lines) {
    if (!line.trim()) continue;
    const v = JSON.parse(line);
    const req: any = {
      action: v.request_min.action,
      payload: {
        artifacts: {
          container_image: v.request_min.container_image,
          dataset_hashes: new Array(v.request_min.dataset_count).fill("sha256:dummy")
        },
        resources: {
          gpu: v.request_min.gpu_type,
          gpu_count: v.request_min.gpu_count,
          region: v.request_min.region
        },
        limits: {
          max_runtime_minutes: v.request_min.runtime_minutes,
          max_parallelism: 1
        },
        budget: {
          max_usd: v.request_min.budget_usd
        }
      }
    };

    const res = generateStructuralSignature(req, "GLOBAL");
    
    if ("ssig" in res) {
      assert.equal(res.ssig, v.expected_ssig, `Mismatch on vector ${v.id}`);
    } else {
      assert.fail(`Vector ${v.id} failed generation: ${res.reason}`);
    }
  }
});
