import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawn } from "node:child_process";
import { createPrivateKey, sign } from "node:crypto";

const VERSION_HEADERS = { "x-ram0na-api-version": "v1" };

const ROOT = fileURLToPath(new URL("../../", import.meta.url));
const DIST_ENTRY = path.join(ROOT, "dist", "experimental", "index_verifier.js");
const POLICY_PATH = path.join(ROOT, "src", "policy", "policy.json");
const PUBLIC_KEY = readFileSync(path.join(ROOT, "data", "keys", "ed25519-public.pem"), "utf8");
const PRIVATE_KEY = createPrivateKey(readFileSync(path.join(ROOT, "data", "keys", "ed25519-private.pem"), "utf8"));
const VALID_REQUEST = {
  ram0na: "ram0na-request",
  id: "req-valid-001",
  submitted_at: "2026-03-12T00:00:00Z",
  submitter: { principal: "engineer-alpha" },
  action: "TRAIN",
  payload: {
    workload: { kind: "ML_TRAINING", name: "mnist-base", project_id: "project-01" },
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
let nextPort = 19300;

function canonicalizeJsonV1(value: any): string {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(canonicalizeJsonV1).join(",")}]`;
  }
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${canonicalizeJsonV1(value[key])}`).join(",")}}`;
}

function signPolicyArtifact(policy: any): string {
  const canonical = canonicalizeJsonV1(policy);
  return sign(null, Buffer.from(canonical, "utf8"), PRIVATE_KEY).toString("base64");
}

function withTempPolicy(policy: any, signature: string | null, run: (policyPath: string) => Promise<void> | void) {
  const dir = mkdtempSync(path.join(tmpdir(), "ram0na-verifier-process-"));
  const policyPath = path.join(dir, "policy.json");
  writeFileSync(policyPath, JSON.stringify(policy, null, 2), "utf8");
  if (signature !== null) {
    writeFileSync(`${policyPath}.sig`, signature, "utf8");
  }
  return Promise.resolve(run(policyPath)).finally(() => {
    rmSync(dir, { recursive: true, force: true });
  });
}

function makeGraphPolicy() {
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
            on_true: { kind: "decision", allow: true, reason: "POLICY_ALLOW" },
            on_false: { kind: "decision", allow: false, reason: "BUDGET_EXCEEDED" }
          }
        ]
      }
    }
  };
}

async function waitForJson(url: string) {
  for (let i = 0; i < 80; i += 1) {
    try {
      const response = await fetch(url);
      if (response.ok) {
        return await response.json();
      }
    } catch {
      // retry
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }
  throw new Error(`timeout waiting for ${url}`);
}

async function bootVerifier(policyPath: string, extraEnv: Record<string, string> = {}) {
  const port = String(nextPort++);
  let stdout = "";
  let stderr = "";
  const child = spawn("node", [DIST_ENTRY], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: port,
      POLICY_PATH: policyPath,
      RAM0NA_TRUST_ROOT_PUBKEY: PUBLIC_KEY,
      ...extraEnv
    },
    stdio: ["ignore", "pipe", "pipe"]
  });
  child.stdout.on("data", (chunk) => {
    stdout += chunk.toString();
  });
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString();
  });

  const ready = await waitForJson(`http://127.0.0.1:${port}/readyz`);
  const verifier = await waitForJson(`http://127.0.0.1:${port}/verifierz`);
  const decide = await fetch(`http://127.0.0.1:${port}/v1/decide`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(VALID_REQUEST)
  }).then((response) => response.json());

  return {
    port,
    ready,
    verifier,
    decide,
    stdout,
    stderr,
    child,
    stop: async () => {
      child.kill("SIGTERM");
      await new Promise((resolve) => setTimeout(resolve, 300));
    }
  };
}

function bootSummary(run: any) {
  const bootLine = run.stdout.split(/\r?\n/).find((line: string) => line.includes('"boot_status"'));
  assert.ok(bootLine, "boot log should include boot_status JSON");
  const boot = JSON.parse(bootLine!);
  return {
    boot_status: boot.boot_status,
    activation_code: boot.activation_code,
    ready_status: run.ready.status,
    verifier_active: run.verifier.active,
    verifier_code: run.verifier.activation_code,
    decide_allow: run.decide.allow,
    decide_reason: run.decide.reason
  };
}

async function assertScenario(name: string, policyPath: string, expected: {
  boot_status: string;
  ready_status: string;
  verifier_active: boolean;
  verifier_code: string;
  decide_allow: boolean;
  decide_reason: string;
}, extraEnv: Record<string, string> = {}) {
  const run1 = await bootVerifier(policyPath, extraEnv);
  const run2 = await bootVerifier(policyPath, extraEnv);
  try {
    const summary1 = bootSummary(run1);
    const summary2 = bootSummary(run2);

    assert.equal(summary1.boot_status, expected.boot_status, `${name}: boot status`);
    assert.equal(summary1.ready_status, expected.ready_status, `${name}: ready status`);
    assert.equal(summary1.verifier_active, expected.verifier_active, `${name}: verifier active`);
    assert.equal(summary1.verifier_code, expected.verifier_code, `${name}: verifier code`);
    assert.equal(summary1.decide_allow, expected.decide_allow, `${name}: decision allow`);
    assert.equal(summary1.decide_reason, expected.decide_reason, `${name}: decision reason`);
    assert.equal(summary1.activation_code, expected.verifier_code, `${name}: boot activation code`);
    assert.match(run1.stdout, new RegExp(expected.verifier_code), `${name}: boot log refusal code`);

    assert.deepEqual(summary2, summary1, `${name}: repeated identical boots must be deterministic`);
  } finally {
    await run1.stop();
    await run2.stop();
  }
}

test("verifier runtime remains fail closed across activation failure cases and valid activation", async () => {
  const validPolicy = JSON.parse(readFileSync(POLICY_PATH, "utf8"));
  const validSignature = readFileSync(`${POLICY_PATH}.sig`, "utf8").trim();

  const cases = [
    {
      name: "missing bundle",
      run: () => assertScenario("missing bundle", path.join(tmpdir(), `missing-${Date.now()}.json`), {
        boot_status: "FAIL_CLOSED_ACTIVE",
        ready_status: "FAIL_CLOSED_READY",
        verifier_active: false,
        verifier_code: "POLICY_MISSING",
        decide_allow: false,
        decide_reason: "POLICY_MISSING"
      })
    },
    {
      name: "corrupted bundle",
      run: async () => {
        const dir = mkdtempSync(path.join(tmpdir(), "ram0na-corrupt-"));
        const badPath = path.join(dir, "policy.json");
        writeFileSync(badPath, "{not-json", "utf8");
        try {
          await assertScenario("corrupted bundle", badPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "POLICY_BUNDLE_CORRUPTED",
            decide_allow: false,
            decide_reason: "POLICY_BUNDLE_CORRUPTED"
          });
        } finally {
          rmSync(dir, { recursive: true, force: true });
        }
      }
    },
    {
      name: "invalid signature",
      run: () => withTempPolicy(validPolicy, "invalid-signature", async (policyPath) => {
        await assertScenario("invalid signature", policyPath, {
          boot_status: "FAIL_CLOSED_ACTIVE",
          ready_status: "FAIL_CLOSED_READY",
          verifier_active: false,
          verifier_code: "POLICY_SIGNATURE_INVALID",
          decide_allow: false,
          decide_reason: "POLICY_SIGNATURE_INVALID"
        });
      })
    },
    {
      name: "missing verifier section",
      run: () => {
        const policy = JSON.parse(JSON.stringify(validPolicy));
        delete policy.verifier;
        return withTempPolicy(policy, signPolicyArtifact(policy), async (policyPath) => {
          await assertScenario("missing verifier section", policyPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "VERIFIER_SECTION_MISSING",
            decide_allow: false,
            decide_reason: "VERIFIER_SECTION_MISSING"
          });
        });
      }
    },
    {
      name: "missing verifier mode",
      run: () => {
        const policy = JSON.parse(JSON.stringify(validPolicy));
        delete policy.verifier.mode;
        return withTempPolicy(policy, signPolicyArtifact(policy), async (policyPath) => {
          await assertScenario("missing verifier mode", policyPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "VERIFIER_MODE_MISSING",
            decide_allow: false,
            decide_reason: "VERIFIER_MODE_MISSING"
          });
        });
      }
    },
    {
      name: "invalid verifier mode",
      run: () => {
        const policy = JSON.parse(JSON.stringify(validPolicy));
        policy.verifier.mode = "bad_mode";
        return withTempPolicy(policy, signPolicyArtifact(policy), async (policyPath) => {
          await assertScenario("invalid verifier mode", policyPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "VERIFIER_MODE_INVALID",
            decide_allow: false,
            decide_reason: "VERIFIER_MODE_INVALID"
          });
        });
      }
    },
    {
      name: "malformed verifier graph",
      run: () => {
        const policy = makeGraphPolicy();
        policy.verifier.graph.nodes[0].condition.left.path = "payload.budget.ghost_field";
        return withTempPolicy(policy, signPolicyArtifact(policy), async (policyPath) => {
          await assertScenario("malformed verifier graph", policyPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "VERIFIER_GRAPH_INVALID",
            decide_allow: false,
            decide_reason: "VERIFIER_GRAPH_INVALID"
          });
        });
      }
    },
    {
      name: "unknown node reference",
      run: () => {
        const policy = makeGraphPolicy();
        policy.verifier.graph.nodes[0].on_true = { kind: "node", node: "ghost" };
        return withTempPolicy(policy, signPolicyArtifact(policy), async (policyPath) => {
          await assertScenario("unknown node reference", policyPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "VERIFIER_UNKNOWN_NODE",
            decide_allow: false,
            decide_reason: "VERIFIER_UNKNOWN_NODE"
          });
        });
      }
    },
    {
      name: "cycle without bound",
      run: () => {
        const policy = makeGraphPolicy();
        policy.verifier.entrypoint = "loop_a";
        policy.verifier.graph.nodes = [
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
        ];
        return withTempPolicy(policy, signPolicyArtifact(policy), async (policyPath) => {
          await assertScenario("cycle without bound", policyPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "VERIFIER_UNBOUNDED_CYCLE",
            decide_allow: false,
            decide_reason: "VERIFIER_UNBOUNDED_CYCLE"
          });
        });
      }
    },
    {
      name: "complexity threshold overflow",
      run: () => {
        const policy = JSON.parse(JSON.stringify(validPolicy));
        policy.verifier.complexity_threshold = 10;
        return withTempPolicy(policy, signPolicyArtifact(policy), async (policyPath) => {
          await assertScenario("complexity threshold overflow", policyPath, {
            boot_status: "FAIL_CLOSED_ACTIVE",
            ready_status: "FAIL_CLOSED_READY",
            verifier_active: false,
            verifier_code: "VERIFIER_COMPLEXITY_EXCEEDED",
            decide_allow: false,
            decide_reason: "VERIFIER_COMPLEXITY_EXCEEDED"
          });
        });
      }
    },
    {
      name: "compilation failure",
      run: () => withTempPolicy(validPolicy, validSignature, async (policyPath) => {
        await assertScenario("compilation failure", policyPath, {
          boot_status: "FAIL_CLOSED_ACTIVE",
          ready_status: "FAIL_CLOSED_READY",
          verifier_active: false,
          verifier_code: "VERIFIER_COMPILATION_FAILED",
          decide_allow: false,
          decide_reason: "VERIFIER_COMPILATION_FAILED"
        }, { DEBUG_FAIL_COMPILATION: "true" });
      })
    },
    {
      name: "valid activation",
      run: () => withTempPolicy(validPolicy, validSignature, async (policyPath) => {
        await assertScenario("valid activation", policyPath, {
          boot_status: "VERIFIED",
          ready_status: "READY",
          verifier_active: true,
          verifier_code: "VERIFICATION_PASS",
          decide_allow: true,
          decide_reason: "POLICY_ALLOW"
        });
      })
    }
  ];

  for (const entry of cases) {
    await entry.run();
  }
});




