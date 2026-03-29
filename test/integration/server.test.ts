import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";

const VERSION_HEADERS = { "x-ram0na-api-version": "v1" };

const SOURCE_POLICY = "src/policy/policy.json";
const SOURCE_SIG = "src/policy/policy.json.sig";
const TEST_PORT = String(20000 + Math.floor(Math.random() * 10000));
const tempDir = mkdtempSync(path.join(os.tmpdir(), "ram0na-int-"));
const tempPolicyPath = path.join(tempDir, "policy.json");
const tempSigPath = `${tempPolicyPath}.sig`;
copyFileSync(SOURCE_POLICY, tempPolicyPath);
copyFileSync(SOURCE_SIG, tempSigPath);

async function waitForReady(port: string) {
  for (let i = 0; i < 60; i++) {
    try {
      const res = await fetch(`http://127.0.0.1:${port}/readyz`);
      if (res.ok) {
        const data = await res.json() as { status?: string };
        if (data.status === "READY") {
          return true;
        }
      }
    } catch {}
    await new Promise(r => setTimeout(r, 250));
  }
  return false;
}

test("RAM0NA Integration: End-to-End Decision, Reload, and Metrics", async (t) => {
  const server = spawn("node", ["dist/index.js"], {
    env: { ...process.env, HOST: "127.0.0.1", PORT: TEST_PORT, POLICY_PATH: tempPolicyPath },
    stdio: "inherit"
  });

  t.after(() => {
    server.kill("SIGKILL");
    rmSync(tempDir, { recursive: true, force: true });
  });

  const ready = await waitForReady(TEST_PORT);
  assert.equal(ready, true, "Server should be ready to serve decisions");

  let activeVersion = "";

  await t.test("Readiness API: Confirm runtime reached READY", async () => {
    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/readyz`);
    const data: any = await res.json();
    assert.equal(data.status, "READY");
    assert.equal(data.boot_state, "READY");
    assert.equal(data.self_check_pass, true);
    assert.equal(typeof data.last_reload_at === "string" || data.last_reload_at === null, true);
  });

  await t.test("Policies API: Expose active artifact metadata", async () => {
    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/policies`);
    const data: any = await res.json();
    assert.equal(data.policy_path, tempPolicyPath);
    assert.equal(data.eval_mode, "baseline_compiled");
    assert.match(data.artifact_hash, /^sha256:/);
    assert.equal(typeof data.policy_version, "string");
    activeVersion = data.policy_version;
  });

  await t.test("Decision API: REFUSE out-of-budget request", async () => {
    const payload = JSON.parse(readFileSync("src/tools/demo_requests/refuse_gpu.json", "utf8"));
    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/v1/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
      body: JSON.stringify(payload)
    });

    const data: any = await res.json();
    assert.equal(data.allow, false);
    assert.equal(data.reason, "ECON_MISSING_CONVERGENCE_GUARDS");
    assert.match(data.ssig, /^ram0na_ssig_v1_global/);
    assert.ok(data.signed, "Should contain a signed proof");
  });

  await t.test("Policies API: Successful hot reload keeps runtime ready", async () => {
    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/policies/reload`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
      body: JSON.stringify({})
    });
    const data: any = await res.json();
    assert.equal(res.status, 200);
    assert.equal(data.ok, true);
    assert.equal(data.activated, true);
    assert.equal(data.activation_code, "VERIFICATION_PASS");
    assert.equal(typeof data.last_reload_at, "string");

    const readyz = await fetch(`http://127.0.0.1:${TEST_PORT}/readyz`);
    const readyData: any = await readyz.json();
    assert.equal(readyData.status, "READY");
    assert.equal(typeof readyData.last_reload_at, "string");
  });

  await t.test("Policies API: Failed candidate reload preserves active policy", async () => {
    const broken = JSON.parse(readFileSync(tempPolicyPath, "utf8"));
    broken.version = `${broken.version}-tampered`;
    writeFileSync(tempPolicyPath, JSON.stringify(broken, null, 2));

    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/policies/reload`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
      body: JSON.stringify({ policyPath: tempPolicyPath })
    });
    const data: any = await res.json();
    assert.equal(res.status, 409);
    assert.equal(data.ok, false);
    assert.equal(data.activated, false);
    assert.equal(data.activation_code, "POLICY_SIGNATURE_INVALID");

    const policies = await fetch(`http://127.0.0.1:${TEST_PORT}/policies`);
    const active: any = await policies.json();
    assert.equal(active.policy_version, activeVersion);

    const readyz = await fetch(`http://127.0.0.1:${TEST_PORT}/readyz`);
    const readyData: any = await readyz.json();
    assert.equal(readyData.status, "READY");
  });

  await t.test("Metrics API: Confirm refusal, readiness, and reload metrics are recorded", async () => {
    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/metrics`);
    const text = await res.text();
    assert.match(text, /ram0na_refusals_total{reason="ECON_MISSING_CONVERGENCE_GUARDS"} 1/);
    assert.match(text, /ram0na_ready 1/);
    assert.match(text, /ram0na_policy_reload_total 2/);
    assert.match(text, /ram0na_policy_reload_failures_total{code="POLICY_SIGNATURE_INVALID"} 1/);
    assert.match(text, /ram0na_decisions_refuse_total 1/);
  });
});




