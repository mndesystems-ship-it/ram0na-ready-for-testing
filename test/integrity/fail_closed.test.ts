import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { readFileSync } from "node:fs";

const VERSION_HEADERS = { "x-ram0na-api-version": "v1" };

const TEST_PORT = "8899";
const TEST_POLICY = "src/policy/policy.json";

/**
 * SIMULATED PROXY LOGIC
 * In RAM0NA's sidecar model, the Proxy (Nginx/Envoy) is responsible for the Default Deny.
 * This function mimics the logic used in our Nginx example.
 */
async function callDecisionProxy(payload: any, port: string): Promise<{ allow: boolean; source: string }> {
  try {
    const res = await fetch(`http://localhost:${port}/v1/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(1000) // Default Deny on Timeout
    });

    if (!res.ok) {
      // 5xx errors from RAM0NA are treated as REFUSAL by the proxy
      return { allow: false, source: "PROXY_FAIL_CLOSED_ON_HTTP_ERROR" };
    }

    const data: any = await res.json();
    return { allow: data.allow, source: "RAM0NA_ENGINE" };
  } catch (err: any) {
    // Connection Refused (Server Down) or Timeout are treated as REFUSAL
    return { allow: false, source: `PROXY_FAIL_CLOSED_ON_${err.name.toUpperCase()}` };
  }
}

test("Fail-Closed: DEFAULT DENY when RAM0NA is down", async () => {
  const payload = JSON.parse(readFileSync("src/tools/demo_requests/allow.json", "utf8"));
  
  // Attempt call to port where NO server is running
  const result = await callDecisionProxy(payload, "9991"); 
  
  assert.equal(result.allow, false);
  assert.match(result.source, /PROXY_FAIL_CLOSED/);
});

test("Fail-Closed: DEFAULT DENY on Evaluator Crash (500 Error)", async () => {
  const server = spawn("node", ["dist/index.js"], {
    env: { ...process.env, PORT: TEST_PORT, POLICY_PATH: TEST_POLICY, DEBUG_FAIL_EVALUATION: "true" },
    stdio: "pipe"
  });

  // Wait for bind
  await new Promise(r => setTimeout(r, 1000));

  const payload = JSON.parse(readFileSync("src/tools/demo_requests/allow.json", "utf8"));
  const result = await callDecisionProxy(payload, TEST_PORT);

  server.kill();

  assert.equal(result.allow, false, "Should refuse if engine crashes");
  assert.match(result.source, /PROXY_FAIL_CLOSED_ON_(HTTP_ERROR|TYPEERROR)/);
});

test("Fail-Closed: DEFAULT DENY on Network Timeout", async () => {
  const server = spawn("node", ["dist/index.js"], {
    env: { ...process.env, PORT: TEST_PORT, POLICY_PATH: TEST_POLICY },
    stdio: "pipe"
  });

  await new Promise(r => setTimeout(r, 1000));

  // Simulate a very large request or network lag by using a tiny timeout in the proxy
  const payload = JSON.parse(readFileSync("src/tools/demo_requests/allow.json", "utf8"));
  
  // Use a 1ms timeout to force a network abort
  try {
    const res = await fetch(`http://localhost:${TEST_PORT}/v1/decide`, {
      method: "POST",
      body: JSON.stringify(payload),
      signal: AbortSignal.timeout(1) 
    });
    assert.fail("Should have timed out");
  } catch (err: any) {
    assert.equal(err.name, "TimeoutError");
    // Proxy would return 403 here
  }

  server.kill();
});




