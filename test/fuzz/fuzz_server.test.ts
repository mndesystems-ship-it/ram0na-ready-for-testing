import { test } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";

const VERSION_HEADERS = { "x-ram0na-api-version": "v1" };

const TEST_POLICY = "src/policy/policy.json";
const TEST_PORT = String(30001 + Math.floor(Math.random() * 10000));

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

test("Adversarial: Fuzzing and Stress Suite", async (t) => {
  const server = spawn("node", ["dist/index.js"], {
    env: { ...process.env, HOST: "127.0.0.1", PORT: TEST_PORT, POLICY_PATH: TEST_POLICY },
    stdio: "ignore"
  });

  t.after(() => {
    server.kill("SIGKILL");
  });

  const ready = await waitForReady(TEST_PORT);
  assert.equal(ready, true, "Server should be ready");

  await t.test("Fuzz: Malformed JSON (Syntax Error)", async () => {
    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/v1/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
      body: '{"action": "TRAIN", "payload": { ... }}'
    });

    assert.equal(res.status, 400, "Should return 400 Bad Request");
  });

  await t.test("Fuzz: Deeply Nested JSON (DOS Attempt)", async () => {
    let body: any = { ram0na: "ram0na-request" };
    let current = body;
    for (let i = 0; i < 100; i++) {
      current.nested = { key: "value" };
      current = current.nested;
    }

    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/v1/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
      body: JSON.stringify(body)
    });

    assert.equal(res.status, 400);
  });

  await t.test("Fuzz: Oversized Payload", async () => {
    const largePayload = {
      ram0na: "ram0na-request",
      id: "req-large",
      data: "A".repeat(2 * 1024 * 1024)
    };

    try {
      const res = await fetch(`http://127.0.0.1:${TEST_PORT}/v1/decide`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
        body: JSON.stringify(largePayload)
      });
      assert.ok(res.status === 413 || res.status === 400);
    } catch (err: any) {
      assert.ok(err.code === "ECONNRESET" || err.name === "TypeError");
    }
  });

  await t.test("Fuzz: Schema Type Confusion", async () => {
    const maliciousPayload = {
      ram0na: "ram0na-request",
      id: 12345,
      action: "MALICIOUS",
      payload: null
    };

    const res = await fetch(`http://127.0.0.1:${TEST_PORT}/v1/decide`, {
      method: "POST",
      headers: { "Content-Type": "application/json", ...VERSION_HEADERS },
      body: JSON.stringify(maliciousPayload)
    });

    assert.equal(res.status, 400);
    const data: any = await res.json();
    assert.equal(data.ok, false);
  });
});

