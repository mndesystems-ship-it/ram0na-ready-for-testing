import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { writeFileSync, renameSync, readFileSync } from "node:fs";

const POLICY_STABLE = "src/policy/policy.json";

function randomHighPort(): string {
  return String(40000 + Math.floor(Math.random() * 10000));
}

test("RAM0NA Integrity: Startup refuses if POLICY_PATH is missing", () => {
  const result = spawnSync("node", ["dist/index.js"], {
    env: { ...process.env, HOST: "127.0.0.1", PORT: randomHighPort(), POLICY_PATH: "" },
    encoding: "utf8"
  });
  
  assert.match(result.stderr, /POLICY_PATH_NOT_DEFINED/);
  assert.notEqual(result.status, 0);
});

test("RAM0NA Integrity: Startup refuses if Port is invalid", () => {
  const result = spawnSync("node", ["dist/index.js"], {
    env: { ...process.env, HOST: "127.0.0.1", PORT: "999999", POLICY_PATH: POLICY_STABLE },
    encoding: "utf8"
  });
  
  assert.match(result.stderr, /PORT invalid/);
  assert.notEqual(result.status, 0);
});

test("RAM0NA Integrity: Startup enters fail-closed mode if Schema Hash is mismatched", () => {
  const schemaPath = "dist/schemas/ram0na-request.schema.json";
  const backupPath = schemaPath + ".bak";
  
  const original = readFileSync(schemaPath, "utf8");
  const tampered = original.replace('"minLength": 1', '"minLength": 2');
  
  renameSync(schemaPath, backupPath);
  writeFileSync(schemaPath, tampered);
  
  try {
    const result = spawnSync("node", ["dist/index.js"], {
      env: { ...process.env, HOST: "127.0.0.1", PORT: randomHighPort(), POLICY_PATH: POLICY_STABLE },
      encoding: "utf8",
      timeout: 10000
    });

    const combined = `${result.stdout || ""}\n${result.stderr || ""}`;
    assert.match(combined, /"boot_status":"FAIL_CLOSED_ACTIVE"/);
    assert.match(combined, /"ready_status":"FAIL_CLOSED_READY"/);
    assert.match(combined, /"activation_code":"POLICY_SCHEMA_INVALID"/);
  } finally {
    renameSync(backupPath, schemaPath);
  }
});
