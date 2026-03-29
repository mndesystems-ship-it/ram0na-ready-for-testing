import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, writeFileSync, existsSync, unlinkSync } from "node:fs";
import { createHash } from "node:crypto";
import { verifyLedger } from "../../dist/tools/verify_ledger.js";
import { appendDecision } from "../../dist/audit/appendOnlyLog.js";
import { signDecision } from "../../dist/crypto/sign.js";

const TEMP_LOG = "data/tamper_test.log";

function setupValidLog(entries: number) {
  if (existsSync(TEMP_LOG)) unlinkSync(TEMP_LOG);
  
  // We need to temporarily override the log path in the appendOnlyLog module logic
  // but since we can't easily, we will manually build a valid chain for testing.
  // Actually, let's just use the real key material to build 3 valid entries.
  
  const ledger: string[] = [];
  let prev_hash = "GENESIS";
  
  for (let i = 0; i < entries; i++) {
    const signed = signDecision({
      request_hash: `sha256:req-${i}`,
      allow: true,
      reason: "POLICY_ALLOW",
      policy_version: "1.0"
    });
    
    const ts = new Date().toISOString();
    const recordToHash = {
      ts,
      prev_hash,
      request_hash: `sha256:req-${i}`,
      allow: true,
      reason: "POLICY_ALLOW",
      policy_version: "1.0",
      signature: signed.signature.sig_b64
    };
    
    const entry_hash = "sha256:" + createHash("sha256").update(JSON.stringify(recordToHash)).digest("hex");
    
    const fullEntry = {
      ts,
      prev_hash,
      request_hash: `sha256:req-${i}`,
      allow: true,
      reason: "POLICY_ALLOW",
      policy_version: "1.0",
      signed,
      entry_hash
    };
    
    ledger.push(JSON.stringify(fullEntry));
    prev_hash = entry_hash;
  }
  
  writeFileSync(TEMP_LOG, ledger.join("\n") + "\n", "utf8");
}

test("Ledger Tamper: Valid log passes verification", () => {
  setupValidLog(3);
  const result = verifyLedger(TEMP_LOG);
  assert.equal(result.ok, true);
});

test("Ledger Tamper: Detects content modification (Bit-Flip)", () => {
  setupValidLog(3);
  const lines = readFileSync(TEMP_LOG, "utf8").trim().split(/\r?\n/);
  const entry = JSON.parse(lines[1]);
  
  // Tamper: Flip 'allow' from true to false in the second entry
  entry.allow = false;
  lines[1] = JSON.stringify(entry);
  writeFileSync(TEMP_LOG, lines.join("\n"), "utf8");
  
  const result = verifyLedger(TEMP_LOG);
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.error, "ENTRY_HASH_MISMATCH");
    assert.equal(result.line, 2);
  }
});

test("Ledger Tamper: Detects entry reordering", () => {
  setupValidLog(3);
  const lines = readFileSync(TEMP_LOG, "utf8").trim().split(/\r?\n/);
  
  // Swap line 1 and line 2
  const tmp = lines[0];
  lines[0] = lines[1];
  lines[1] = tmp;
  writeFileSync(TEMP_LOG, lines.join("\n"), "utf8");
  
  const result = verifyLedger(TEMP_LOG);
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.match(result.error, /CHAIN_BREAK/);
    assert.equal(result.line, 1); // Line 1 now has prev_hash != GENESIS
  }
});

test("Ledger Tamper: Detects entry deletion (Chain Break)", () => {
  setupValidLog(3);
  const lines = readFileSync(TEMP_LOG, "utf8").trim().split(/\r?\n/);
  
  // Delete middle line
  lines.splice(1, 1);
  writeFileSync(TEMP_LOG, lines.join("\n"), "utf8");
  
  const result = verifyLedger(TEMP_LOG);
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.match(result.error, /CHAIN_BREAK/);
    assert.equal(result.line, 2); // New line 2's prev_hash points to deleted line
  }
});

test("Ledger Tamper: Detects signature invalidation", () => {
  setupValidLog(3);
  const lines = readFileSync(TEMP_LOG, "utf8").trim().split(/\r?\n/);
  const entry = JSON.parse(lines[1]);
  
  // Tamper with the internal token but update the entry_hash so it passes the chain check
  // but fails the Ed25519 signature check
  entry.signed.token.reason = "MALICIOUS_OVERRIDE";
  
  const recordToHash = {
    ts: entry.ts,
    prev_hash: entry.prev_hash,
    request_hash: entry.request_hash,
    allow: entry.allow,
    reason: entry.reason,
    policy_version: entry.policy_version,
    signature: entry.signed.signature.sig_b64
  };
  entry.entry_hash = "sha256:" + createHash("sha256").update(JSON.stringify(recordToHash)).digest("hex");
  
  lines[1] = JSON.stringify(entry);
  writeFileSync(TEMP_LOG, lines.join("\n"), "utf8");
  
  const result = verifyLedger(TEMP_LOG);
  assert.equal(result.ok, false);
  if (!result.ok) {
    assert.equal(result.error, "INVALID_DECISION_SIGNATURE");
    assert.equal(result.line, 2);
  }
});
