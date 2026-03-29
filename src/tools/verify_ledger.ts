import { readFileSync, existsSync } from "node:fs";
import { createHash, verify } from "node:crypto";

/* ────────────────────────────────────────────── */
/* Types & Config                                  */
/* ────────────────────────────────────────────── */

interface SignedToken {
  token: any;
  signature: {
    alg: "ed25519";
    sig_b64: string;
    payload_sha256: string;
  };
}

interface AuditEntry {
  ts: string;
  prev_hash: string;
  request_hash: string;
  allow: boolean;
  reason: string;
  policy_version: string;
  ssig?: string;
  signed: SignedToken;
  entry_hash: string;
}

const PUB_KEY_PATH = "data/keys/ed25519-public.pem";

/* ────────────────────────────────────────────── */
/* Cryptographic Helpers                           */
/* ────────────────────────────────────────────── */

function sha256(input: string): string {
  return createHash("sha256").update(input).digest("hex");
}

function stableCanonicalize(v: any): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(stableCanonicalize).join(",") + "]";
  return (
    "{" +
    Object.keys(v)
      .sort()
      .map((k) => JSON.stringify(k) + ":" + stableCanonicalize(v[k]))
      .join(",") +
    "}"
  );
}

/* ────────────────────────────────────────────── */
/* Verification Logic                              */
/* ────────────────────────────────────────────── */

export function verifyLedger(logPath: string): { ok: true } | { ok: false; error: string; line: number } {
  if (!existsSync(logPath)) {
    return { ok: false, error: "LOG_FILE_NOT_FOUND", line: 0 };
  }

  if (!existsSync(PUB_KEY_PATH)) {
    return { ok: false, error: "PUBLIC_KEY_NOT_FOUND", line: 0 };
  }

  const publicKey = readFileSync(PUB_KEY_PATH, "utf8");
  const content = readFileSync(logPath, "utf8").trim();
  if (!content) return { ok: true }; // Empty log is valid

  const lines = content.split(/\r?\n/);
  let expectedPrevHash = "GENESIS";

  for (let i = 0; i < lines.length; i++) {
    const lineNum = i + 1;
    let entry: AuditEntry;

    try {
      entry = JSON.parse(lines[i]);
    } catch (err) {
      return { ok: false, error: "MALFORMED_JSON", line: lineNum };
    }

    // 1. Verify Hash Chain Integrity
    if (entry.prev_hash !== expectedPrevHash) {
      return { 
        ok: false, 
        error: `CHAIN_BREAK: Expected prev_hash ${expectedPrevHash}, got ${entry.prev_hash}`, 
        line: lineNum 
      };
    }

    // 2. Reconstruct and Verify Entry Hash
    // This matches the logic in src/audit/appendOnlyLog.ts
    const recordToHash = {
      ts: entry.ts,
      prev_hash: entry.prev_hash,
      request_hash: entry.request_hash,
      allow: entry.allow,
      reason: entry.reason,
      policy_version: entry.policy_version,
      ...(entry.ssig ? { ssig: entry.ssig } : {}),
      signature: entry.signed.signature.sig_b64
    };

    // Note: appendOnlyLog.ts uses JSON.stringify which is order-dependent. 
    // We assume the generator produced keys in the order defined above.
    const actualEntryHash = "sha256:" + sha256(JSON.stringify(recordToHash));
    if (entry.entry_hash !== actualEntryHash) {
      return { ok: false, error: "ENTRY_HASH_MISMATCH", line: lineNum };
    }

    // 3. Verify Decision Signature (Ed25519)
    const signedToken = entry.signed;
    const payload = stableCanonicalize(signedToken.token);
    const sigBuffer = Buffer.from(signedToken.signature.sig_b64, "base64");
    
    const isSigValid = verify(null, Buffer.from(payload), publicKey, sigBuffer);
    if (!isSigValid) {
      return { ok: false, error: "INVALID_DECISION_SIGNATURE", line: lineNum };
    }

    // Move tail pointer
    expectedPrevHash = entry.entry_hash;
  }

  return { ok: true };
}

/* ────────────────────────────────────────────── */
/* CLI Entry Point                                 */
/* ────────────────────────────────────────────── */

if (import.meta.url.endsWith(process.argv[1]) || process.argv[1]?.endsWith("verify_ledger.js")) {
  const logPath = process.argv[2] || "data/audit.log";
  console.log(`
🔍 RAM0NA Offline Ledger Verifier`);
  console.log(`📂 Target: ${logPath}
`);

  const result = verifyLedger(logPath);
  if (result.ok) {
    console.log("✅ LEDGER VERIFIED: ALL HASH LINKS AND SIGNATURES VALID.");
    process.exit(0);
  } else {
    console.error(`❌ VERIFICATION FAILURE`);
    console.error(`Error: ${result.error}`);
    console.error(`Line:  ${result.line}
`);
    process.exit(1);
  }
}
