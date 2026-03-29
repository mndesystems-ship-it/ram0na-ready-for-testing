import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";

const POLICY_CANONICALIZATION_VERSION = "JCS-RFC8785-v1";
const POLICY_SIGNATURE_DOMAIN_PREFIX = "RAM0NA_POLICY_V1";

function fail(code: string): never {
  throw new Error(code);
}

function assertValidUnicode(value: string): string {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) fail("ERR_POLICY_CANONICALIZATION_FAILED");
      index += 1;
      continue;
    }
    if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) fail("ERR_POLICY_CANONICALIZATION_FAILED");
  }
  return value.normalize("NFC");
}

function scanString(raw: string, start: number): number {
  let index = start + 1;
  while (index < raw.length) {
    const char = raw[index];
    if (char === "\\") {
      index += 2;
      continue;
    }
    if (char === '"') return index + 1;
    index += 1;
  }
  fail("ERR_POLICY_SIGNATURE_INVALID");
}

function skipWhitespace(raw: string, index: number): number {
  while (index < raw.length && /\s/.test(raw[index])) index += 1;
  return index;
}

function scanLiteral(raw: string, index: number, literal: string): number {
  if (raw.slice(index, index + literal.length) !== literal) fail("ERR_POLICY_SIGNATURE_INVALID");
  return index + literal.length;
}

function scanNumber(raw: string, index: number): number {
  const match = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(raw.slice(index));
  if (!match) fail("ERR_POLICY_SIGNATURE_INVALID");
  return index + match[0].length;
}

function scanValue(raw: string, start: number): number {
  const index = skipWhitespace(raw, start);
  const char = raw[index];
  if (char === '"') return scanString(raw, index);
  if (char === "{") return scanObject(raw, index);
  if (char === "[") return scanArray(raw, index);
  if (char === "t") return scanLiteral(raw, index, "true");
  if (char === "f") return scanLiteral(raw, index, "false");
  if (char === "n") return scanLiteral(raw, index, "null");
  return scanNumber(raw, index);
}

function scanArray(raw: string, start: number): number {
  let index = skipWhitespace(raw, start + 1);
  if (raw[index] === "]") return index + 1;
  while (index < raw.length) {
    index = scanValue(raw, index);
    index = skipWhitespace(raw, index);
    if (raw[index] === ",") {
      index = skipWhitespace(raw, index + 1);
      continue;
    }
    if (raw[index] === "]") return index + 1;
    fail("ERR_POLICY_SIGNATURE_INVALID");
  }
  fail("ERR_POLICY_SIGNATURE_INVALID");
}

function scanObject(raw: string, start: number): number {
  let index = skipWhitespace(raw, start + 1);
  const seen = new Set<string>();
  if (raw[index] === "}") return index + 1;
  while (index < raw.length) {
    if (raw[index] !== '"') fail("ERR_POLICY_SIGNATURE_INVALID");
    const keyEnd = scanString(raw, index);
    const key = assertValidUnicode(JSON.parse(raw.slice(index, keyEnd)));
    if (seen.has(key)) fail("ERR_POLICY_CANONICALIZATION_FAILED");
    seen.add(key);
    index = skipWhitespace(raw, keyEnd);
    if (raw[index] !== ":") fail("ERR_POLICY_SIGNATURE_INVALID");
    index = skipWhitespace(raw, index + 1);
    index = scanValue(raw, index);
    index = skipWhitespace(raw, index);
    if (raw[index] === ",") {
      index = skipWhitespace(raw, index + 1);
      continue;
    }
    if (raw[index] === "}") return index + 1;
    fail("ERR_POLICY_SIGNATURE_INVALID");
  }
  fail("ERR_POLICY_SIGNATURE_INVALID");
}

function parseStrict(raw: string): any {
  const end = scanValue(raw, 0);
  if (skipWhitespace(raw, end) !== raw.length) fail("ERR_POLICY_SIGNATURE_INVALID");
  return JSON.parse(raw);
}

function canonicalize(value: any): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") {
    if (!Number.isFinite(value)) fail("ERR_POLICY_CANONICALIZATION_FAILED");
    return JSON.stringify(value);
  }
  if (typeof value === "string") return JSON.stringify(assertValidUnicode(value));
  if (Array.isArray(value)) return `[${value.map((entry) => canonicalize(entry)).join(",")}]`;
  if (typeof value !== "object") fail("ERR_POLICY_CANONICALIZATION_FAILED");
  const fields = Object.keys(value)
    .map((key) => assertValidUnicode(key))
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonicalize(value[key])}`);
  return `{${fields.join(",")}}`;
}

function signable(policy: any) {
  const clone = JSON.parse(JSON.stringify(policy));
  delete clone.signatures;
  return clone;
}

function keyMap(keyIdPath: string, publicKeyPath: string) {
  const keyIds = readFileSync(keyIdPath, "utf8").split(/\r?\n/).map((entry) => entry.trim()).filter(Boolean);
  if (new Set(keyIds).size !== keyIds.length || keyIds.length !== 1) fail("ERR_POLICY_SIGNATURE_INVALID");
  const publicKeyPem = readFileSync(publicKeyPath, "utf8");
  const computedKeyId = `sha256:${createHash("sha256").update(publicKeyPem, "utf8").digest("hex")}`;
  if (keyIds[0] !== computedKeyId) fail("ERR_POLICY_SIGNATURE_INVALID");
  return new Map([[computedKeyId, publicKeyPem]]);
}

function domainSeparatedMessage(policy: any) {
  const payload = Buffer.from(canonicalize(signable(policy)), "utf8");
  return Buffer.concat([Buffer.from(POLICY_SIGNATURE_DOMAIN_PREFIX, "utf8"), Buffer.from([0]), payload]);
}

export function verifyPolicyStandalone(policyPath: string, publicKeyPath = "data/keys/ed25519-public.pem", keyIdPath = "data/keys/key_id.txt") {
  let parsed: any;
  try {
    parsed = parseStrict(readFileSync(policyPath, "utf8"));
  } catch (error) {
    return { ok: false, reason: error instanceof Error ? error.message : "ERR_POLICY_SIGNATURE_INVALID" };
  }

  const keys = keyMap(keyIdPath, publicKeyPath);
  const keyIds = [...keys.keys()].sort();
  if (parsed.canonicalization_version !== POLICY_CANONICALIZATION_VERSION) {
    return { ok: false, reason: "ERR_POLICY_SIGNATURE_INVALID" };
  }
  if (!Array.isArray(parsed.allowed_key_ids) || JSON.stringify([...parsed.allowed_key_ids].sort()) !== JSON.stringify(keyIds)) {
    return { ok: false, reason: "ERR_POLICY_SIGNATURE_INVALID" };
  }
  if (!Number.isInteger(parsed.required_signatures) || parsed.required_signatures < 1 || parsed.required_signatures > parsed.allowed_key_ids.length) {
    return { ok: false, reason: "ERR_POLICY_SIGNATURE_INVALID" };
  }

  const message = domainSeparatedMessage(parsed);
  const unique = new Set<string>();
  const used = new Set<string>();
  for (const signature of parsed.signatures) {
    if (!keys.has(signature.key_id)) {
      return { ok: false, reason: "ERR_POLICY_SIGNATURE_INVALID" };
    }
    const token = `${signature.key_id}:${signature.signature}`;
    if (unique.has(token)) {
      continue;
    }
    unique.add(token);
    const publicKeyPem = keys.get(signature.key_id)!;
    if (verify(null, message, createPublicKey(publicKeyPem), Buffer.from(signature.signature, "base64"))) {
      used.add(signature.key_id);
    }
  }
  if (used.size < parsed.required_signatures) {
    return { ok: false, reason: "ERR_POLICY_SIGNATURE_INVALID" };
  }
  return {
    ok: true,
    reason: "VERIFICATION_PASS",
    policy_hash: `sha256:${createHash("sha256").update(Buffer.from(canonicalize(signable(parsed)), "utf8")).digest("hex")}`,
    canonicalization_version: POLICY_CANONICALIZATION_VERSION,
    policy_key_ids_used: [...used].sort(),
    policy_signature_count: used.size
  };
}
