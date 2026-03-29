import { createHash, createPrivateKey, createPublicKey, sign, verify } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { ReceiptReasonCode } from "../runtime/reasonCodes.js";

const KEY_ID_PATH = "data/keys/key_id.txt";
const PUB_PATH = "data/keys/ed25519-public.pem";
export const POLICY_CANONICALIZATION_VERSION = "JCS-RFC8785-v1";
export const POLICY_SIGNATURE_DOMAIN_PREFIX = "RAM0NA_POLICY_V1";

type PolicyKeyRecord = {
  keyId: string;
  publicKeyPem: string;
};

export type VerifiedPolicyArtifactMeta = {
  policyHash: string;
  canonicalizationVersion: string;
  policyKeyIdsUsed: string[];
  policySignatureCount: number;
  immutableAllowedKeyIds: string[];
};

function fail(code: ReceiptReasonCode | string): never {
  throw new Error(code);
}

function sortedUniqueStrings(values: string[]): string[] {
  return [...new Set(values)].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

function sameStringSet(left: string[], right: string[]): boolean {
  const leftSorted = sortedUniqueStrings(left);
  const rightSorted = sortedUniqueStrings(right);
  if (leftSorted.length !== rightSorted.length) {
    return false;
  }
  for (let index = 0; index < leftSorted.length; index += 1) {
    if (leftSorted[index] !== rightSorted[index]) {
      return false;
    }
  }
  return true;
}

function assertValidUnicode(value: string): string {
  for (let index = 0; index < value.length; index += 1) {
    const codeUnit = value.charCodeAt(index);
    if (codeUnit >= 0xd800 && codeUnit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) {
        fail(ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED);
      }
      index += 1;
      continue;
    }
    if (codeUnit >= 0xdc00 && codeUnit <= 0xdfff) {
      fail(ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED);
    }
  }
  return value.normalize("NFC");
}

function canonicalizeNumber(value: number): string {
  if (!Number.isFinite(value)) {
    fail(ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED);
  }
  return JSON.stringify(value);
}

function scanString(raw: string, start: number): number {
  let index = start + 1;
  while (index < raw.length) {
    const char = raw[index];
    if (char === "\\") {
      index += 2;
      continue;
    }
    if (char === '"') {
      return index + 1;
    }
    index += 1;
  }
  fail("POLICY_BUNDLE_CORRUPTED");
}

function skipWhitespace(raw: string, index: number): number {
  while (index < raw.length && /\s/.test(raw[index])) {
    index += 1;
  }
  return index;
}

function scanLiteral(raw: string, index: number, literal: string): number {
  if (raw.slice(index, index + literal.length) !== literal) {
    fail("POLICY_BUNDLE_CORRUPTED");
  }
  return index + literal.length;
}

function scanNumber(raw: string, index: number): number {
  const match = /^-?(0|[1-9]\d*)(\.\d+)?([eE][+-]?\d+)?/.exec(raw.slice(index));
  if (!match) {
    fail("POLICY_BUNDLE_CORRUPTED");
  }
  return index + match[0].length;
}

function scanArray(raw: string, start: number): number {
  let index = skipWhitespace(raw, start + 1);
  if (raw[index] === "]") {
    return index + 1;
  }
  while (index < raw.length) {
    index = scanValue(raw, index);
    index = skipWhitespace(raw, index);
    if (raw[index] === ",") {
      index = skipWhitespace(raw, index + 1);
      continue;
    }
    if (raw[index] === "]") {
      return index + 1;
    }
    fail("POLICY_BUNDLE_CORRUPTED");
  }
  fail("POLICY_BUNDLE_CORRUPTED");
}

function scanObject(raw: string, start: number): number {
  let index = skipWhitespace(raw, start + 1);
  const seen = new Set<string>();
  if (raw[index] === "}") {
    return index + 1;
  }
  while (index < raw.length) {
    if (raw[index] !== '"') {
      fail("POLICY_BUNDLE_CORRUPTED");
    }
    const keyEnd = scanString(raw, index);
    const key = assertValidUnicode(JSON.parse(raw.slice(index, keyEnd)) as string);
    if (seen.has(key)) {
      fail(ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED);
    }
    seen.add(key);
    index = skipWhitespace(raw, keyEnd);
    if (raw[index] !== ":") {
      fail("POLICY_BUNDLE_CORRUPTED");
    }
    index = skipWhitespace(raw, index + 1);
    index = scanValue(raw, index);
    index = skipWhitespace(raw, index);
    if (raw[index] === ",") {
      index = skipWhitespace(raw, index + 1);
      continue;
    }
    if (raw[index] === "}") {
      return index + 1;
    }
    fail("POLICY_BUNDLE_CORRUPTED");
  }
  fail("POLICY_BUNDLE_CORRUPTED");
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

export function parsePolicyJsonStrict(raw: string): unknown {
  const end = scanValue(raw, 0);
  if (skipWhitespace(raw, end) !== raw.length) {
    fail("POLICY_BUNDLE_CORRUPTED");
  }
  return JSON.parse(raw);
}

export function canonicalizeJsonRfc8785(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "boolean") return value ? "true" : "false";
  if (typeof value === "number") return canonicalizeNumber(value);
  if (typeof value === "string") return JSON.stringify(assertValidUnicode(value));
  if (Array.isArray(value)) return `[${value.map((entry) => canonicalizeJsonRfc8785(entry)).join(",")}]`;
  if (typeof value !== "object") {
    fail(ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED);
  }

  const obj = value as Record<string, unknown>;
  const keys = Object.keys(obj)
    .map((key) => assertValidUnicode(key))
    .sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
  const fields: string[] = [];
  for (const key of keys) {
    const entry = obj[key];
    if (entry === undefined || typeof entry === "function" || typeof entry === "symbol") {
      fail(ReceiptReasonCode.ERR_POLICY_CANONICALIZATION_FAILED);
    }
    fields.push(`${JSON.stringify(key)}:${canonicalizeJsonRfc8785(entry)}`);
  }
  return `{${fields.join(",")}}`;
}

export function canonicalizeJsonRfc8785Bytes(value: unknown): Buffer {
  return Buffer.from(canonicalizeJsonRfc8785(value), "utf8");
}

export function sha256HexBytes(value: Buffer): string {
  return createHash("sha256").update(value).digest("hex");
}

function policySigningPayload(policy: unknown): Record<string, unknown> {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }
  const clone = JSON.parse(JSON.stringify(policy)) as Record<string, unknown>;
  delete clone.signatures;
  return clone;
}

export function policySignatureMessage(policy: unknown): Buffer {
  const canonicalBytes = canonicalizeJsonRfc8785Bytes(policySigningPayload(policy));
  return Buffer.concat([
    Buffer.from(POLICY_SIGNATURE_DOMAIN_PREFIX, "utf8"),
    Buffer.from([0]),
    canonicalBytes
  ]);
}

export function computePolicyHash(policy: unknown): string {
  return `sha256:${sha256HexBytes(canonicalizeJsonRfc8785Bytes(policySigningPayload(policy)))}`;
}

export function computePublicKeyId(publicKeyPem: string): string {
  return `sha256:${createHash("sha256").update(publicKeyPem, "utf8").digest("hex")}`;
}

export function readImmutablePolicyKeyMap(): Map<string, PolicyKeyRecord> {
  if (!existsSync(KEY_ID_PATH) || !existsSync(PUB_PATH)) {
    return new Map();
  }

  const publicKeyPem = readFileSync(PUB_PATH, "utf8");
  const declaredKeyIds = readFileSync(KEY_ID_PATH, "utf8")
    .split(/\r?\n/)
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  const uniqueKeyIds = sortedUniqueStrings(declaredKeyIds);
  if (uniqueKeyIds.length !== declaredKeyIds.length) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }
  if (uniqueKeyIds.length > 1) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }

  const computedKeyId = computePublicKeyId(publicKeyPem);
  if (uniqueKeyIds.length !== 1 || uniqueKeyIds[0] !== computedKeyId) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }

  const map = new Map<string, PolicyKeyRecord>();
  for (const keyId of uniqueKeyIds) {
    if (map.has(keyId)) {
      fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
    }
    const duplicateMaterial = [...map.values()].some((entry) => entry.publicKeyPem === publicKeyPem);
    if (duplicateMaterial) {
      fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
    }
    map.set(keyId, { keyId, publicKeyPem });
  }
  return map;
}

export function readAllowedPolicyKeyIds(): Set<string> {
  return new Set(readImmutablePolicyKeyMap().keys());
}

export function verifyPolicyArtifactSignatures(policy: unknown): VerifiedPolicyArtifactMeta {
  if (!policy || typeof policy !== "object" || Array.isArray(policy)) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }

  const keyMap = readImmutablePolicyKeyMap();
  const immutableAllowedKeyIds = [...keyMap.keys()].sort();
  if (immutableAllowedKeyIds.length === 0) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }

  const artifact = policy as Record<string, unknown>;
  if (artifact.canonicalization_version !== POLICY_CANONICALIZATION_VERSION) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }
  if (!Array.isArray(artifact.allowed_key_ids) || !artifact.allowed_key_ids.every((entry) => typeof entry === "string" && entry.length > 0)) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }
  const policyAllowedKeyIds = [...artifact.allowed_key_ids as string[]].sort();
  if (!sameStringSet(policyAllowedKeyIds, immutableAllowedKeyIds)) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }
  if (!Number.isInteger(artifact.required_signatures) || (artifact.required_signatures as number) < 1 || (artifact.required_signatures as number) > policyAllowedKeyIds.length) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }
  if (typeof artifact.key_set_version !== "string" || artifact.key_set_version.length === 0) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }
  if (!Array.isArray(artifact.signatures) || artifact.signatures.length === 0) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }

  const uniqueValidSignatures = new Set<string>();
  const policyKeyIdsUsed = new Set<string>();
  for (const signatureEntry of artifact.signatures) {
    if (!signatureEntry || typeof signatureEntry !== "object" || Array.isArray(signatureEntry)) {
      fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
    }
    const signature = signatureEntry as Record<string, unknown>;
    if (!sameStringSet(Object.keys(signature), ["algorithm", "key_id", "signature"])) {
      fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
    }
    if (typeof signature.key_id !== "string" || typeof signature.signature !== "string" || signature.algorithm !== "ed25519") {
      fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
    }

    const key = keyMap.get(signature.key_id);
    if (!key) {
      fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
    }

    const token = `${signature.key_id}:${signature.signature}`;
    if (uniqueValidSignatures.has(token)) {
      continue;
    }
    if (verifyPolicyCanonical(policy, signature.signature, key.publicKeyPem)) {
      uniqueValidSignatures.add(token);
      policyKeyIdsUsed.add(signature.key_id);
    }
  }

  if (uniqueValidSignatures.size < (artifact.required_signatures as number)) {
    fail(ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID);
  }

  return {
    policyHash: computePolicyHash(policy),
    canonicalizationVersion: POLICY_CANONICALIZATION_VERSION,
    policyKeyIdsUsed: [...policyKeyIdsUsed].sort(),
    policySignatureCount: uniqueValidSignatures.size,
    immutableAllowedKeyIds
  };
}

export function signPolicyCanonical(policy: unknown, privateKeyPem: string): { policy_hash: string; signature_b64: string } {
  const message = policySignatureMessage(policy);
  return {
    policy_hash: computePolicyHash(policy),
    signature_b64: sign(null, message, createPrivateKey(privateKeyPem)).toString("base64")
  };
}

export function verifyPolicyCanonical(policy: unknown, signatureB64: string, publicKeyPem: string): boolean {
  const message = policySignatureMessage(policy);
  return verify(null, message, createPublicKey(publicKeyPem), Buffer.from(signatureB64, "base64"));
}
