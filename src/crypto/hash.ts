import { createHash } from "node:crypto";

export function stableJson(v: any): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(stableJson).join(",") + "]";
  return "{" + Object.keys(v)
    .sort()
    .map(k => JSON.stringify(k) + ":" + stableJson(v[k]))
    .join(",") + "}";
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value).digest("hex");
}

export function canonicalizeRawInput(v: unknown): string {
  return stableJson(v);
}

export function sha256HexStableJson(v: unknown): string {
  return sha256Hex(canonicalizeRawInput(v));
}

export function computeDecisionHash(input: {
  request_hash: string;
  decision: "ALLOW" | "REJECT";
  reason: string;
  policy_version: string;
  policy_hash: string;
  canonicalization_version: string;
  policy_key_ids_used: string[];
  policy_signature_count: number;
  usd_per_gpu_hour: number;
  usd_per_cpu_hour: number;
  usd_per_gb_ram_hour: number;
  total_cost_usd: number;
  allowed_cost_usd: number;
  prevented_cost_usd: number;
}): string {
  return `sha256:${sha256Hex(stableJson(input))}`;
}

export function computeEntryHash(input: {
  request_hash: string;
  decision_hash: string;
}): string {
  return `sha256:${sha256Hex(stableJson(input))}`;
}
