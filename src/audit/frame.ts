import { createHash } from "node:crypto";

const CRC32_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let j = 0; j < 8; j += 1) {
      c = ((c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1)) >>> 0;
    }
    t[i] = c >>> 0;
  }
  return t;
})();

export type AuditOrderingKey = {
  node_id: string;
  epoch_id: string;
  worker_id: string;
  seq_no: number;
};

export type WireAuditRecord = AuditOrderingKey & {
  ts: string;
  prev_hash: string;
  request_hash: string;
  decision_hash: string;
  allow: boolean;
  reason: string;
  policy_version: string;
  ssig?: string;
  signature_b64: string;
  entry_hash: string;
};

export function stableJson(v: unknown): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(stableJson).join(",")}]`;
  const obj = v as Record<string, unknown>;
  return `{${Object.keys(obj).sort().map((k) => `${JSON.stringify(k)}:${stableJson(obj[k])}`).join(",")}}`;
}

export function sha256Hex(s: string): string {
  return createHash("sha256").update(s).digest("hex");
}

export function crc32(buf: Buffer): number {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = CRC32_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

export function encodeAuditFrame(record: WireAuditRecord): Buffer {
  const payload = Buffer.from(stableJson(record), "utf8");
  const len = payload.length >>> 0;
  const check = crc32(payload) >>> 0;
  const out = Buffer.allocUnsafe(4 + len + 4);
  out.writeUInt32LE(len, 0);
  payload.copy(out, 4);
  out.writeUInt32LE(check, 4 + len);
  return out;
}

export function decodeAuditFrames(buffer: Buffer): { frames: Buffer[]; rest: Buffer } {
  let off = 0;
  const frames: Buffer[] = [];

  while (off + 8 <= buffer.length) {
    const len = buffer.readUInt32LE(off);
    if (len > 10 * 1024 * 1024) break;
    if (off + 4 + len + 4 > buffer.length) break;
    const payload = buffer.subarray(off + 4, off + 4 + len);
    const got = buffer.readUInt32LE(off + 4 + len);
    const exp = crc32(payload);
    if (got !== exp) {
      throw new Error("AUDIT_FRAME_CHECKSUM_MISMATCH");
    }
    frames.push(payload);
    off += 4 + len + 4;
  }

  return { frames, rest: buffer.subarray(off) };
}

export function parseWireAuditRecord(payload: Buffer): WireAuditRecord {
  const parsed = JSON.parse(payload.toString("utf8")) as WireAuditRecord;
  if (!parsed || typeof parsed !== "object") throw new Error("AUDIT_RECORD_INVALID");
  if (typeof parsed.node_id !== "string") throw new Error("AUDIT_RECORD_NODE_ID_INVALID");
  if (typeof parsed.epoch_id !== "string") throw new Error("AUDIT_RECORD_EPOCH_ID_INVALID");
  if (typeof parsed.worker_id !== "string") throw new Error("AUDIT_RECORD_WORKER_ID_INVALID");
  if (!Number.isInteger(parsed.seq_no) || parsed.seq_no < 1) throw new Error("AUDIT_RECORD_SEQ_INVALID");
  if (typeof parsed.request_hash !== "string") throw new Error("AUDIT_RECORD_REQUEST_HASH_INVALID");
  if (typeof parsed.decision_hash !== "string") throw new Error("AUDIT_RECORD_DECISION_HASH_INVALID");
  if (typeof parsed.entry_hash !== "string") throw new Error("AUDIT_RECORD_ENTRY_HASH_INVALID");
  return parsed;
}

export function orderingCompare(a: AuditOrderingKey, b: AuditOrderingKey): number {
  if (a.node_id !== b.node_id) return a.node_id < b.node_id ? -1 : 1;
  if (a.epoch_id !== b.epoch_id) return a.epoch_id < b.epoch_id ? -1 : 1;
  if (a.worker_id !== b.worker_id) return a.worker_id < b.worker_id ? -1 : 1;
  return a.seq_no - b.seq_no;
}
