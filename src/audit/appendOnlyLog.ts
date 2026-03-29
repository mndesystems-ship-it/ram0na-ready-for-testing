import net from "node:net";
import { SignedToken } from "../crypto/sign.js";
import { AuditOrderingKey, WireAuditRecord, encodeAuditFrame, stableJson, sha256Hex } from "./frame.js";

const AUDIT_HOST = process.env.RAM0NA_AUDIT_HOST || "127.0.0.1";
const AUDIT_PORT = Number(process.env.RAM0NA_AUDIT_PORT || 19790);
const QUEUE_MAX = Number(process.env.RAM0NA_AUDIT_QUEUE_MAX || 50000);
const WARNING_PCT = Number(process.env.RAM0NA_AUDIT_WARN_PCT || 70);
const SHED_PCT = Number(process.env.RAM0NA_AUDIT_SHED_PCT || 85);
const HARD_PCT = Number(process.env.RAM0NA_AUDIT_HARD_PCT || 95);
const FLUSH_MS = Number(process.env.RAM0NA_AUDIT_CLIENT_FLUSH_MS || 5);
const SEND_BATCH_MAX = Number(process.env.RAM0NA_AUDIT_CLIENT_BATCH_MAX || 1024);

export type AuditEntry = {
  ts: string;
  prev_hash: string;
  request_hash: string;
  decision_hash: string;
  allow: boolean;
  reason: string;
  policy_version: string;
  ssig?: string;
  signed: SignedToken;
  entry_hash: string;
};

export type AuditHook = (entry: AuditEntry) => Promise<void> | void;

type QueuedFrame = {
  frame: Buffer;
  entry: AuditEntry;
};

export type AuditAppendResult =
  | { ok: true; entry_hash: string }
  | { ok: false; reason: "AUDIT_QUEUE_FULL" | "AUDIT_QUEUE_SHEDDING" | "AUDIT_WRITER_UNHEALTHY" | "AUDIT_IPC_UNAVAILABLE" };

type AuditClientOptions = {
  nodeId: string;
  epochId: string;
  workerId: string;
};

const hooks: AuditHook[] = [];
const queue: QueuedFrame[] = [];
let initialized = false;
let lastHash = "GENESIS";
let writerHealthy = false;
let ipcAvailable = false;
let socket: net.Socket | null = null;
let workerKey: AuditOrderingKey | null = null;
let seqNo = 0;

function level(depth: number, cap: number) {
  const pct = (depth / Math.max(cap, 1)) * 100;
  if (pct >= HARD_PCT) return "hard";
  if (pct >= SHED_PCT) return "shed";
  if (pct >= WARNING_PCT) return "warn";
  return "ok";
}

function connectIpc() {
  socket = net.createConnection({ host: AUDIT_HOST, port: AUDIT_PORT });
  socket.unref();
  socket.on("connect", () => {
    ipcAvailable = true;
    writerHealthy = true;
  });
  socket.on("error", () => {
    ipcAvailable = false;
    writerHealthy = false;
    try { socket?.destroy(); } catch {}
    setTimeout(connectIpc, 500).unref();
  });
  socket.on("close", () => {
    ipcAvailable = false;
    writerHealthy = false;
    setTimeout(connectIpc, 500).unref();
  });
}

function ensureInitialized() {
  if (initialized) return;
  connectIpc();
  setInterval(() => {
    if (!ipcAvailable || !socket || queue.length === 0) return;
    const batch = queue.splice(0, SEND_BATCH_MAX);
    const payload = Buffer.concat(batch.map((x) => x.frame));
    try {
      socket.write(payload);
      for (const item of batch) {
        for (const hook of hooks) {
          Promise.resolve(hook(item.entry)).catch(() => {});
        }
      }
    } catch {
      queue.unshift(...batch);
      ipcAvailable = false;
      writerHealthy = false;
    }
  }, FLUSH_MS).unref();
  initialized = true;
}

export function initAuditClient(opts: AuditClientOptions) {
  workerKey = {
    node_id: opts.nodeId,
    epoch_id: opts.epochId,
    worker_id: opts.workerId,
    seq_no: 0
  };
  ensureInitialized();
}

export function getAuditQueueState() {
  const lv = level(queue.length, QUEUE_MAX);
  return {
    depth: queue.length,
    capacity: QUEUE_MAX,
    healthy: writerHealthy,
    ipc_available: ipcAvailable,
    level: lv,
    thresholds: {
      warning_pct: WARNING_PCT,
      shedding_pct: SHED_PCT,
      hard_pct: HARD_PCT
    }
  };
}

export function registerAuditHook(hook: AuditHook) {
  hooks.push(hook);
}

export function appendDecision(entry: {
  request_hash: string;
  decision_hash: string;
  entry_hash: string;
  allow: boolean;
  reason: string;
  policy_version: string;
  ssig?: string;
  signed: SignedToken;
}): AuditAppendResult {
  ensureInitialized();

  if (!ipcAvailable) return { ok: false, reason: "AUDIT_IPC_UNAVAILABLE" };
  if (!writerHealthy) return { ok: false, reason: "AUDIT_WRITER_UNHEALTHY" };

  const lv = level(queue.length, QUEUE_MAX);
  if (lv === "hard") return { ok: false, reason: "AUDIT_QUEUE_FULL" };
  if (lv === "shed") return { ok: false, reason: "AUDIT_QUEUE_SHEDDING" };

  if (!workerKey) {
    workerKey = {
      node_id: process.env.RAM0NA_NODE_ID || "node-local",
      epoch_id: process.env.RAM0NA_EPOCH_ID || "epoch-local",
      worker_id: String(process.pid),
      seq_no: 0
    };
  }

  const prev_hash = lastHash;
  const ts = new Date().toISOString();
  seqNo += 1;

  const chainRecord = {
    ts,
    prev_hash,
    entry_hash: entry.entry_hash,
    ...(entry.ssig ? { ssig: entry.ssig } : {}),
    signature: entry.signed.signature.sig_b64,
    node_id: workerKey.node_id,
    epoch_id: workerKey.epoch_id,
    worker_id: workerKey.worker_id,
    seq_no: seqNo
  };
  lastHash = "sha256:" + sha256Hex(stableJson(chainRecord));

  const fullEntry: AuditEntry = {
    ts,
    prev_hash,
    ...entry
  };

  const wire: WireAuditRecord = {
    node_id: workerKey.node_id,
    epoch_id: workerKey.epoch_id,
    worker_id: workerKey.worker_id,
    seq_no: seqNo,
    ts,
    prev_hash,
    request_hash: entry.request_hash,
    decision_hash: entry.decision_hash,
    allow: entry.allow,
    reason: entry.reason,
    policy_version: entry.policy_version,
    ...(entry.ssig ? { ssig: entry.ssig } : {}),
    signature_b64: entry.signed.signature.sig_b64,
    entry_hash: entry.entry_hash
  };

  queue.push({ frame: encodeAuditFrame(wire), entry: fullEntry });
  return { ok: true, entry_hash: entry.entry_hash };
}

export function flushAuditQueueSync() {
  if (!socket || !ipcAvailable || queue.length === 0) return;
  const payload = Buffer.concat(queue.map((x) => x.frame));
  queue.length = 0;
  try {
    socket.write(payload);
  } catch {
    // best-effort on shutdown
  }
}
