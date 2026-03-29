import {
  mkdirSync,
  existsSync,
  writeFileSync,
  openSync,
  writeSync,
  fsyncSync,
  closeSync
} from "node:fs";
import { dirname } from "node:path";
import net from "node:net";
import process from "node:process";
import { decodeAuditFrames, parseWireAuditRecord, orderingCompare, crc32 } from "./frame.js";

const AUDIT_HOST = process.env.RAM0NA_AUDIT_HOST || "127.0.0.1";
const AUDIT_PORT = Number(process.env.RAM0NA_AUDIT_PORT || 19790);
const OUT_PATH = process.env.RAM0NA_AUDIT_BINLOG || "data/audit.binlog";
const METRICS_PATH = process.env.RAM0NA_AUDIT_WRITER_METRICS || "data/audit_writer_metrics.json";
const BATCH_RECORDS = Number(process.env.RAM0NA_AUDIT_WRITER_BATCH_RECORDS || 1024);
const BATCH_BYTES = Number(process.env.RAM0NA_AUDIT_WRITER_BATCH_BYTES || (4 * 1024 * 1024));
const FLUSH_MS = Number(process.env.RAM0NA_AUDIT_WRITER_FLUSH_MS || 10);
const WRITER_MAX_QUEUE = Number(process.env.RAM0NA_AUDIT_WRITER_MAX_QUEUE || 250000);
const DURABILITY_MODE = process.env.RAM0NA_AUDIT_DURABILITY || "none"; // none | flush | interval
const FSYNC_INTERVAL_FLUSHES = Number(process.env.RAM0NA_AUDIT_FSYNC_INTERVAL_FLUSHES || 10);

if (!existsSync(dirname(OUT_PATH))) mkdirSync(dirname(OUT_PATH), { recursive: true });
if (!existsSync(dirname(METRICS_PATH))) mkdirSync(dirname(METRICS_PATH), { recursive: true });

type InRecord = {
  payload: Buffer;
  key: { node_id: string; epoch_id: string; worker_id: string; seq_no: number };
};

const queue: InRecord[] = [];
let queueBytes = 0;
let maxQueueDepth = 0;
let maxQueueBytes = 0;
let totalPersisted = 0;
let totalReceived = 0;
let totalReceivedBytes = 0;
let totalPersistedBytes = 0;
let lastFlushMs = 0;
let flushCount = 0;
let lastFsyncMs = 0;
let fsyncCount = 0;
let writerHealthy = true;
let writerError: string | null = null;

const queueDepthSamples: number[] = [];
const batchRecordsSamples: number[] = [];
const batchBytesSamples: number[] = [];
const flushLatencySamples: number[] = [];
const fsyncLatencySamples: number[] = [];
const SAMPLE_CAP = 4096;

let prevTickTs = Date.now();
let prevTotalReceived = 0;
let prevTotalPersisted = 0;
let prevTotalReceivedBytes = 0;
let prevTotalPersistedBytes = 0;

function pushSample(arr: number[], value: number) {
  arr.push(value);
  if (arr.length > SAMPLE_CAP) arr.shift();
}

function percentileFrom(arr: number[], p: number) {
  if (arr.length === 0) return 0;
  const sorted = [...arr].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((p / 100) * (sorted.length - 1))));
  return sorted[idx];
}

function stats(arr: number[]) {
  if (arr.length === 0) return { p50: 0, p95: 0, p99: 0, max: 0 };
  return {
    p50: percentileFrom(arr, 50),
    p95: percentileFrom(arr, 95),
    p99: percentileFrom(arr, 99),
    max: Math.max(...arr)
  };
}

const fd = openSync(OUT_PATH, "a");

function maybeFsync() {
  if (DURABILITY_MODE === "none") return;
  const shouldFsync = DURABILITY_MODE === "flush"
    || (DURABILITY_MODE === "interval" && (flushCount % Math.max(1, FSYNC_INTERVAL_FLUSHES) === 0));
  if (!shouldFsync) return;
  const start = Date.now();
  fsyncSync(fd);
  lastFsyncMs = Date.now() - start;
  fsyncCount += 1;
  pushSample(fsyncLatencySamples, lastFsyncMs);
}

function persistBatch() {
  if (queue.length === 0) return;
  const start = Date.now();

  const batch: InRecord[] = [];
  let bytes = 0;
  while (queue.length > 0 && batch.length < BATCH_RECORDS && bytes < BATCH_BYTES) {
    const rec = queue.shift()!;
    batch.push(rec);
    bytes += rec.payload.length + 8;
    queueBytes -= rec.payload.length;
  }

  batch.sort((a, b) => orderingCompare(a.key, b.key));

  const chunks: Buffer[] = [];
  for (const rec of batch) {
    const len = rec.payload.length >>> 0;
    const frame = Buffer.allocUnsafe(4 + len + 4);
    frame.writeUInt32LE(len, 0);
    rec.payload.copy(frame, 4);
    frame.writeUInt32LE(crc32(rec.payload), 4 + len);
    chunks.push(frame);
  }

  const out = Buffer.concat(chunks);
  writeSync(fd, out);
  totalPersisted += batch.length;
  totalPersistedBytes += out.length;
  flushCount += 1;

  maybeFsync();

  lastFlushMs = Date.now() - start;
  pushSample(batchRecordsSamples, batch.length);
  pushSample(batchBytesSamples, out.length);
  pushSample(flushLatencySamples, lastFlushMs);
  pushSample(queueDepthSamples, queue.length);
}

function writerMetrics() {
  const now = Date.now();
  const elapsedSec = Math.max(0.001, (now - prevTickTs) / 1000);
  const ingestDelta = totalReceived - prevTotalReceived;
  const persistDelta = totalPersisted - prevTotalPersisted;
  const ingestBytesDelta = totalReceivedBytes - prevTotalReceivedBytes;
  const persistBytesDelta = totalPersistedBytes - prevTotalPersistedBytes;

  prevTickTs = now;
  prevTotalReceived = totalReceived;
  prevTotalPersisted = totalPersisted;
  prevTotalReceivedBytes = totalReceivedBytes;
  prevTotalPersistedBytes = totalPersistedBytes;

  return {
    ts: new Date().toISOString(),
    healthy: writerHealthy,
    error: writerError,
    durability_mode: DURABILITY_MODE,
    queue_depth: queue.length,
    queue_bytes: queueBytes,
    queue_depth_stats: stats(queueDepthSamples),
    max_queue_depth: maxQueueDepth,
    max_queue_bytes: maxQueueBytes,
    total_received: totalReceived,
    total_received_bytes: totalReceivedBytes,
    total_persisted: totalPersisted,
    total_persisted_bytes: totalPersistedBytes,
    ingest_rate_rps: Number((ingestDelta / elapsedSec).toFixed(2)),
    persist_rate_rps: Number((persistDelta / elapsedSec).toFixed(2)),
    ingest_rate_bps: Number((ingestBytesDelta / elapsedSec).toFixed(2)),
    persist_rate_bps: Number((persistBytesDelta / elapsedSec).toFixed(2)),
    flush_count: flushCount,
    flush_latency_ms: {
      last: lastFlushMs,
      ...stats(flushLatencySamples)
    },
    fsync_count: fsyncCount,
    fsync_latency_ms: {
      last: lastFsyncMs,
      ...stats(fsyncLatencySamples)
    },
    batch_records: {
      target: BATCH_RECORDS,
      ...stats(batchRecordsSamples)
    },
    batch_bytes: {
      target: BATCH_BYTES,
      ...stats(batchBytesSamples)
    },
    flush_ms_target: FLUSH_MS,
    writer_max_queue: WRITER_MAX_QUEUE
  };
}

setInterval(() => {
  try {
    writerHealthy = true;
    writerError = null;
    persistBatch();
    writeFileSync(METRICS_PATH, JSON.stringify(writerMetrics()));
  } catch (err) {
    writerHealthy = false;
    writerError = (err as Error).message;
    writeFileSync(METRICS_PATH, JSON.stringify(writerMetrics()));
  }
}, FLUSH_MS);

const server = net.createServer((socket) => {
  let rest = Buffer.alloc(0);

  socket.on("data", (chunk: Buffer | string) => {
    try {
      const chunkBuf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk);
      const parsed = decodeAuditFrames(Buffer.concat([rest, chunkBuf]));
      rest = Buffer.from(parsed.rest);
      for (const payload of parsed.frames) {
        if (queue.length >= WRITER_MAX_QUEUE) {
          writerHealthy = false;
          writerError = "AUDIT_WRITER_QUEUE_OVERFLOW";
          socket.destroy(new Error("AUDIT_WRITER_QUEUE_OVERFLOW"));
          return;
        }
        const rec = parseWireAuditRecord(payload);
        queue.push({ payload, key: rec });
        queueBytes += payload.length;
        totalReceived += 1;
        totalReceivedBytes += payload.length + 8;
      }
      if (queue.length > maxQueueDepth) maxQueueDepth = queue.length;
      if (queueBytes > maxQueueBytes) maxQueueBytes = queueBytes;
      pushSample(queueDepthSamples, queue.length);
    } catch (err) {
      writerHealthy = false;
      writerError = (err as Error).message;
      socket.destroy(err as Error);
    }
  });

  socket.on("error", () => {
    // connection-specific error handled above
  });
});

process.on("exit", () => {
  try {
    persistBatch();
  } catch {}
  try {
    closeSync(fd);
  } catch {}
});

server.listen(AUDIT_PORT, AUDIT_HOST, () => {
  console.log(JSON.stringify({
    mode: "AUDIT_WRITER",
    host: AUDIT_HOST,
    port: AUDIT_PORT,
    out: OUT_PATH,
    batch_records: BATCH_RECORDS,
    batch_bytes: BATCH_BYTES,
    flush_ms: FLUSH_MS,
    durability: DURABILITY_MODE
  }));
});
