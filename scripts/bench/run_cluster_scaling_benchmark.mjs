import fs from "node:fs";
import autocannon from "autocannon";

const base = process.env.BENCH_BASE || "http://127.0.0.1:19190";
const outDir = process.env.BENCH_OUT || `C:/Users/hanna/mnde/reports/ram0na-cluster-benchmark-${new Date().toISOString().slice(0, 10)}`;
const writerMetricsPath = process.env.AUDIT_WRITER_METRICS || "C:/Users/hanna/mnde/acrl/data/audit_writer_metrics.json";
const body = fs.readFileSync("C:/Users/hanna/mnde/acrl/src/tools/demo_requests/allow.json", "utf8");
const sampleMs = Number(process.env.BENCH_SAMPLE_MS || 2000);
const includeSoak = (process.env.BENCH_INCLUDE_SOAK || "1") !== "0";
const profileFilter = (process.env.BENCH_PROFILES || "").split(",").map((s) => s.trim()).filter(Boolean);
const baselineSingleProcessRps = Number(process.env.BASELINE_SINGLE_RPS || 4819);

const endpoints = (process.env.BENCH_ENDPOINTS || "C_full")
  .split(",")
  .map((s) => s.trim())
  .filter(Boolean)
  .map((name) => {
    if (name === "A_static") return { name, path: "/v1/decide_static" };
    if (name === "B_policy") return { name, path: "/v1/decide_policy" };
    return { name: "C_full", path: "/v1/decide_full" };
  });

const profiles = [
  { name: "200c_60s", connections: 200, duration: 60 },
  { name: "200c_120s", connections: 200, duration: 120 },
  { name: "400c_120s", connections: 400, duration: 120 },
  { name: "800c_120s", connections: 800, duration: 120 },
  ...(includeSoak ? [{ name: "400c_900s_soak", connections: 400, duration: 900 }] : [])
].filter((p) => profileFilter.length === 0 || profileFilter.includes(p.name));

if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });

function p95(lat) {
  if (typeof lat.p95 === "number") return lat.p95;
  if (typeof lat.p90 === "number" && typeof lat.p97_5 === "number") {
    return lat.p90 + ((lat.p97_5 - lat.p90) * (5 / 7.5));
  }
  return null;
}

function parsePromCounters(text) {
  const out = { refusals: {}, requests: {} };
  const lines = text.split(/\r?\n/);
  for (const line of lines) {
    if (line.startsWith("ram0na_refusals_total{")) {
      const m = line.match(/reason="([^"]+)"\}\s+([0-9.]+)/);
      if (m) out.refusals[m[1]] = Number(m[2]);
    }
    if (line.startsWith("ram0na_requests_total{")) {
      const m = line.match(/action="([^"]+)",result="([^"]+)"\}\s+([0-9.]+)/);
      if (m) out.requests[`${m[1]}|${m[2]}`] = Number(m[3]);
    }
  }
  return out;
}

function mapDelta(before, after) {
  const keys = new Set([...Object.keys(before || {}), ...Object.keys(after || {})]);
  const out = {};
  for (const k of keys) {
    out[k] = Number(((after?.[k] || 0) - (before?.[k] || 0)).toFixed(3));
  }
  return out;
}

function percentile(values, p) {
  if (!values.length) return null;
  const s = [...values].sort((a, b) => a - b);
  const idx = Math.min(s.length - 1, Math.max(0, Math.floor((p / 100) * (s.length - 1))));
  return s[idx];
}

function stats(values) {
  if (!values.length) return { p50: null, p95: null, p99: null, max: null };
  return {
    p50: percentile(values, 50),
    p95: percentile(values, 95),
    p99: percentile(values, 99),
    max: Math.max(...values)
  };
}

async function fetchJson(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.json();
}

async function fetchText(url) {
  const res = await fetch(url);
  if (!res.ok) throw new Error(`HTTP_${res.status}`);
  return res.text();
}

function readWriterMetrics() {
  try {
    return JSON.parse(fs.readFileSync(writerMetricsPath, "utf8"));
  } catch {
    return null;
  }
}

async function captureSample() {
  const [diag, metricsText] = await Promise.all([
    fetchJson(`${base}/diag/perf`).catch(() => null),
    fetchText(`${base}/metrics`).catch(() => "")
  ]);
  const prom = metricsText ? parsePromCounters(metricsText) : { refusals: {}, requests: {} };
  return {
    ts: new Date().toISOString(),
    diag,
    prom,
    writer: readWriterMetrics()
  };
}

function runAutocannonWithSampling(opts) {
  return new Promise((resolve, reject) => {
    const samples = [];
    const inst = autocannon(opts);
    const timer = setInterval(async () => {
      const s = await captureSample();
      samples.push(s);
    }, sampleMs);

    inst.on("done", async (result) => {
      clearInterval(timer);
      samples.push(await captureSample());
      resolve({ result, samples });
    });

    inst.on("error", (err) => {
      clearInterval(timer);
      reject(err);
    });
  });
}

const expectedPersistByEndpoint = {};

const summary = {
  generated_at: new Date().toISOString(),
  base,
  sample_ms: sampleMs,
  endpoints: {},
  cluster_efficiency_report: {},
  reconciliation_report: {}
};

for (const ep of endpoints) {
  expectedPersistByEndpoint[ep.name] = 0;
  summary.endpoints[ep.name] = {};

  for (const p of profiles) {
    const pre = await captureSample();
    const { result: r, samples } = await runAutocannonWithSampling({
      url: `${base}${ep.path}`,
      method: "POST",
      connections: p.connections,
      duration: p.duration,
      headers: { "content-type": "application/json" },
      body,
      timeout: 10
    });
    const post = samples[samples.length - 1] || (await captureSample());

    const workerIds = Array.from(new Set(
      samples.map((s) => s.diag?.worker_id).filter(Boolean)
    ));

    const rssByWorker = {};
    const cpuPctByWorker = {};
    const lagP99ByWorker = {};

    const workerSeries = new Map();
    for (const s of samples) {
      const wid = s.diag?.worker_id;
      if (!wid) continue;
      if (!workerSeries.has(wid)) workerSeries.set(wid, []);
      workerSeries.get(wid).push(s);
    }

    for (const [wid, series] of workerSeries.entries()) {
      const rssVals = series.map((x) => x.diag?.memory?.rss).filter((x) => typeof x === "number");
      const lagVals = series.map((x) => x.diag?.event_loop_lag_ms?.p99).filter((x) => typeof x === "number");
      rssByWorker[wid] = rssVals.length ? Number((rssVals[rssVals.length - 1] / (1024 * 1024)).toFixed(2)) : null;
      lagP99ByWorker[wid] = lagVals.length ? Number(stats(lagVals).p99.toFixed(3)) : null;

      if (series.length >= 2) {
        const first = series[0];
        const last = series[series.length - 1];
        const elapsedSec = Math.max(0.001, (new Date(last.ts).getTime() - new Date(first.ts).getTime()) / 1000);
        const cpuFirst = (first.diag?.cpu?.user || 0) + (first.diag?.cpu?.system || 0);
        const cpuLast = (last.diag?.cpu?.user || 0) + (last.diag?.cpu?.system || 0);
        const cpuDeltaSec = Math.max(0, (cpuLast - cpuFirst) / 1e6);
        cpuPctByWorker[wid] = Number(((cpuDeltaSec / elapsedSec) * 100).toFixed(2));
      } else {
        cpuPctByWorker[wid] = null;
      }
    }

    const queueDepthVals = samples
      .map((s) => s.diag?.audit?.depth)
      .filter((x) => typeof x === "number");
    const writerQueueVals = samples
      .map((s) => s.writer?.queue_depth)
      .filter((x) => typeof x === "number");

    const refusalDelta = mapDelta(pre.prom.refusals, post.prom.refusals);

    const expectedPersist = Math.max(0, Number((r.requests.total || 0) - (r.non2xx || 0) - (r.errors || 0)));
    expectedPersistByEndpoint[ep.name] += expectedPersist;

    const record = {
      requests_per_sec: Number((r.requests.average || 0).toFixed(2)),
      requests_total: Number(r.requests.total || 0),
      p50_ms: Number((r.latency.p50 || 0).toFixed(2)),
      p95_ms: p95(r.latency),
      p99_ms: Number((r.latency.p99 || 0).toFixed(2)),
      errors: Number(r.errors || 0),
      non2xx: Number(r.non2xx || 0),
      timeouts: Number(r.timeouts || 0),
      refusal_by_code_delta: refusalDelta,
      runtime: {
        workers_observed: workerIds.length,
        worker_ids: workerIds,
        cpu_pct_by_worker: cpuPctByWorker,
        rss_mb_by_worker: rssByWorker,
        event_loop_lag_p99_ms_by_worker: lagP99ByWorker,
        event_loop_lag_p99_ms: stats(samples
          .map((s) => s.diag?.event_loop_lag_ms?.p99)
          .filter((x) => typeof x === "number"))
      },
      audit: {
        queue_depth: stats(queueDepthVals),
        writer_queue_depth: stats(writerQueueVals),
        ingest_rate_rps: post.writer?.ingest_rate_rps ?? null,
        persist_rate_rps: post.writer?.persist_rate_rps ?? null,
        ingest_rate_bps: post.writer?.ingest_rate_bps ?? null,
        persist_rate_bps: post.writer?.persist_rate_bps ?? null,
        batch_records: post.writer?.batch_records ?? null,
        batch_bytes: post.writer?.batch_bytes ?? null,
        flush_latency_ms: post.writer?.flush_latency_ms ?? null,
        fsync_latency_ms: post.writer?.fsync_latency_ms ?? null,
        writer_healthy: post.writer?.healthy ?? null
      }
    };

    summary.endpoints[ep.name][p.name] = record;
    fs.writeFileSync(`${outDir}/${ep.name}_${p.name}.autocannon.json`, JSON.stringify(r, null, 2));
    fs.writeFileSync(`${outDir}/${ep.name}_${p.name}.samples.json`, JSON.stringify(samples, null, 2));
  }
}

const c = summary.endpoints.C_full || {};
for (const [profileName, row] of Object.entries(c)) {
  const workersObserved = Number(row.runtime?.workers_observed || 1);
  const expectedLinear = baselineSingleProcessRps * workersObserved;
  summary.cluster_efficiency_report[profileName] = {
    baseline_single_process_rps: baselineSingleProcessRps,
    workers_observed: workersObserved,
    expected_linear_rps: Number(expectedLinear.toFixed(2)),
    actual_rps: row.requests_per_sec,
    scaling_efficiency_pct: Number(((row.requests_per_sec / Math.max(1, expectedLinear)) * 100).toFixed(2))
  };
}

const finalWriter = readWriterMetrics();
summary.reconciliation_report = {
  expected_persisted_records_by_endpoint: expectedPersistByEndpoint,
  writer_total_persisted: finalWriter?.total_persisted ?? null,
  writer_total_received: finalWriter?.total_received ?? null,
  writer_healthy: finalWriter?.healthy ?? null
};

const outPath = `${outDir}/summary.json`;
fs.writeFileSync(outPath, JSON.stringify(summary, null, 2));
console.log(`WROTE ${outPath}`);
