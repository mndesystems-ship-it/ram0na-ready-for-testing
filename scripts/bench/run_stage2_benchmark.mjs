import fs from "node:fs";
import autocannon from "autocannon";

const base = process.env.BENCH_BASE || "http://127.0.0.1:19190";
const outDir = process.env.BENCH_OUT || "C:/Users/hanna/mnde/reports/ram0na-stage2-benchmark-2026-03-10";
const writerMetricsPath = process.env.AUDIT_WRITER_METRICS || "C:/Users/hanna/mnde/acrl/data/audit_writer_metrics.json";
const body = fs.readFileSync("C:/Users/hanna/mnde/acrl/src/tools/demo_requests/allow.json", "utf8");

const profiles = [
  { name: "200c_60s", connections: 200, duration: 60 },
  { name: "200c_120s", connections: 200, duration: 120 },
  { name: "400c_120s", connections: 400, duration: 120 },
  { name: "800c_120s", connections: 800, duration: 120 },
  { name: "400c_900s_soak", connections: 400, duration: 900 }
];

const endpoints = [
  { name: "A_static", path: "/v1/decide_static" },
  { name: "B_policy", path: "/v1/decide_policy" },
  { name: "C_full", path: "/v1/decide_full" }
];

if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });

function runAuto(opts) {
  return new Promise((resolve, reject) => {
    const inst = autocannon(opts);
    inst.on("done", resolve);
    inst.on("error", reject);
  });
}

function p95(lat) {
  if (typeof lat.p95 === "number") return lat.p95;
  if (typeof lat.p90 === "number" && typeof lat.p97_5 === "number") {
    return lat.p90 + ((lat.p97_5 - lat.p90) * (5 / 7.5));
  }
  return null;
}

async function perfSnapshot() {
  const diag = await fetch(`${base}/diag/perf`).then((r) => r.json()).catch(() => null);
  let writer = null;
  try {
    writer = JSON.parse(fs.readFileSync(writerMetricsPath, "utf8"));
  } catch {}
  return { diag, writer };
}

const summary = {
  generated_at: new Date().toISOString(),
  base,
  endpoints: {}
};

for (const ep of endpoints) {
  summary.endpoints[ep.name] = {};
  for (const p of profiles) {
    const r = await runAuto({
      url: `${base}${ep.path}`,
      method: "POST",
      connections: p.connections,
      duration: p.duration,
      headers: { "content-type": "application/json" },
      body,
      timeout: 10
    });
    const snap = await perfSnapshot();
    summary.endpoints[ep.name][p.name] = {
      requests_per_sec: Number((r.requests.average || 0).toFixed(2)),
      p50_ms: Number((r.latency.p50 || 0).toFixed(2)),
      p95_ms: p95(r.latency),
      p99_ms: Number((r.latency.p99 || 0).toFixed(2)),
      errors: Number(r.errors || 0),
      non2xx: Number(r.non2xx || 0),
      timeouts: Number(r.timeouts || 0),
      event_loop_lag_p99_ms: snap.diag?.event_loop_lag_ms?.p99 ?? null,
      signer_queue_depth: snap.diag?.signer?.queueDepth ?? null,
      audit_queue_depth: snap.diag?.audit?.depth ?? null,
      audit_queue_level: snap.diag?.audit?.level ?? null,
      audit_writer_queue_depth: snap.writer?.queue_depth ?? null,
      audit_writer_last_flush_ms: snap.writer?.last_flush_ms ?? null,
      audit_writer_total_persisted: snap.writer?.total_persisted ?? null
    };
    fs.writeFileSync(`${outDir}/${ep.name}_${p.name}.autocannon.json`, JSON.stringify(r, null, 2));
  }
}

const outPath = `${outDir}/summary.json`;
fs.writeFileSync(outPath, JSON.stringify(summary, null, 2));
console.log(`WROTE ${outPath}`);
