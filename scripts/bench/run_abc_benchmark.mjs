import fs from "node:fs";
import path from "node:path";
import { spawn } from "node:child_process";
import autocannon from "autocannon";

const ROOT = "C:/Users/hanna/mnde/acrl";
const OUT = "C:/Users/hanna/mnde/reports/ram0na-abc-benchmark-2026-03-10";
const POLICY_PATH = `${ROOT}/src/policy/policy.json`;
const BODY = fs.readFileSync(`${ROOT}/src/tools/demo_requests/allow.json`, "utf8");

const profiles = [
  { name: "200c_60s", connections: 200, duration: 60 },
  { name: "200c_120s", connections: 200, duration: 120 },
  { name: "400c_120s", connections: 400, duration: 120 },
  { name: "800c_120s", connections: 800, duration: 120 }
];

const endpoints = [
  { name: "A_static", path: "/v1/decide_static" },
  { name: "B_policy", path: "/v1/decide_policy" },
  { name: "C_full", path: "/v1/decide_full" }
];

function sleep(ms) { return new Promise((r) => setTimeout(r, ms)); }

async function waitHealth(port) {
  for (let i = 0; i < 80; i += 1) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/healthz`);
      if (r.ok) return true;
    } catch {}
    await sleep(500);
  }
  return false;
}

function runAutocannon(opts) {
  return new Promise((resolve, reject) => {
    const inst = autocannon(opts);
    inst.on("done", (r) => resolve(r));
    inst.on("error", reject);
  });
}

function p95FromAuto(latency) {
  if (typeof latency.p95 === "number") return latency.p95;
  if (typeof latency.p90 === "number" && typeof latency.p97_5 === "number") {
    return latency.p90 + ((latency.p97_5 - latency.p90) * (5 / 7.5));
  }
  return null;
}

async function main() {
  fs.mkdirSync(OUT, { recursive: true });
  const port = Number(process.env.BENCH_PORT || 19170);
  const entry = process.env.BENCH_ENTRY || "dist/experimental/index_cluster.js";

  const server = spawn("node", [entry], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(port), POLICY_PATH },
    stdio: ["ignore", "pipe", "pipe"]
  });

  fs.writeFileSync(path.join(OUT, "server.stdout.log"), "");
  fs.writeFileSync(path.join(OUT, "server.stderr.log"), "");
  server.stdout.on("data", (d) => fs.appendFileSync(path.join(OUT, "server.stdout.log"), String(d)));
  server.stderr.on("data", (d) => fs.appendFileSync(path.join(OUT, "server.stderr.log"), String(d)));

  try {
    const ok = await waitHealth(port);
    if (!ok) throw new Error("server health check failed");

    const summary = {
      generated_at: new Date().toISOString(),
      entry,
      port,
      endpoints: {}
    };

    for (const ep of endpoints) {
      summary.endpoints[ep.name] = {};
      for (const p of profiles) {
        const result = await runAutocannon({
          url: `http://127.0.0.1:${port}${ep.path}`,
          method: "POST",
          connections: p.connections,
          duration: p.duration,
          headers: { "content-type": "application/json" },
          body: BODY,
          timeout: 10
        });

        const perf = await fetch(`http://127.0.0.1:${port}/diag/perf`).then((r) => r.json()).catch(() => null);
        const row = {
          requests_per_sec: Number((result.requests.average || 0).toFixed(2)),
          latency_p50_ms: Number((result.latency.p50 || 0).toFixed(2)),
          latency_p95_ms: p95FromAuto(result.latency),
          latency_p99_ms: Number((result.latency.p99 || 0).toFixed(2)),
          errors: Number(result.errors || 0),
          non2xx: Number(result.non2xx || 0),
          timeouts: Number(result.timeouts || 0),
          cpu_user_us: perf?.cpu?.user ?? null,
          cpu_system_us: perf?.cpu?.system ?? null,
          memory_rss: perf?.memory?.rss ?? null,
          event_loop_lag_p99_ms: perf?.event_loop_lag_ms?.p99 ?? null
        };

        summary.endpoints[ep.name][p.name] = row;
        fs.writeFileSync(path.join(OUT, `${ep.name}_${p.name}.json`), JSON.stringify(result, null, 2));
      }
    }

    fs.writeFileSync(path.join(OUT, "summary.json"), JSON.stringify(summary, null, 2));
    console.log(`WROTE ${path.join(OUT, "summary.json")}`);
  } finally {
    server.kill("SIGTERM");
    await sleep(500);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
