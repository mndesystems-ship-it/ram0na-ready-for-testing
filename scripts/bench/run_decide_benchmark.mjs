import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFile } from "node:child_process";
import { promisify } from "node:util";
import autocannon from "autocannon";

const execFileAsync = promisify(execFile);

const ROOT = "C:/Users/hanna/mnde/acrl";
const OUT_DIR = "C:/Users/hanna/mnde/reports/ram0na-decision-bench-2026-03-10";
const POLICY_PATH = `${ROOT}/src/policy/policy.json`;
const ALLOW_PAYLOAD_PATH = `${ROOT}/src/tools/demo_requests/allow.json`;
const REFUSE_PAYLOAD_PATH = `${ROOT}/src/tools/demo_requests/refuse_gpu.json`;

const profiles = [
  { name: "profile1_200c_60s", connections: 200, duration: 60 },
  { name: "profile2_200c_120s", connections: 200, duration: 120 },
  { name: "profile3_400c_120s", connections: 400, duration: 120 },
  { name: "profile4_800c_120s", connections: 800, duration: 120 }
];

const builds = [
  { name: "baseline", entry: "dist/index.js", port: 19151 },
  { name: "optimized", entry: "dist/experimental/index_verifier.js", port: 19152 }
];

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function waitHealth(port) {
  for (let i = 0; i < 80; i++) {
    try {
      const r = await fetch(`http://127.0.0.1:${port}/healthz`);
      if (r.ok) return true;
    } catch {}
    await sleep(500);
  }
  return false;
}

function startServer(build) {
  const outDir = path.join(OUT_DIR, build.name);
  fs.mkdirSync(outDir, { recursive: true });
  const outLog = fs.openSync(path.join(outDir, "server.stdout.log"), "w");
  const errLog = fs.openSync(path.join(outDir, "server.stderr.log"), "w");

  const child = spawn("node", [build.entry], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(build.port), POLICY_PATH },
    stdio: ["ignore", outLog, errLog]
  });

  return child;
}

function stopServer(child) {
  if (!child || child.killed) return;
  child.kill("SIGTERM");
}

async function sampleProcess(pid) {
  const psCmd = `$p=Get-Process -Id ${pid} -ErrorAction SilentlyContinue; if($p){[pscustomobject]@{ts=(Get-Date).ToString('o');cpu=[double]$p.CPU;ws=[int64]$p.WorkingSet64;pm=[int64]$p.PagedMemorySize64}|ConvertTo-Json -Compress}`;
  try {
    const { stdout } = await execFileAsync("powershell", ["-NoProfile", "-Command", psCmd], { timeout: 5000 });
    const s = String(stdout || "").trim();
    if (!s) return null;
    return JSON.parse(s);
  } catch {
    return null;
  }
}

function summarizeSamples(samples, durationSec, cpuCount) {
  if (samples.length < 2) {
    return {
      cpu_avg_percent: null,
      mem_ws_avg_mb: null,
      mem_ws_p95_mb: null,
      mem_ws_peak_mb: null,
      sample_points: samples.length
    };
  }

  const first = samples[0];
  const last = samples[samples.length - 1];
  const cpuAvg = ((last.cpu - first.cpu) / Math.max(durationSec * cpuCount, 1)) * 100;

  const ws = samples.map((s) => s.ws / (1024 * 1024)).sort((a, b) => a - b);
  const avg = ws.reduce((a, b) => a + b, 0) / ws.length;
  const peak = ws[ws.length - 1];
  const p95 = ws[Math.floor(0.95 * (ws.length - 1))];

  return {
    cpu_avg_percent: Number(cpuAvg.toFixed(2)),
    mem_ws_avg_mb: Number(avg.toFixed(2)),
    mem_ws_p95_mb: Number(p95.toFixed(2)),
    mem_ws_peak_mb: Number(peak.toFixed(2)),
    sample_points: samples.length
  };
}

function runAutocannon({ url, connections, duration, body }) {
  return new Promise((resolve, reject) => {
    const inst = autocannon({
      url,
      method: "POST",
      connections,
      duration,
      headers: { "content-type": "application/json" },
      body,
      timeout: 10
    });

    inst.on("done", (result) => resolve(result));
    inst.on("error", reject);
  });
}

function parseAuto(result) {
  const errors = Number(result.errors || 0);
  const timeouts = Number(result.timeouts || 0);
  const non2xx = Number(result.non2xx || 0);
  const total = Number(result.requests?.total || 0);
  return {
    requests_per_sec_avg: Number((result.requests?.average || 0).toFixed(2)),
    latency_p50_ms: Number((result.latency?.p50 || 0).toFixed(2)),
    latency_p95_ms: Number((result.latency?.p95 || 0).toFixed(2)),
    latency_p99_ms: Number((result.latency?.p99 || 0).toFixed(2)),
    errors,
    timeouts,
    non2xx,
    total_requests: total,
    error_rate: Number((((errors + timeouts + non2xx) / Math.max(total, 1)) * 100).toFixed(4))
  };
}

async function runDeterminism(port, allowBody, refuseBody) {
  const allowSet = new Set();
  const refuseSet = new Set();

  for (let i = 0; i < 50; i++) {
    const a = await fetch(`http://127.0.0.1:${port}/v1/decide`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: allowBody
    });
    const aj = await a.json();
    allowSet.add(`${aj.allow}|${aj.reason}|${aj.request_hash}`);

    const r = await fetch(`http://127.0.0.1:${port}/v1/decide`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: refuseBody
    });
    const rj = await r.json();
    refuseSet.add(`${rj.allow}|${rj.reason}|${rj.request_hash}`);
  }

  return {
    deterministic: allowSet.size === 1 && refuseSet.size === 1,
    allow_unique_outcomes: allowSet.size,
    refuse_unique_outcomes: refuseSet.size,
    allow_outcome: [...allowSet][0],
    refuse_outcome: [...refuseSet][0]
  };
}

async function runFailClosed(port) {
  const cases = [];

  const r1 = await fetch(`http://127.0.0.1:${port}/v1/decide`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ foo: "bar" })
  });
  cases.push({ name: "schema_invalid", status: r1.status, pass: r1.status >= 400 });

  const r2 = await fetch(`http://127.0.0.1:${port}/v1/decide`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: "{\"ram0na\":"
  });
  cases.push({ name: "malformed_json", status: r2.status, pass: r2.status >= 400 });

  return {
    fail_closed: cases.every((c) => c.pass),
    cases
  };
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const allowBody = fs.readFileSync(ALLOW_PAYLOAD_PATH, "utf8");
  const refuseBody = fs.readFileSync(REFUSE_PAYLOAD_PATH, "utf8");

  const summary = {
    generated_at: new Date().toISOString(),
    host: os.hostname(),
    logical_cpu: os.cpus().length,
    builds: {}
  };

  for (const build of builds) {
    const buildDir = path.join(OUT_DIR, build.name);
    fs.mkdirSync(buildDir, { recursive: true });

    const server = startServer(build);
    try {
      const ok = await waitHealth(build.port);
      if (!ok) {
        throw new Error(`health check failed for ${build.name}`);
      }

      const buildResult = {
        build: build.name,
        entry: build.entry,
        port: build.port,
        profiles: {},
        determinism: null,
        fail_closed: null
      };

      for (const p of profiles) {
        const samples = [];
        let sampling = true;
        const sampler = setInterval(async () => {
          if (!sampling) return;
          const s = await sampleProcess(server.pid);
          if (s) samples.push(s);
        }, 1000);

        const result = await runAutocannon({
          url: `http://127.0.0.1:${build.port}/v1/decide`,
          connections: p.connections,
          duration: p.duration,
          body: allowBody
        });

        sampling = false;
        clearInterval(sampler);
        await sleep(1500);

        const core = parseAuto(result);
        const util = summarizeSamples(samples, p.duration, os.cpus().length);

        const merged = { ...p, ...core, ...util };
        buildResult.profiles[p.name] = merged;

        fs.writeFileSync(
          path.join(buildDir, `${p.name}.autocannon.json`),
          JSON.stringify(result, null, 2)
        );
        fs.writeFileSync(
          path.join(buildDir, `${p.name}.samples.json`),
          JSON.stringify(samples, null, 2)
        );
      }

      buildResult.determinism = await runDeterminism(build.port, allowBody, refuseBody);
      buildResult.fail_closed = await runFailClosed(build.port);
      summary.builds[build.name] = buildResult;
    } finally {
      stopServer(server);
      await sleep(1000);
    }
  }

  fs.writeFileSync(path.join(OUT_DIR, "summary.json"), JSON.stringify(summary, null, 2));
  console.log(`WROTE ${path.join(OUT_DIR, "summary.json")}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
