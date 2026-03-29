import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import net from "node:net";
import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import { fileURLToPath } from "node:url";
import autocannon from "autocannon";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
const OUT_DIR = process.env.RAM0NA_POLICY_VERIFIER_OUT_DIR || path.join(ROOT, "reports", `ram0na-policy-verifier-bench-${timestamp}`);
const POLICY_PATH = path.join(ROOT, "src", "policy", "policy.json");
const ALLOW_PAYLOAD_PATH = path.join(ROOT, "src", "tools", "demo_requests", "allow.json");
const REFUSE_PAYLOAD_PATH = path.join(ROOT, "src", "tools", "demo_requests", "refuse_gpu.json");
const HEAP_MB = Number(process.env.RAM0NA_BENCH_HEAP_MB || "8192");
const AUDIT_PORT = Number(process.env.RAM0NA_AUDIT_PORT || "19790");
const WARMUP_SEC = Number(process.env.RAM0NA_BENCH_WARMUP_SEC || "30");
const TRIALS = Number(process.env.RAM0NA_BENCH_TRIALS || "5");
const requestedScenarios = new Set((process.env.RAM0NA_BENCH_SCENARIOS || "allow_burst,refuse_burst,allow_soak,mixed_50_50").split(",").map((value) => value.trim()).filter(Boolean));

const allScenarios = [
  { name: "allow_burst", connections: 80, duration: Number(process.env.RAM0NA_BENCH_ALLOW_BURST_SEC || "60"), kind: "allow" },
  { name: "refuse_burst", connections: 80, duration: Number(process.env.RAM0NA_BENCH_REFUSE_BURST_SEC || "60"), kind: "refuse" },
  { name: "allow_soak", connections: 40, duration: Number(process.env.RAM0NA_BENCH_ALLOW_SOAK_SEC || "120"), kind: "allow" },
  { name: "mixed_50_50", connections: 80, duration: Number(process.env.RAM0NA_BENCH_MIXED_SEC || "60"), kind: "mixed" }
];
const scenarios = allScenarios.filter((scenario) => requestedScenarios.has(scenario.name));

const modes = [
  { name: "baseline_compiled", port: 19171 },
  { name: "verifier_compiled", port: 19172 }
];

const allowPayload = fs.readFileSync(ALLOW_PAYLOAD_PATH, "utf8");
const refusePayload = fs.readFileSync(REFUSE_PAYLOAD_PATH, "utf8");

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function stableJson(value) {
  if (value === null || typeof value !== "object") {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map(stableJson).join(",")}]`;
  }
  return `{${Object.keys(value).sort().map((key) => `${JSON.stringify(key)}:${stableJson(value[key])}`).join(",")}}`;
}

function sha256Hex(input) {
  return createHash("sha256").update(input).digest("hex");
}

function policyHash() {
  const parsed = JSON.parse(fs.readFileSync(POLICY_PATH, "utf8"));
  return `sha256:${sha256Hex(Buffer.from(stableJson(parsed), "utf8"))}`;
}

function buildIdentity() {
  const packagePath = path.join(ROOT, "package.json");
  const packageJson = JSON.parse(fs.readFileSync(packagePath, "utf8"));
  return `local:${packageJson.name || "ram0na"}@${packageJson.version || "0.0.0"}`;
}

function extractLatencyP95(latency) {
  if (!latency || typeof latency !== "object") return 0;
  if (typeof latency.p95 === "number") return latency.p95;
  if (typeof latency.percentiles?.["95"] === "number") return latency.percentiles["95"];
  if (typeof latency.p90 === "number" && typeof latency.p97_5 === "number") {
    const fraction = (95 - 90) / (97.5 - 90);
    return latency.p90 + (latency.p97_5 - latency.p90) * fraction;
  }
  return 0;
}

async function waitPort(port) {
  for (let i = 0; i < 80; i += 1) {
    const ready = await new Promise((resolve) => {
      const socket = net.createConnection({ host: "127.0.0.1", port }, () => {
        socket.destroy();
        resolve(true);
      });
      socket.on("error", () => {
        try { socket.destroy(); } catch {}
        resolve(false);
      });
    });
    if (ready) return true;
    await sleep(250);
  }
  return false;
}

async function waitRuntimeStable(port) {
  for (let i = 0; i < 120; i += 1) {
    try {
      const [health, ready, perf] = await Promise.all([
        fetch(`http://127.0.0.1:${port}/healthz`),
        fetch(`http://127.0.0.1:${port}/readyz`),
        fetch(`http://127.0.0.1:${port}/diag/perf`)
      ]);
      if (!health.ok || !ready.ok || !perf.ok) {
        await sleep(500);
        continue;
      }
      const readyJson = await ready.json();
      const perfJson = await perf.json();
      if (!readyJson?.status || !perfJson?.event_loop_lag_ms) {
        await sleep(500);
        continue;
      }
      return { ready: readyJson, perf: perfJson };
    } catch {
      await sleep(500);
    }
  }
  throw new Error(`runtime did not stabilize on port ${port}`);
}

function startAuditWriter(outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const outLog = fs.openSync(path.join(outDir, "writer.stdout.log"), "w");
  const errLog = fs.openSync(path.join(outDir, "writer.stderr.log"), "w");
  return spawn("node", ["--max-old-space-size=2048", "dist/audit/writerProcess.js"], {
    cwd: ROOT,
    env: {
      ...process.env,
      RAM0NA_AUDIT_BINLOG: path.join(outDir, "audit.binlog"),
      RAM0NA_AUDIT_WRITER_METRICS: path.join(outDir, "audit_writer_metrics.json")
    },
    stdio: ["ignore", outLog, errLog]
  });
}

function startServer(mode, outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const outLog = fs.openSync(path.join(outDir, "server.stdout.log"), "w");
  const errLog = fs.openSync(path.join(outDir, "server.stderr.log"), "w");
  return spawn("node", [`--max-old-space-size=${HEAP_MB}`, "dist/index.js"], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(mode.port),
      POLICY_PATH,
      RAM0NA_EVAL_MODE: mode.name
    },
    stdio: ["ignore", outLog, errLog]
  });
}

function stopProcess(child) {
  if (!child || child.killed) return;
  child.kill("SIGTERM");
}

function autocannonOptions(mode, scenario, duration) {
  if (scenario.kind === "mixed") {
    return {
      url: `http://127.0.0.1:${mode.port}/v1/decide`,
      connections: scenario.connections,
      duration,
      timeout: 10,
      requests: [
        { method: "POST", path: "/v1/decide", headers: { "content-type": "application/json" }, body: allowPayload },
        { method: "POST", path: "/v1/decide", headers: { "content-type": "application/json" }, body: refusePayload }
      ]
    };
  }

  return {
    url: `http://127.0.0.1:${mode.port}/v1/decide`,
    method: "POST",
    connections: scenario.connections,
    duration,
    headers: { "content-type": "application/json" },
    body: scenario.kind === "allow" ? allowPayload : refusePayload,
    timeout: 10
  };
}

function runAutocannon(mode, scenario, duration) {
  return new Promise((resolve, reject) => {
    const run = autocannon(autocannonOptions(mode, scenario, duration));
    run.on("done", (result) => resolve(result));
    run.on("error", reject);
  });
}

function summarizeTrial(result, scenario, modeName, trial) {
  const latency = result.latency || {};
  const latencyP95 = extractLatencyP95(latency);

  return {
    mode: modeName,
    trial,
    scenario: scenario.name,
    connections: scenario.connections,
    duration_seconds: scenario.duration,
    requests_per_second: Number((result.requests?.average || 0).toFixed(2)),
    throughput_rps: Number((result.requests?.average || 0).toFixed(2)),
    latency_p50_ms: Number((latency.p50 || 0).toFixed(2)),
    latency_p95_ms: Number(latencyP95.toFixed(2)),
    latency_p99_ms: Number((latency.p99 || 0).toFixed(2)),
    error_rate: Number((((result.errors || 0) + (result.timeouts || 0) + (result.non2xx || 0)) / Math.max(result.requests?.total || 0, 1)).toFixed(6)),
    errors: Number(result.errors || 0),
    timeouts: Number(result.timeouts || 0),
    non2xx: Number(result.non2xx || 0),
    requests_total: Number(result.requests?.total || 0)
  };
}

function median(values) {
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

function spread(values) {
  return {
    min: Math.min(...values),
    max: Math.max(...values),
    range: Math.max(...values) - Math.min(...values)
  };
}

function aggregateTrials(modeName, scenario, trials, perfSamples) {
  const metrics = [
    "requests_per_second",
    "throughput_rps",
    "latency_p50_ms",
    "latency_p95_ms",
    "latency_p99_ms",
    "error_rate",
    "errors",
    "timeouts",
    "non2xx",
    "requests_total"
  ];

  const aggregate = {
    mode: modeName,
    scenario: scenario.name,
    connections: scenario.connections,
    duration_seconds: scenario.duration,
    trial_count: trials.length,
    perf_samples: perfSamples,
    telemetry_shape_ok: perfSamples.every((sample) => sample && sample.event_loop_lag_ms && sample.memory && sample.cpu && sample.signer && sample.audit)
  };

  for (const metric of metrics) {
    const values = trials.map((trial) => trial[metric]);
    aggregate[metric] = {
      median: Number(median(values).toFixed(2)),
      spread: spread(values)
    };
  }

  return aggregate;
}

function percentDelta(verifierValue, baselineValue) {
  if (baselineValue === 0) return 0;
  return ((verifierValue - baselineValue) / baselineValue) * 100;
}

function writeComparison(summary) {
  const lines = [
    "# RAM0NA Shared-Runtime Verifier Benchmark",
    "",
    `Generated: ${summary.generated_at}`,
    `Build: ${summary.build_identity}`,
    `Heap MB: ${summary.heap_mb}`,
    `Policy Hash: ${summary.policy_hash}`,
    `Warmup Seconds: ${summary.warmup_seconds}`,
    `Trials: ${summary.trials}`,
    ""
  ];

  for (const scenario of scenarios) {
    const baseline = summary.modes.baseline_compiled.scenarios[scenario.name];
    const verifier = summary.modes.verifier_compiled.scenarios[scenario.name];
    const throughputDiff = verifier.throughput_rps.median - baseline.throughput_rps.median;
    const throughputPct = percentDelta(verifier.throughput_rps.median, baseline.throughput_rps.median);
    const p95Diff = verifier.latency_p95_ms.median - baseline.latency_p95_ms.median;
    const p95Pct = percentDelta(verifier.latency_p95_ms.median, baseline.latency_p95_ms.median);

    lines.push(`## ${scenario.name}`);
    lines.push("| Mode | RPS Median | p50 Median | p95 Median | p99 Median | Error Rate Median |");
    lines.push("| --- | ---: | ---: | ---: | ---: | ---: |");
    lines.push(`| baseline_compiled | ${baseline.requests_per_second.median} | ${baseline.latency_p50_ms.median} | ${baseline.latency_p95_ms.median} | ${baseline.latency_p99_ms.median} | ${baseline.error_rate.median} |`);
    lines.push(`| verifier_compiled | ${verifier.requests_per_second.median} | ${verifier.latency_p50_ms.median} | ${verifier.latency_p95_ms.median} | ${verifier.latency_p99_ms.median} | ${verifier.error_rate.median} |`);
    lines.push("");
    lines.push(`Throughput median difference: ${throughputDiff.toFixed(2)} RPS (${throughputPct.toFixed(2)}%)`);
    lines.push(`Latency p95 difference: ${p95Diff.toFixed(2)} ms (${p95Pct.toFixed(2)}%)`);
    lines.push(`Verifier overhead relative to baseline: throughput ${throughputPct.toFixed(2)}%, latency_p95 ${p95Pct.toFixed(2)}%`);
    lines.push("");
  }

  fs.writeFileSync(path.join(OUT_DIR, "comparison.md"), lines.join("\n"));
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });

  const summary = {
    generated_at: new Date().toISOString(),
    host: os.hostname(),
    logical_cpu: os.cpus().length,
    heap_mb: HEAP_MB,
    warmup_seconds: WARMUP_SEC,
    trials: TRIALS,
    build_identity: buildIdentity(),
    policy_hash: policyHash(),
    telemetry_schema_version: "diag-perf-v2",
    scenarios: scenarios.map((scenario) => scenario.name),
    expected_runs: modes.length * scenarios.length * TRIALS,
    modes: {
      baseline_compiled: { entry: "dist/index.js", scenarios: {} },
      verifier_compiled: { entry: "dist/index.js", scenarios: {} }
    }
  };

  for (const mode of modes) {
    for (const scenario of scenarios) {
      const scenarioDir = path.join(OUT_DIR, mode.name, scenario.name);
      fs.mkdirSync(scenarioDir, { recursive: true });
      const trialSummaries = [];
      const perfSummaries = [];

      for (let trial = 1; trial <= TRIALS; trial += 1) {
        const trialDir = path.join(scenarioDir, `trial-${trial}`);
        const auditWriter = startAuditWriter(path.join(trialDir, "audit"));
        const server = startServer(mode, trialDir);
        try {
          const writerReady = await waitPort(AUDIT_PORT);
          if (!writerReady) {
            throw new Error(`audit writer did not bind for ${mode.name} ${scenario.name} trial ${trial}`);
          }
          await waitRuntimeStable(mode.port);
          await runAutocannon(mode, scenario, WARMUP_SEC);
          const result = await runAutocannon(mode, scenario, scenario.duration);
          const perf = await fetch(`http://127.0.0.1:${mode.port}/diag/perf`).then((response) => response.json());
          const trialSummary = summarizeTrial(result, scenario, mode.name, trial);
          trialSummaries.push(trialSummary);
          perfSummaries.push(perf);
          fs.writeFileSync(path.join(trialDir, "raw.json"), JSON.stringify(result, null, 2));
          fs.writeFileSync(path.join(trialDir, "summary.json"), JSON.stringify(trialSummary, null, 2));
          fs.writeFileSync(path.join(trialDir, "perf.json"), JSON.stringify(perf, null, 2));
        } finally {
          stopProcess(server);
          stopProcess(auditWriter);
          await sleep(1500);
        }
      }

      const aggregate = aggregateTrials(mode.name, scenario, trialSummaries, perfSummaries);
      summary.modes[mode.name].scenarios[scenario.name] = aggregate;
      fs.writeFileSync(path.join(scenarioDir, "aggregate.json"), JSON.stringify(aggregate, null, 2));
    }
  }

  fs.writeFileSync(path.join(OUT_DIR, "summary.json"), JSON.stringify(summary, null, 2));
  writeComparison(summary);
  console.log(`WROTE ${path.join(OUT_DIR, "summary.json")}`);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
