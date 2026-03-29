import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import {
  aggregateTrials,
  compileNodeRules,
  DECISION_ALLOW,
  evaluateNodeCompiled,
  FIXTURE_INPUT_COUNT,
  formatDelta,
  LATENCY_SAMPLE_STRIDE,
  percentile,
  writeFixtureFile
} from "./rust_policy_engine_shared.mjs";

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const CRATE_ROOT = path.join(ROOT, "rust", "ram0na_policy_engine");
const TARGET_DIR = path.join(CRATE_ROOT, "target", "release");
const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
const OUT_DIR = process.env.RAM0NA_RUST_POLICY_BENCH_OUT_DIR || path.join(ROOT, "reports", `ram0na-rust-policy-bench-${timestamp}`);
const WARMUP_SECONDS = Number(process.env.RAM0NA_RUST_BENCH_WARMUP_SEC || "10");
const DURATION_SECONDS = Number(process.env.RAM0NA_RUST_BENCH_DURATION_SEC || "60");
const TRIALS = Number(process.env.RAM0NA_RUST_BENCH_TRIALS || "5");
const SCENARIOS = ["allow_burst", "refuse_burst", "mixed_50_50"];
const PATHS = ["node_js", "node_rust_napi", "rust_direct"];

function sha256Hex(input) {
  return createHash("sha256").update(input).digest("hex");
}

function buildIdentity() {
  const packageJson = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  return `local:${packageJson.name || "ram0na"}@${packageJson.version || "0.0.0"}`;
}

function rustBinaryExtension() {
  return process.platform === "win32" ? ".exe" : "";
}

function rustLibraryName() {
  switch (process.platform) {
    case "win32":
      return "ram0na_policy_engine.dll";
    case "darwin":
      return "libram0na_policy_engine.dylib";
    default:
      return "libram0na_policy_engine.so";
  }
}

function ensureRustArtifacts() {
  const cargo = path.join(process.env.USERPROFILE || "", ".cargo", "bin", "cargo.exe");
  const cargoCommand = fs.existsSync(cargo) ? cargo : "cargo";
  const buildBin = spawnSync(cargoCommand, ["build", "--release", "--bin", "ram0na_policy_bench"], {
    cwd: CRATE_ROOT,
    stdio: "pipe",
    encoding: "utf8"
  });
  if (buildBin.status !== 0) {
    throw new Error(`cargo build --bin failed\n${buildBin.stdout}\n${buildBin.stderr}`);
  }

  const buildLib = spawnSync(cargoCommand, ["build", "--release", "--lib"], {
    cwd: CRATE_ROOT,
    stdio: "pipe",
    encoding: "utf8"
  });
  if (buildLib.status !== 0) {
    throw new Error(`cargo build --lib failed\n${buildLib.stdout}\n${buildLib.stderr}`);
  }

  const nativePath = path.join(TARGET_DIR, "ram0na_policy_engine.node");
  fs.copyFileSync(path.join(TARGET_DIR, rustLibraryName()), nativePath);
  return {
    nativePath,
    rustBenchPath: path.join(TARGET_DIR, `ram0na_policy_bench${rustBinaryExtension()}`)
  };
}

function loadAddon(nativePath) {
  return require(nativePath);
}

function toAddonRule(rule) {
  return {
    decision: rule.decision,
    methodId: rule.method_id,
    roleId: rule.role_id,
    pathId: rule.path_id,
    resourceId: rule.resource_id,
    port: rule.port,
    ipPrefixId: rule.ip_prefix_id
  };
}

function toAddonInput(input) {
  return {
    methodId: input.method_id,
    roleId: input.role_id,
    pathId: input.path_id,
    resourceId: input.resource_id,
    port: input.port,
    ipPrefixId: input.ip_prefix_id
  };
}

function sampleExtrema(samples) {
  if (!samples.length) {
    return { min: 0, max: 0 };
  }

  let min = samples[0];
  let max = samples[0];
  for (let index = 1; index < samples.length; index += 1) {
    const value = samples[index];
    if (value < min) min = value;
    if (value > max) max = value;
  }

  return { min, max };
}

function runWarmup(evaluate, inputs) {
  const deadline = BigInt(WARMUP_SECONDS) * 1_000_000_000n;
  const start = process.hrtime.bigint();
  let index = 0;
  const mask = inputs.length - 1;
  while (process.hrtime.bigint() - start < deadline) {
    evaluate(inputs[index & mask]);
    index += 1;
  }
}

function runNodeTrial(pathName, scenarioName, inputs, evaluate) {
  runWarmup(evaluate, inputs);

  const measurementWindowNs = BigInt(DURATION_SECONDS) * 1_000_000_000n;
  const start = process.hrtime.bigint();
  let now = start;
  let total = 0;
  let allowCount = 0;
  let refuseCount = 0;
  let index = 0;
  const mask = inputs.length - 1;
  const samples = [];

  while (now - start < measurementWindowNs) {
    const input = inputs[index & mask];
    let decision;

    if (total % LATENCY_SAMPLE_STRIDE === 0) {
      const sampleStart = process.hrtime.bigint();
      decision = evaluate(input);
      const sampleMs = Number(process.hrtime.bigint() - sampleStart) / 1e6;
      samples.push(sampleMs);
    } else {
      decision = evaluate(input);
    }

    if (decision === DECISION_ALLOW) {
      allowCount += 1;
    } else {
      refuseCount += 1;
    }

    total += 1;
    index += 1;
    if ((total & 4095) === 0) {
      now = process.hrtime.bigint();
    }
  }

  now = process.hrtime.bigint();
  const elapsedSeconds = Number(now - start) / 1e9;
  const extrema = sampleExtrema(samples);

  return {
    path: pathName,
    scenario: scenarioName,
    throughput_rps: Number((total / elapsedSeconds).toFixed(4)),
    latency_avg_ms: Number(((elapsedSeconds * 1000) / Math.max(total, 1)).toFixed(6)),
    latency_p95_ms: Number(percentile(samples, 0.95).toFixed(6)),
    latency_min_ms: Number(extrema.min.toFixed(6)),
    latency_max_ms: Number(extrema.max.toFixed(6)),
    allow_count: allowCount,
    refuse_count: refuseCount,
    sample_count: samples.length,
    sample_stride: LATENCY_SAMPLE_STRIDE
  };
}

function runNodeBenchmarks(addon, fixture) {
  const compiledNodeRules = compileNodeRules(fixture.rules);
  const addonRules = fixture.rules.map(toAddonRule);
  const addonInputs = Object.fromEntries(
    SCENARIOS.map((scenarioName) => [scenarioName, fixture.scenarios[scenarioName].map(toAddonInput)])
  );

  addon.initPolicy(addonRules);

  const results = {
    node_js: {},
    node_rust_napi: {}
  };

  for (const scenarioName of SCENARIOS) {
    const inputs = fixture.scenarios[scenarioName];
    const napiInputs = addonInputs[scenarioName];
    const jsTrials = [];
    const napiTrials = [];

    for (let trial = 1; trial <= TRIALS; trial += 1) {
      jsTrials.push({
        trial,
        ...runNodeTrial("node_js", scenarioName, inputs, (input) => evaluateNodeCompiled(compiledNodeRules, input))
      });
      napiTrials.push({
        trial,
        ...runNodeTrial("node_rust_napi", scenarioName, napiInputs, (input) => addon.evaluatePolicy(input))
      });
    }

    results.node_js[scenarioName] = {
      trials: jsTrials,
      aggregate: aggregateTrials("node_js", scenarioName, jsTrials)
    };
    results.node_rust_napi[scenarioName] = {
      trials: napiTrials,
      aggregate: aggregateTrials("node_rust_napi", scenarioName, napiTrials)
    };
  }

  return results;
}

function runRustBenchBinary(rustBenchPath, fixturePath) {
  const rustSummaryPath = path.join(OUT_DIR, "rust_direct_summary.json");
  const run = spawnSync(rustBenchPath, [fixturePath, rustSummaryPath, String(WARMUP_SECONDS), String(DURATION_SECONDS), String(TRIALS)], {
    cwd: CRATE_ROOT,
    stdio: "pipe",
    encoding: "utf8"
  });
  if (run.status !== 0) {
    throw new Error(`rust bench failed\n${run.stdout}\n${run.stderr}`);
  }
  return JSON.parse(fs.readFileSync(rustSummaryPath, "utf8"));
}

function writeRawOutputs(summary) {
  for (const pathName of PATHS) {
    for (const scenarioName of SCENARIOS) {
      const scenarioDir = path.join(OUT_DIR, pathName, scenarioName);
      fs.mkdirSync(scenarioDir, { recursive: true });
      const entry = summary.paths[pathName].scenarios[scenarioName];
      fs.writeFileSync(path.join(scenarioDir, "aggregate.json"), JSON.stringify(entry.aggregate, null, 2));
      for (const trial of entry.trials) {
        fs.writeFileSync(path.join(scenarioDir, `trial-${trial.trial}.json`), JSON.stringify(trial, null, 2));
      }
    }
  }
}

function writeComparison(summary) {
  const lines = [
    "# RAM0NA Rust Policy Engine Benchmark",
    "",
    `Generated: ${summary.generated_at}`,
    `Build: ${summary.build_identity}`,
    `Fixture Count: ${summary.fixture_input_count}`,
    `Warmup Seconds: ${summary.warmup_seconds}`,
    `Duration Seconds: ${summary.duration_seconds}`,
    `Trials: ${summary.trials}`,
    ""
  ];

  for (const scenarioName of SCENARIOS) {
    const node = summary.paths.node_js.scenarios[scenarioName].aggregate;
    const napi = summary.paths.node_rust_napi.scenarios[scenarioName].aggregate;
    const rust = summary.paths.rust_direct.scenarios[scenarioName].aggregate;

    const napiThroughput = formatDelta(napi.throughput_rps.median, node.throughput_rps.median);
    const napiP95 = formatDelta(napi.latency_p95_ms.median, node.latency_p95_ms.median);
    const rustThroughput = formatDelta(rust.throughput_rps.median, node.throughput_rps.median);
    const rustP95 = formatDelta(rust.latency_p95_ms.median, node.latency_p95_ms.median);

    lines.push(`## ${scenarioName}`);
    lines.push("| Path | Throughput Median | Avg Latency Median | p95 Median | Min Latency Median | Max Latency Median |");
    lines.push("| --- | ---: | ---: | ---: | ---: | ---: |");
    lines.push(`| node_js | ${node.throughput_rps.median} | ${node.latency_avg_ms.median} | ${node.latency_p95_ms.median} | ${node.latency_min_ms.median} | ${node.latency_max_ms.median} |`);
    lines.push(`| node_rust_napi | ${napi.throughput_rps.median} | ${napi.latency_avg_ms.median} | ${napi.latency_p95_ms.median} | ${napi.latency_min_ms.median} | ${napi.latency_max_ms.median} |`);
    lines.push(`| rust_direct | ${rust.throughput_rps.median} | ${rust.latency_avg_ms.median} | ${rust.latency_p95_ms.median} | ${rust.latency_min_ms.median} | ${rust.latency_max_ms.median} |`);
    lines.push("");
    lines.push(`Node -> Rust N-API throughput delta: ${napiThroughput.absolute.toFixed(4)} RPS (${napiThroughput.percent.toFixed(2)}%)`);
    lines.push(`Node -> Rust N-API p95 delta: ${napiP95.absolute.toFixed(6)} ms (${napiP95.percent.toFixed(2)}%)`);
    lines.push(`Node -> Pure Rust throughput delta: ${rustThroughput.absolute.toFixed(4)} RPS (${rustThroughput.percent.toFixed(2)}%)`);
    lines.push(`Node -> Pure Rust p95 delta: ${rustP95.absolute.toFixed(6)} ms (${rustP95.percent.toFixed(2)}%)`);
    if (scenarioName === "mixed_50_50") {
      lines.push(`Mixed traffic improvement via Rust N-API: ${napiThroughput.percent > 0 || napiP95.percent < 0 ? "yes" : "no"}`);
      lines.push(`Mixed traffic improvement via pure Rust: ${rustThroughput.percent > 0 || rustP95.percent < 0 ? "yes" : "no"}`);
    }
    lines.push("");
  }

  fs.writeFileSync(path.join(OUT_DIR, "comparison.md"), lines.join("\n"));
}

function buildSummary(fixture, nodeResults, rustResults) {
  const rustScenarios = {};
  for (const scenarioName of SCENARIOS) {
    rustScenarios[scenarioName] = rustResults.scenarios[scenarioName];
  }

  return {
    generated_at: new Date().toISOString(),
    host: os.hostname(),
    logical_cpu: os.cpus().length,
    build_identity: buildIdentity(),
    fixture_hash: `sha256:${sha256Hex(JSON.stringify(fixture))}`,
    fixture_input_count: FIXTURE_INPUT_COUNT,
    sample_stride: LATENCY_SAMPLE_STRIDE,
    warmup_seconds: WARMUP_SECONDS,
    duration_seconds: DURATION_SECONDS,
    trials: TRIALS,
    scenarios: SCENARIOS,
    paths: {
      node_js: { scenarios: nodeResults.node_js },
      node_rust_napi: { scenarios: nodeResults.node_rust_napi },
      rust_direct: { scenarios: rustScenarios }
    }
  };
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const { nativePath, rustBenchPath } = ensureRustArtifacts();
  const fixturePath = path.join(OUT_DIR, "fixtures.json");
  const fixture = writeFixtureFile(fixturePath);
  const addon = loadAddon(nativePath);
  const nodeResults = runNodeBenchmarks(addon, fixture);
  const rustResults = runRustBenchBinary(rustBenchPath, fixturePath);
  const summary = buildSummary(fixture, nodeResults, rustResults);
  writeRawOutputs(summary);
  fs.writeFileSync(path.join(OUT_DIR, "summary.json"), JSON.stringify(summary, null, 2));
  writeComparison(summary);
  console.log(`WROTE ${path.join(OUT_DIR, "summary.json")}`);
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
