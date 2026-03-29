import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createRequire } from "node:module";
import { fileURLToPath } from "node:url";
import {
  aggregatePipelineTrials,
  BATCH_SIZE,
  benchmarkRules,
  createCompiledPolicySet,
  DECISION_ALLOW,
  evaluateNodeCompiled,
  FIXTURE_REQUEST_COUNT,
  formatDelta,
  LATENCY_SAMPLE_STRIDE,
  normalizeParsedRequest,
  percentile,
  sampleExtrema,
  toAddonInput,
  toAddonRules,
  writePipelineFixtureFile
} from "./rust_policy_engine_pipeline_shared.mjs";

const require = createRequire(import.meta.url);
const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const CRATE_ROOT = path.join(ROOT, "rust", "ram0na_policy_engine");
const TARGET_DIR = path.join(CRATE_ROOT, "target", "release");
const timestamp = new Date().toISOString().replace(/[:.]/g, "-");
const OUT_DIR = process.env.RAM0NA_RUST_POLICY_PIPELINE_OUT_DIR || path.join(ROOT, "reports", `ram0na-rust-policy-pipeline-bench-${timestamp}`);
const WARMUP_SECONDS = Number(process.env.RAM0NA_RUST_PIPELINE_WARMUP_SEC || "10");
const DURATION_SECONDS = Number(process.env.RAM0NA_RUST_PIPELINE_DURATION_SEC || "60");
const TRIALS = Number(process.env.RAM0NA_RUST_PIPELINE_TRIALS || "5");
const SCENARIOS = ["allow_burst", "refuse_burst", "mixed_50_50"];
const PATHS = ["node_full_path", "node_rust_batch", "rust_full_path"];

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
  const buildBin = spawnSync(cargoCommand, ["build", "--release", "--bin", "ram0na_policy_pipeline_bench"], {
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
    rustBenchPath: path.join(TARGET_DIR, `ram0na_policy_pipeline_bench${rustBinaryExtension()}`)
  };
}

function loadAddon(nativePath) {
  return require(nativePath);
}

function makeDecisionRecord(requestId, policyIndex, decision) {
  return {
    requestId,
    policyIndex,
    allow: decision === DECISION_ALLOW,
    statusCode: decision === DECISION_ALLOW ? 200 : 403
  };
}

function decisionChecksum(record) {
  return (record.requestId ^ (record.policyIndex << 8) ^ (record.statusCode << 16) ^ (record.allow ? 1 : 0)) >>> 0;
}

function runNodeFullIteration(rawJson, compiledPolicies) {
  const parsed = JSON.parse(rawJson);
  const normalized = normalizeParsedRequest(parsed);
  const compiled = compiledPolicies[normalized.policyIndex];
  const decision = evaluateNodeCompiled(compiled, normalized.input);
  const record = makeDecisionRecord(normalized.requestId, normalized.policyIndex, decision);
  return { decision, checksum: decisionChecksum(record) };
}

function runNodeFullWarmup(rawRequests, compiledPolicies) {
  const deadline = BigInt(WARMUP_SECONDS) * 1_000_000_000n;
  const start = process.hrtime.bigint();
  const mask = rawRequests.length - 1;
  let index = 0;
  while (process.hrtime.bigint() - start < deadline) {
    runNodeFullIteration(rawRequests[index & mask], compiledPolicies);
    index += 1;
  }
}

function runNodeFullTrial(scenarioName, rawRequests, compiledPolicies) {
  runNodeFullWarmup(rawRequests, compiledPolicies);
  const measurementWindowNs = BigInt(DURATION_SECONDS) * 1_000_000_000n;
  const start = process.hrtime.bigint();
  let now = start;
  let total = 0;
  let allowCount = 0;
  let refuseCount = 0;
  let checksum = 0;
  const samples = [];
  const mask = rawRequests.length - 1;

  while (now - start < measurementWindowNs) {
    const rawJson = rawRequests[total & mask];
    let result;
    if (total % LATENCY_SAMPLE_STRIDE === 0) {
      const sampleStart = process.hrtime.bigint();
      result = runNodeFullIteration(rawJson, compiledPolicies);
      samples.push(Number(process.hrtime.bigint() - sampleStart) / 1e6);
    } else {
      result = runNodeFullIteration(rawJson, compiledPolicies);
    }

    if (result.decision === DECISION_ALLOW) allowCount += 1;
    else refuseCount += 1;
    checksum ^= result.checksum;
    total += 1;
    if ((total & 2047) === 0) now = process.hrtime.bigint();
  }

  now = process.hrtime.bigint();
  const elapsedSeconds = Number(now - start) / 1e9;
  const extrema = sampleExtrema(samples);
  return {
    scenario: scenarioName,
    path: "node_full_path",
    throughput_rps: Number((total / elapsedSeconds).toFixed(4)),
    latency_avg_ms: Number(((elapsedSeconds * 1000) / Math.max(total, 1)).toFixed(6)),
    latency_p95_ms: Number(percentile(samples, 0.95).toFixed(6)),
    latency_min_ms: Number(extrema.min.toFixed(6)),
    latency_max_ms: Number(extrema.max.toFixed(6)),
    allow_count: allowCount,
    refuse_count: refuseCount,
    decision_checksum: checksum >>> 0,
    sample_count: samples.length,
    sample_stride: LATENCY_SAMPLE_STRIDE
  };
}

function runNodeBatchIteration(batchRawRequests, addon) {
  const batchInputs = new Array(batchRawRequests.length);
  const requestIds = new Uint32Array(batchRawRequests.length);
  const policyIndices = new Uint16Array(batchRawRequests.length);

  for (let index = 0; index < batchRawRequests.length; index += 1) {
    const parsed = JSON.parse(batchRawRequests[index]);
    const normalized = normalizeParsedRequest(parsed);
    batchInputs[index] = toAddonInput(normalized.input);
    requestIds[index] = normalized.requestId;
    policyIndices[index] = normalized.policyIndex;
  }

  const decisions = addon.evaluatePolicyBatch(batchInputs);
  let allowCount = 0;
  let refuseCount = 0;
  let checksum = 0;

  for (let index = 0; index < decisions.length; index += 1) {
    const record = makeDecisionRecord(requestIds[index], policyIndices[index], decisions[index]);
    if (record.allow) allowCount += 1;
    else refuseCount += 1;
    checksum ^= decisionChecksum(record);
  }

  return { count: decisions.length, allowCount, refuseCount, checksum };
}

function runNodeBatchWarmup(rawRequests, addon) {
  const deadline = BigInt(WARMUP_SECONDS) * 1_000_000_000n;
  const start = process.hrtime.bigint();
  const mask = rawRequests.length - 1;
  let offset = 0;
  while (process.hrtime.bigint() - start < deadline) {
    const batch = new Array(BATCH_SIZE);
    for (let index = 0; index < BATCH_SIZE; index += 1) {
      batch[index] = rawRequests[(offset + index) & mask];
    }
    runNodeBatchIteration(batch, addon);
    offset = (offset + BATCH_SIZE) & mask;
  }
}

function runNodeBatchTrial(scenarioName, rawRequests, addon) {
  runNodeBatchWarmup(rawRequests, addon);
  const measurementWindowNs = BigInt(DURATION_SECONDS) * 1_000_000_000n;
  const start = process.hrtime.bigint();
  let now = start;
  let total = 0;
  let allowCount = 0;
  let refuseCount = 0;
  let checksum = 0;
  let batchIndex = 0;
  const mask = rawRequests.length - 1;
  const samples = [];

  while (now - start < measurementWindowNs) {
    const batch = new Array(BATCH_SIZE);
    for (let index = 0; index < BATCH_SIZE; index += 1) {
      batch[index] = rawRequests[(batchIndex + index) & mask];
    }

    let result;
    if ((total / BATCH_SIZE) % LATENCY_SAMPLE_STRIDE === 0) {
      const sampleStart = process.hrtime.bigint();
      result = runNodeBatchIteration(batch, addon);
      samples.push((Number(process.hrtime.bigint() - sampleStart) / 1e6) / BATCH_SIZE);
    } else {
      result = runNodeBatchIteration(batch, addon);
    }

    total += result.count;
    allowCount += result.allowCount;
    refuseCount += result.refuseCount;
    checksum ^= result.checksum;
    batchIndex = (batchIndex + BATCH_SIZE) & mask;
    if ((total & 4095) === 0) now = process.hrtime.bigint();
  }

  now = process.hrtime.bigint();
  const elapsedSeconds = Number(now - start) / 1e9;
  const extrema = sampleExtrema(samples);
  return {
    scenario: scenarioName,
    path: "node_rust_batch",
    throughput_rps: Number((total / elapsedSeconds).toFixed(4)),
    latency_avg_ms: Number(((elapsedSeconds * 1000) / Math.max(total, 1)).toFixed(6)),
    latency_p95_ms: Number(percentile(samples, 0.95).toFixed(6)),
    latency_min_ms: Number(extrema.min.toFixed(6)),
    latency_max_ms: Number(extrema.max.toFixed(6)),
    allow_count: allowCount,
    refuse_count: refuseCount,
    decision_checksum: checksum >>> 0,
    sample_count: samples.length,
    sample_stride: LATENCY_SAMPLE_STRIDE,
    batch_size: BATCH_SIZE
  };
}

function runNodeBenchmarks(addon, fixture) {
  addon.initPolicy(toAddonRules(benchmarkRules()));
  const compiledPolicies = createCompiledPolicySet();
  const results = { node_full_path: {}, node_rust_batch: {} };

  for (const scenarioName of SCENARIOS) {
    const rawRequests = fixture.scenarios[scenarioName];
    const nodeTrials = [];
    const batchTrials = [];
    for (let trial = 1; trial <= TRIALS; trial += 1) {
      nodeTrials.push({ trial, ...runNodeFullTrial(scenarioName, rawRequests, compiledPolicies) });
      batchTrials.push({ trial, ...runNodeBatchTrial(scenarioName, rawRequests, addon) });
    }
    results.node_full_path[scenarioName] = {
      trials: nodeTrials,
      aggregate: aggregatePipelineTrials("node_full_path", scenarioName, nodeTrials)
    };
    results.node_rust_batch[scenarioName] = {
      trials: batchTrials,
      aggregate: aggregatePipelineTrials("node_rust_batch", scenarioName, batchTrials)
    };
  }

  return results;
}

function runRustBenchBinary(rustBenchPath, fixturePath) {
  const rustSummaryPath = path.join(OUT_DIR, "rust_full_path_summary.json");
  const run = spawnSync(rustBenchPath, [fixturePath, rustSummaryPath, String(WARMUP_SECONDS), String(DURATION_SECONDS), String(TRIALS)], {
    cwd: CRATE_ROOT,
    stdio: "pipe",
    encoding: "utf8"
  });
  if (run.status !== 0) {
    throw new Error(`rust pipeline bench failed\n${run.stdout}\n${run.stderr}`);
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
    "# RAM0NA Rust Full-Pipeline Benchmark",
    "",
    `Generated: ${summary.generated_at}`,
    `Build: ${summary.build_identity}`,
    `Fixture Count: ${summary.fixture_request_count}`,
    `Batch Size: ${summary.batch_size}`,
    `Warmup Seconds: ${summary.warmup_seconds}`,
    `Duration Seconds: ${summary.duration_seconds}`,
    `Trials: ${summary.trials}`,
    ""
  ];

  for (const scenarioName of SCENARIOS) {
    const node = summary.paths.node_full_path.scenarios[scenarioName].aggregate;
    const batch = summary.paths.node_rust_batch.scenarios[scenarioName].aggregate;
    const rust = summary.paths.rust_full_path.scenarios[scenarioName].aggregate;

    const batchThroughput = formatDelta(batch.throughput_rps.median, node.throughput_rps.median);
    const batchP95 = formatDelta(batch.latency_p95_ms.median, node.latency_p95_ms.median);
    const rustThroughput = formatDelta(rust.throughput_rps.median, node.throughput_rps.median);
    const rustP95 = formatDelta(rust.latency_p95_ms.median, node.latency_p95_ms.median);

    lines.push(`## ${scenarioName}`);
    lines.push("| Path | Throughput Median | Avg Latency Median | p95 Median | Min Latency Median | Max Latency Median |");
    lines.push("| --- | ---: | ---: | ---: | ---: | ---: |");
    lines.push(`| node_full_path | ${node.throughput_rps.median} | ${node.latency_avg_ms.median} | ${node.latency_p95_ms.median} | ${node.latency_min_ms.median} | ${node.latency_max_ms.median} |`);
    lines.push(`| node_rust_batch | ${batch.throughput_rps.median} | ${batch.latency_avg_ms.median} | ${batch.latency_p95_ms.median} | ${batch.latency_min_ms.median} | ${batch.latency_max_ms.median} |`);
    lines.push(`| rust_full_path | ${rust.throughput_rps.median} | ${rust.latency_avg_ms.median} | ${rust.latency_p95_ms.median} | ${rust.latency_min_ms.median} | ${rust.latency_max_ms.median} |`);
    lines.push("");
    lines.push(`Node full path -> Rust batch throughput delta: ${batchThroughput.absolute.toFixed(4)} RPS (${batchThroughput.percent.toFixed(2)}%)`);
    lines.push(`Node full path -> Rust batch p95 delta: ${batchP95.absolute.toFixed(6)} ms (${batchP95.percent.toFixed(2)}%)`);
    lines.push(`Node full path -> Rust full path throughput delta: ${rustThroughput.absolute.toFixed(4)} RPS (${rustThroughput.percent.toFixed(2)}%)`);
    lines.push(`Node full path -> Rust full path p95 delta: ${rustP95.absolute.toFixed(6)} ms (${rustP95.percent.toFixed(2)}%)`);
    if (scenarioName === "mixed_50_50") {
      lines.push(`Mixed traffic improvement via Rust batch: ${batchThroughput.percent > 0 || batchP95.percent < 0 ? "yes" : "no"}`);
      lines.push(`Mixed traffic improvement via Rust full path: ${rustThroughput.percent > 0 || rustP95.percent < 0 ? "yes" : "no"}`);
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
    fixture_request_count: FIXTURE_REQUEST_COUNT,
    batch_size: BATCH_SIZE,
    sample_stride: LATENCY_SAMPLE_STRIDE,
    warmup_seconds: WARMUP_SECONDS,
    duration_seconds: DURATION_SECONDS,
    trials: TRIALS,
    scenarios: SCENARIOS,
    paths: {
      node_full_path: { scenarios: nodeResults.node_full_path },
      node_rust_batch: { scenarios: nodeResults.node_rust_batch },
      rust_full_path: { scenarios: rustScenarios }
    }
  };
}

async function main() {
  fs.mkdirSync(OUT_DIR, { recursive: true });
  const { nativePath, rustBenchPath } = ensureRustArtifacts();
  const fixturePath = path.join(OUT_DIR, "pipeline_fixtures.json");
  const fixture = writePipelineFixtureFile(fixturePath);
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
