import fs from "node:fs";
import {
  ANY_ID,
  benchmarkRules,
  compileNodeRules,
  DECISION_ALLOW,
  DECISION_REFUSE,
  evaluateNodeCompiled,
  formatDelta,
  median,
  percentile,
  spread
} from "./rust_policy_engine_shared.mjs";

export { ANY_ID, benchmarkRules, compileNodeRules, DECISION_ALLOW, DECISION_REFUSE, evaluateNodeCompiled, formatDelta, median, percentile, spread };

export const FIXTURE_REQUEST_COUNT = Number(process.env.RAM0NA_POLICY_PIPELINE_INPUTS || "4096");
export const LATENCY_SAMPLE_STRIDE = Number(process.env.RAM0NA_POLICY_PIPELINE_SAMPLE_STRIDE || "64");
export const BATCH_SIZE = Number(process.env.RAM0NA_POLICY_PIPELINE_BATCH_SIZE || "256");

export const METHOD_IDS = Object.freeze({ GET: 1, POST: 2, PUT: 3, PATCH: 4, DELETE: 5, HEAD: 7 });
export const ROLE_IDS = Object.freeze({ reader: 1, writer: 2, trainer: 3, operator: 4, auditor: 5, blocked: 13 });
export const PATH_IDS = Object.freeze({
  dataset_read: 10,
  dataset_write: 11,
  model_publish: 20,
  pipeline_train: 30,
  pipeline_patch: 31,
  cluster_delete: 40,
  shadow_route: 500
});
export const RESOURCE_IDS = Object.freeze({ dataset: 4, model: 5, pipeline: 6, cluster: 8, shadow: 600 });
export const POLICY_IDS = Object.freeze({ alpha: 0, beta: 1, gamma: 2, delta: 3 });
export const IP_PREFIX_IDS = Object.freeze({ corp_east: 3, corp_west: 4, lab: 5, research: 9, unknown: 100 });

const POLICY_KEYS = Object.freeze(["alpha", "beta", "gamma", "delta"]);

function allowTemplate(index) {
  switch (index % 6) {
    case 0:
      return { policyKey: POLICY_KEYS[index & 3], method: "GET", role: "reader", path: "dataset_read", resource: "dataset", port: 443, ipPrefix: "corp_east" };
    case 1:
      return { policyKey: POLICY_KEYS[index & 3], method: "GET", role: "writer", path: "dataset_write", resource: "dataset", port: 443, ipPrefix: "corp_east" };
    case 2:
      return { policyKey: POLICY_KEYS[index & 3], method: "POST", role: "reader", path: "model_publish", resource: "model", port: 8443, ipPrefix: "corp_west" };
    case 3:
      return { policyKey: POLICY_KEYS[index & 3], method: "PUT", role: "trainer", path: "pipeline_train", resource: "pipeline", port: 9000, ipPrefix: "lab" };
    case 4:
      return { policyKey: POLICY_KEYS[index & 3], method: "PATCH", role: "operator", path: "pipeline_patch", resource: "pipeline", port: 9001, ipPrefix: "lab" };
    default:
      return { policyKey: POLICY_KEYS[index & 3], method: "DELETE", role: "auditor", path: "cluster_delete", resource: "cluster", port: 9443, ipPrefix: "research" };
  }
}

function refuseTemplate(index) {
  return {
    policyKey: POLICY_KEYS[index & 3],
    method: index % 2 === 0 ? "HEAD" : "GET",
    role: index % 2 === 0 ? "reader" : "blocked",
    path: "shadow_route",
    resource: "shadow",
    port: 20000 + (index % 2048),
    ipPrefix: "unknown"
  };
}

function rawRequest(index, template) {
  return {
    requestId: index + 1,
    policyKey: template.policyKey,
    method: template.method,
    role: template.role,
    path: template.path,
    resource: template.resource,
    port: template.port,
    ipPrefix: template.ipPrefix
  };
}

function scenarioObjects(count = FIXTURE_REQUEST_COUNT) {
  const allow = Array.from({ length: count }, (_, index) => rawRequest(index, allowTemplate(index)));
  const refuse = Array.from({ length: count }, (_, index) => rawRequest(index, refuseTemplate(index)));
  const mixed = Array.from({ length: count }, (_, index) => rawRequest(index, index % 2 === 0 ? allowTemplate(index >> 1) : refuseTemplate(index >> 1)));
  return { allow_burst: allow, refuse_burst: refuse, mixed_50_50: mixed };
}

export function pipelineFixture(count = FIXTURE_REQUEST_COUNT) {
  const scenarios = scenarioObjects(count);
  return {
    batch_size: BATCH_SIZE,
    sample_stride: LATENCY_SAMPLE_STRIDE,
    policy_keys: POLICY_KEYS,
    rules: benchmarkRules(),
    scenarios: Object.fromEntries(
      Object.entries(scenarios).map(([name, values]) => [name, values.map((value) => JSON.stringify(value))])
    )
  };
}

export function writePipelineFixtureFile(targetPath, count = FIXTURE_REQUEST_COUNT) {
  const fixture = pipelineFixture(count);
  fs.writeFileSync(targetPath, JSON.stringify(fixture, null, 2));
  return fixture;
}

export function normalizeParsedRequest(parsed) {
  return {
    requestId: parsed.requestId >>> 0,
    policyIndex: POLICY_IDS[parsed.policyKey] ?? 0,
    input: {
      method_id: METHOD_IDS[parsed.method] ?? 0,
      role_id: ROLE_IDS[parsed.role] ?? 0,
      path_id: PATH_IDS[parsed.path] ?? 0,
      resource_id: RESOURCE_IDS[parsed.resource] ?? 0,
      port: parsed.port >>> 0,
      ip_prefix_id: IP_PREFIX_IDS[parsed.ipPrefix] ?? 0
    }
  };
}

export function toAddonInput(input) {
  return {
    methodId: input.method_id,
    roleId: input.role_id,
    pathId: input.path_id,
    resourceId: input.resource_id,
    port: input.port,
    ipPrefixId: input.ip_prefix_id
  };
}

export function toAddonRules(rules) {
  return rules.map((rule) => ({
    decision: rule.decision,
    methodId: rule.method_id,
    roleId: rule.role_id,
    pathId: rule.path_id,
    resourceId: rule.resource_id,
    port: rule.port,
    ipPrefixId: rule.ip_prefix_id
  }));
}

export function createCompiledPolicySet() {
  const compiled = compileNodeRules(benchmarkRules());
  return [compiled, compiled, compiled, compiled];
}

export function sampleExtrema(values) {
  if (!values.length) return { min: 0, max: 0 };
  let min = values[0];
  let max = values[0];
  for (let index = 1; index < values.length; index += 1) {
    const value = values[index];
    if (value < min) min = value;
    if (value > max) max = value;
  }
  return { min, max };
}

export function aggregatePipelineTrials(pathName, scenarioName, trialSummaries) {
  const metrics = [
    "throughput_rps",
    "latency_avg_ms",
    "latency_p95_ms",
    "latency_min_ms",
    "latency_max_ms"
  ];

  const aggregate = {
    path: pathName,
    scenario: scenarioName,
    trial_count: trialSummaries.length
  };

  for (const metric of metrics) {
    const values = trialSummaries.map((trial) => trial[metric]);
    aggregate[metric] = {
      median: Number(median(values).toFixed(4)),
      spread: spread(values)
    };
  }

  for (const metric of ["allow_count", "refuse_count", "decision_checksum"]) {
    const values = trialSummaries.map((trial) => trial[metric]);
    aggregate[metric] = {
      median: Number(median(values).toFixed(2)),
      spread: spread(values)
    };
  }

  return aggregate;
}
