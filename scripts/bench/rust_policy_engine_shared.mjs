import fs from "node:fs";

export const DECISION_REFUSE = 0;
export const DECISION_ALLOW = 1;
export const ANY_ID = 65535;
export const FIXTURE_INPUT_COUNT = Number(process.env.RAM0NA_POLICY_ENGINE_INPUTS || "4096");
export const LATENCY_SAMPLE_STRIDE = Number(process.env.RAM0NA_POLICY_ENGINE_SAMPLE_STRIDE || "256");

export function benchmarkRules() {
  return [
    { decision: DECISION_REFUSE, method_id: 7, role_id: ANY_ID, path_id: ANY_ID, resource_id: ANY_ID, port: ANY_ID, ip_prefix_id: ANY_ID },
    { decision: DECISION_REFUSE, method_id: ANY_ID, role_id: 13, path_id: ANY_ID, resource_id: ANY_ID, port: ANY_ID, ip_prefix_id: ANY_ID },
    { decision: DECISION_ALLOW, method_id: 1, role_id: 1, path_id: 10, resource_id: 4, port: 443, ip_prefix_id: 3 },
    { decision: DECISION_ALLOW, method_id: 1, role_id: 2, path_id: 11, resource_id: 4, port: 443, ip_prefix_id: 3 },
    { decision: DECISION_ALLOW, method_id: 2, role_id: 1, path_id: 20, resource_id: 5, port: 8443, ip_prefix_id: 4 },
    { decision: DECISION_ALLOW, method_id: 3, role_id: 3, path_id: 30, resource_id: 6, port: 9000, ip_prefix_id: 5 },
    { decision: DECISION_ALLOW, method_id: 4, role_id: 4, path_id: 31, resource_id: 6, port: 9001, ip_prefix_id: 5 },
    { decision: DECISION_ALLOW, method_id: 5, role_id: 5, path_id: 40, resource_id: 8, port: 9443, ip_prefix_id: 9 }
  ];
}

function allowTemplate(index) {
  switch (index % 6) {
    case 0:
      return { method_id: 1, role_id: 1, path_id: 10, resource_id: 4, port: 443, ip_prefix_id: 3 };
    case 1:
      return { method_id: 1, role_id: 2, path_id: 11, resource_id: 4, port: 443, ip_prefix_id: 3 };
    case 2:
      return { method_id: 2, role_id: 1, path_id: 20, resource_id: 5, port: 8443, ip_prefix_id: 4 };
    case 3:
      return { method_id: 3, role_id: 3, path_id: 30, resource_id: 6, port: 9000, ip_prefix_id: 5 };
    case 4:
      return { method_id: 4, role_id: 4, path_id: 31, resource_id: 6, port: 9001, ip_prefix_id: 5 };
    default:
      return { method_id: 5, role_id: 5, path_id: 40, resource_id: 8, port: 9443, ip_prefix_id: 9 };
  }
}

function refuseTemplate(index) {
  return {
    method_id: 100 + (index % 40),
    role_id: 40 + (index % 30),
    path_id: 500 + (index % 64),
    resource_id: 600 + (index % 64),
    port: 20000 + (index % 2048),
    ip_prefix_id: 100 + (index % 40)
  };
}

export function scenarioInputs(count = FIXTURE_INPUT_COUNT) {
  const allow = Array.from({ length: count }, (_, index) => allowTemplate(index));
  const refuse = Array.from({ length: count }, (_, index) => refuseTemplate(index));
  const mixed = Array.from({ length: count }, (_, index) => (index % 2 === 0 ? allowTemplate(index >> 1) : refuseTemplate(index >> 1)));

  return {
    allow_burst: allow,
    refuse_burst: refuse,
    mixed_50_50: mixed
  };
}

export function writeFixtureFile(targetPath, count = FIXTURE_INPUT_COUNT) {
  const fixture = {
    any_id: ANY_ID,
    decision_allow: DECISION_ALLOW,
    decision_refuse: DECISION_REFUSE,
    sample_stride: LATENCY_SAMPLE_STRIDE,
    rules: benchmarkRules(),
    scenarios: scenarioInputs(count)
  };
  fs.writeFileSync(targetPath, JSON.stringify(fixture, null, 2));
  return fixture;
}

export function compileNodeRules(rules) {
  const ruleCount = rules.length;
  const decisions = new Uint8Array(ruleCount);
  const methodIds = new Uint16Array(ruleCount);
  const roleIds = new Uint16Array(ruleCount);
  const pathIds = new Uint16Array(ruleCount);
  const resourceIds = new Uint16Array(ruleCount);
  const ports = new Uint16Array(ruleCount);
  const ipPrefixIds = new Uint16Array(ruleCount);

  for (let index = 0; index < ruleCount; index += 1) {
    const rule = rules[index];
    decisions[index] = rule.decision;
    methodIds[index] = rule.method_id;
    roleIds[index] = rule.role_id;
    pathIds[index] = rule.path_id;
    resourceIds[index] = rule.resource_id;
    ports[index] = rule.port;
    ipPrefixIds[index] = rule.ip_prefix_id;
  }

  return {
    ruleCount,
    decisions,
    methodIds,
    roleIds,
    pathIds,
    resourceIds,
    ports,
    ipPrefixIds
  };
}

export function evaluateNodeCompiled(compiled, input) {
  for (let index = 0; index < compiled.ruleCount; index += 1) {
    if (compiled.methodIds[index] !== ANY_ID && compiled.methodIds[index] !== input.method_id) continue;
    if (compiled.roleIds[index] !== ANY_ID && compiled.roleIds[index] !== input.role_id) continue;
    if (compiled.pathIds[index] !== ANY_ID && compiled.pathIds[index] !== input.path_id) continue;
    if (compiled.resourceIds[index] !== ANY_ID && compiled.resourceIds[index] !== input.resource_id) continue;
    if (compiled.ports[index] !== ANY_ID && compiled.ports[index] !== input.port) continue;
    if (compiled.ipPrefixIds[index] !== ANY_ID && compiled.ipPrefixIds[index] !== input.ip_prefix_id) continue;
    return compiled.decisions[index];
  }
  return DECISION_REFUSE;
}

export function percentile(values, ratio) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const index = Math.min(sorted.length - 1, Math.ceil(sorted.length * ratio) - 1);
  return sorted[index];
}

export function median(values) {
  if (!values.length) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  return sorted.length % 2 === 0 ? (sorted[mid - 1] + sorted[mid]) / 2 : sorted[mid];
}

export function spread(values) {
  return {
    min: Math.min(...values),
    max: Math.max(...values),
    range: Math.max(...values) - Math.min(...values)
  };
}

export function aggregateTrials(pathName, scenarioName, trialSummaries) {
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

  aggregate.allow_count = {
    median: Number(median(trialSummaries.map((trial) => trial.allow_count)).toFixed(2)),
    spread: spread(trialSummaries.map((trial) => trial.allow_count))
  };
  aggregate.refuse_count = {
    median: Number(median(trialSummaries.map((trial) => trial.refuse_count)).toFixed(2)),
    spread: spread(trialSummaries.map((trial) => trial.refuse_count))
  };

  return aggregate;
}

export function formatDelta(candidateValue, baselineValue) {
  if (baselineValue === 0) {
    return { absolute: candidateValue - baselineValue, percent: 0 };
  }
  return {
    absolute: candidateValue - baselineValue,
    percent: ((candidateValue - baselineValue) / baselineValue) * 100
  };
}
