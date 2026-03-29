import Fastify from "fastify";
import { existsSync, readFileSync } from "node:fs";
import { basename, dirname, join } from "node:path";
import { createHash, createPublicKey } from "node:crypto";
import { fileURLToPath } from "node:url";
import { monitorEventLoopDelay } from "node:perf_hooks";

import { appendDecision, flushAuditQueueSync, getAuditQueueState, initAuditClient, registerAuditHook } from "../audit/appendOnlyLog.js";
import { requireSigningMaterial } from "../crypto/sign.js";
import { computeDecisionHash, computeEntryHash, sha256HexStableJson } from "../crypto/hash.js";
import { POLICY_CANONICALIZATION_VERSION, computePolicyHash, parsePolicyJsonStrict, readImmutablePolicyKeyMap, verifyPolicyCanonical } from "../crypto/policyCanonical.js";
import { SignerPool } from "../crypto/signerPool.js";
import { computeCost, readPricingSnapshot, zeroCostBreakdown, zeroPricingSnapshot } from "../decision/costMeter.js";
import { generateStructuralSignature } from "../crypto/ssg.js";
import { ReceiptReasonCode, normalizeRuntimeRejectReason } from "./reasonCodes.js";
import {
  getMetrics,
  initMetrics,
  ram0na_activation_failures_total,
  ram0na_active_policy_version_info,
  ram0na_audit_queue_capacity,
  ram0na_audit_queue_depth,
  ram0na_decision_latency_seconds,
  ram0na_decisions_allow_total,
  ram0na_decisions_refuse_total,
  ram0na_policy_load_failures_total,
  ram0na_policy_reload_failures_total,
  ram0na_policy_reload_latency_seconds,
  ram0na_policy_reload_total,
  ram0na_ready,
  ram0na_refusals_total,
  ram0na_request_validation_latency_seconds,
  ram0na_requests_total
} from "../metrics/index.js";
import { buildIr } from "../policy/compiler/buildIr.js";
import { compileIr } from "../policy/compiler/compileIr.js";
import { parsePolicy } from "../policy/compiler/parsePolicy.js";
import { verifyIr } from "../policy/compiler/verifyIr.js";
import { evaluateCompiled } from "../policy/runtime/evaluateCompiled.js";
import {
  ActivationRefusalCode,
  CompiledPolicy,
  PolicyArtifact,
  PolicyRules,
  Ram0naRequest,
  VerificationReport
} from "../policy/runtime/types.js";
import { validateRam0naRequest } from "../validate/validateRequest.js";

const FALLBACK_TRUST_ROOT_PUBKEY = `-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEA1lD3uu2ldpkpfL5NjTdJVBFa8Dho7503P1LvTmse1VQ=
-----END PUBLIC KEY-----`;
const API_VERSION_HEADER = "x-ram0na-api-version";
const API_VERSION_VALUE = "v1";


const AUDIT_REQUIRED = process.env.RAM0NA_AUDIT_REQUIRED === "true";
let structuredAuditHookRegistered = false;

const SELF_CHECK_REQUEST: unknown = {
  ram0na: "ram0na-request",
  id: "self-check-allow",
  submitted_at: "2026-03-01T12:00:00Z",
  submitter: { principal: "ram0na-self-check" },
  action: "TRAIN",
  payload: {
    workload: { kind: "ML_TRAINING", name: "mnist-base", project_id: "p-001" },
    artifacts: {
      container_image: "ghcr.io/mnde-systems/pytorch:stable",
      code_hash: "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      dataset_hashes: ["sha256:abcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcdefabcd"],
      cve_score_max: 0,
      is_attested: true,
      contains_secrets: false,
      is_deprecated_data: false
    },
    resources: {
      cpu_cores: 4,
      ram_gb: 16,
      gpu: "A100",
      gpu_count: 1,
      region: "us-east-1",
      expected_gpu_utilization: 70
    },
    limits: {
      max_runtime_minutes: 30,
      max_parallelism: 1,
      has_convergence_guards: true,
      batch_size: 32
    },
    budget: { max_usd: 10, currency: "USD", cost_center: "research-01" }
  }
};

export type EvalMode = "baseline_compiled" | "verifier_compiled";
export type BootStatus = "VERIFIED" | "FAIL_CLOSED_ACTIVE";
export type ReadyStatus = "READY" | "FAIL_CLOSED_READY";
export type BootState =
  | "BOOTING"
  | "ARTIFACT_LOADING"
  | "ARTIFACT_VERIFIED"
  | "POLICY_COMPILED"
  | "DEPENDENCIES_READY"
  | "SELF_CHECK_PASSED"
  | "READY"
  | "FAIL_CLOSED_ACTIVE";
export type RuntimeActivationCode =
  | ActivationRefusalCode
  | "VERIFICATION_PASS"
  | "RUNTIME_NOT_READY"
  | "RUNTIME_DEPENDENCY_UNHEALTHY"
  | "RUNTIME_SELF_CHECK_FAILED";

type VerifiedPolicyMeta = {
  policyHash: string;
  policyVersion: string;
  trustRootFingerprint: string;
  canonicalizationVersion: string;
  policyKeyIdsUsed: string[];
  policySignatureCount: number;
};

type DecisionCore = {
  request_hash: string;
  decision: "ALLOW" | "REJECT";
  allow: boolean;
  reason: string;
  policy_version: string;
  policy_hash: string;
  canonicalization_version: string;
  policy_key_ids_used: string[];
  policy_signature_count: number;
  total_cost_usd: number;
  allowed_cost_usd: number;
  prevented_cost_usd: number;
  decision_hash: string;
  entry_hash: string;
  decision_id: string;
};

type SelfCheckState = {
  pass: boolean;
  reason: string;
};

type RuntimeGate = {
  ready: boolean;
  readyStatus: ReadyStatus;
  bootState: BootState;
  activationCode: RuntimeActivationCode;
  signerHealthy: boolean;
  auditHealthy: boolean;
};

export type RuntimeState = {
  evalMode: EvalMode;
  policyPath: string;
  requestSchemaPath: string;
  compiledPolicy: CompiledPolicy | null;
  verifierReport: VerificationReport | null;
  activationCode: RuntimeActivationCode;
  bootStatus: BootStatus;
  bootState: BootState;
  readyStatus: ReadyStatus;
  verifiedPolicyMeta: VerifiedPolicyMeta;
  policyArtifact: PolicyArtifact | null;
  costModel: {
    usd_per_gpu_hour: Record<string, number>;
    usd_per_cpu_hour: number;
    usd_per_gb_ram_hour: number;
  } | null;
  perfProbe: ReturnType<typeof monitorEventLoopDelay>;
  signerPool: SignerPool;
  selfCheck: SelfCheckState;
  lastReloadAt: string | null;
  receiptCache: Map<string, Record<string, unknown>>;
  nextDecisionId: () => string;
};

function sha256Hex(input: string | Buffer): string {
  return createHash("sha256").update(input).digest("hex");
}

function readTrustRootPem(): string {
  if (process.env.RAM0NA_TRUST_ROOT_PUBKEY) {
    return process.env.RAM0NA_TRUST_ROOT_PUBKEY;
  }

  const diskPath = fileURLToPath(new URL("../../data/keys/ed25519-public.pem", import.meta.url));
  if (existsSync(diskPath)) {
    return readFileSync(diskPath, "utf8");
  }

  return FALLBACK_TRUST_ROOT_PUBKEY;
}

function trustRootFingerprint(pem: string): string {
  const der = createPublicKey(pem).export({ type: "spki", format: "der" }) as Buffer;
  return `sha256:${sha256Hex(der)}`;
}

function unknownVerifiedMeta(reason: string, trustRootPem: string): VerifiedPolicyMeta {
  return {
    policyHash: `unverified:${reason}`,
    policyVersion: "unknown",
    trustRootFingerprint: trustRootFingerprint(trustRootPem),
    canonicalizationVersion: POLICY_CANONICALIZATION_VERSION,
    policyKeyIdsUsed: [],
    policySignatureCount: 0
  };
}


function sortedStrings(values: string[]): string[] {
  return [...values].sort((left, right) => (left < right ? -1 : left > right ? 1 : 0));
}

function sameStringSet(left: string[], right: string[]): boolean {
  const leftSorted = sortedStrings(left);
  const rightSorted = sortedStrings(right);
  if (leftSorted.length !== rightSorted.length) {
    return false;
  }
  for (let index = 0; index < leftSorted.length; index += 1) {
    if (leftSorted[index] !== rightSorted[index]) {
      return false;
    }
  }
  return true;
}

function verifyRequestSchemaIntegrity(requestSchemaPath: string): { ok: true } | { ok: false; code: ActivationRefusalCode } {
  try {
    if (!existsSync(requestSchemaPath)) {
      return { ok: false, code: "POLICY_SCHEMA_INVALID" };
    }

    const schemaBytes = readFileSync(requestSchemaPath);
    JSON.parse(schemaBytes.toString("utf8"));

    const manifestPath = join(dirname(requestSchemaPath), "schema-manifest.json");
    if (!existsSync(manifestPath)) {
      return { ok: false, code: "POLICY_SCHEMA_INVALID" };
    }

    const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
      schema_file?: string;
      schema_sha256?: string;
    };

    if (manifest.schema_file !== basename(requestSchemaPath)) {
      return { ok: false, code: "POLICY_SCHEMA_INVALID" };
    }

    const schemaHash = sha256Hex(schemaBytes);
    if (manifest.schema_sha256 !== schemaHash) {
      return { ok: false, code: "POLICY_SCHEMA_INVALID" };
    }

    return { ok: true };
  } catch {
    return { ok: false, code: "POLICY_SCHEMA_INVALID" };
  }
}

function verifyPolicySignature(policyPath: string, trustRootPem: string): { ok: true; meta: VerifiedPolicyMeta; rawPolicy: unknown } | { ok: false; code: ActivationRefusalCode; meta: VerifiedPolicyMeta } {
  if (!existsSync(policyPath)) {
    return {
      ok: false,
      code: "POLICY_MISSING",
      meta: unknownVerifiedMeta("POLICY_MISSING", trustRootPem)
    };
  }

  let parsed: unknown;
  try {
    parsed = parsePolicyJsonStrict(readFileSync(policyPath, "utf8"));
  } catch (error) {
    const code = error instanceof Error && error.message === "POLICY_BUNDLE_CORRUPTED"
      ? "POLICY_BUNDLE_CORRUPTED"
      : "POLICY_SIGNATURE_INVALID";
    return {
      ok: false,
      code,
      meta: unknownVerifiedMeta(code, trustRootPem)
    };
  }

  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }

  let keyMap;
  try {
    keyMap = readImmutablePolicyKeyMap();
  } catch {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }
  const immutableAllowedKeyIds = [...keyMap.keys()].sort();
  if (immutableAllowedKeyIds.length === 0) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }

  const policy = parsed as Record<string, unknown>;
  if (policy.canonicalization_version !== POLICY_CANONICALIZATION_VERSION) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }
  if (!Array.isArray(policy.allowed_key_ids) || !policy.allowed_key_ids.every((entry) => typeof entry === "string" && entry.length > 0)) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }
  const policyAllowedKeyIds = [...policy.allowed_key_ids as string[]].sort();
  if (!sameStringSet(policyAllowedKeyIds, immutableAllowedKeyIds)) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }
  if (!Number.isInteger(policy.required_signatures) || (policy.required_signatures as number) < 1 || (policy.required_signatures as number) > policyAllowedKeyIds.length) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }
  if (typeof policy.key_set_version !== "string" || policy.key_set_version.length === 0) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }
  if (!Array.isArray(policy.signatures) || policy.signatures.length === 0) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }

  const uniqueValidSignatures = new Set<string>();
  const policyKeyIdsUsed = new Set<string>();
  for (const signatureEntry of policy.signatures) {
    if (!signatureEntry || typeof signatureEntry !== "object" || Array.isArray(signatureEntry)) {
      return { ok: false, code: "POLICY_SIGNATURE_INVALID", meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem) };
    }
    const signature = signatureEntry as Record<string, unknown>;
    if (!sameStringSet(Object.keys(signature), ["algorithm", "key_id", "signature"])) {
      return { ok: false, code: "POLICY_SIGNATURE_INVALID", meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem) };
    }
    if (typeof signature.key_id !== "string" || typeof signature.signature !== "string" || signature.algorithm !== "ed25519") {
      return { ok: false, code: "POLICY_SIGNATURE_INVALID", meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem) };
    }
    const key = keyMap.get(signature.key_id);
    if (!key) {
      return { ok: false, code: "POLICY_SIGNATURE_INVALID", meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem) };
    }
    const token = String(signature.key_id) + ":" + String(signature.signature);
    if (uniqueValidSignatures.has(token)) {
      continue;
    }
    if (verifyPolicyCanonical(parsed, signature.signature, key.publicKeyPem)) {
      uniqueValidSignatures.add(token);
      policyKeyIdsUsed.add(signature.key_id);
    }
  }

  if (policyKeyIdsUsed.size < (policy.required_signatures as number)) {
    return {
      ok: false,
      code: "POLICY_SIGNATURE_INVALID",
      meta: unknownVerifiedMeta("POLICY_SIGNATURE_INVALID", trustRootPem)
    };
  }

  return {
    ok: true,
    rawPolicy: parsed,
    meta: {
      policyHash: computePolicyHash(parsed),
      policyVersion: String(policy.version || "unknown"),
      trustRootFingerprint: immutableAllowedKeyIds.join(","),
      canonicalizationVersion: POLICY_CANONICALIZATION_VERSION,
      policyKeyIdsUsed: [...policyKeyIdsUsed].sort(),
      policySignatureCount: uniqueValidSignatures.size
    }
  };
}

function refusalReport(reason: RuntimeActivationCode, threshold = Number(process.env.POLICY_VERIFIER_MAX_COMPLEXITY || "500")): VerificationReport {
  return {
    pass: false,
    reason,
    ruleCount: 0,
    branchDepth: 0,
    lookupOps: 0,
    complexityScore: 0,
    complexityThreshold: threshold
  };
}

function activatePolicy(input: {
  policyPath: string;
  requestSchemaPath: string;
  evalMode: EvalMode;
}): {
  compiledPolicy: CompiledPolicy | null;
  verifierReport: VerificationReport;
  activationCode: ActivationRefusalCode | "VERIFICATION_PASS";
  verifiedPolicyMeta: VerifiedPolicyMeta;
  policyArtifact: PolicyArtifact | null;
  costModel: {
    usd_per_gpu_hour: Record<string, number>;
    usd_per_cpu_hour: number;
    usd_per_gb_ram_hour: number;
  } | null;
} {
  const trustRootPem = readTrustRootPem();
  const schemaIntegrity = verifyRequestSchemaIntegrity(input.requestSchemaPath);
  if (!schemaIntegrity.ok) {
    return {
      compiledPolicy: null,
      verifierReport: refusalReport(schemaIntegrity.code),
      activationCode: schemaIntegrity.code,
      verifiedPolicyMeta: unknownVerifiedMeta(schemaIntegrity.code, trustRootPem),
      policyArtifact: null,
      costModel: null
    };
  }

  const signature = verifyPolicySignature(input.policyPath, trustRootPem);
  if (!signature.ok) {
    return {
      compiledPolicy: null,
      verifierReport: refusalReport(signature.code),
      activationCode: signature.code,
      verifiedPolicyMeta: signature.meta,
      policyArtifact: null,
      costModel: null
    };
  }

  const parsed = parsePolicy(signature.rawPolicy);
  if (!parsed.ok) {
    return {
      compiledPolicy: null,
      verifierReport: refusalReport(parsed.code),
      activationCode: parsed.code,
      verifiedPolicyMeta: signature.meta,
      policyArtifact: null,
      costModel: null
    };
  }

  const irResult = buildIr(parsed.artifact);
  if (!irResult.ok) {
    return {
      compiledPolicy: null,
      verifierReport: refusalReport(irResult.code, parsed.artifact.verifier.complexity_threshold),
      activationCode: irResult.code,
      verifiedPolicyMeta: signature.meta,
      policyArtifact: null,
      costModel: null
    };
  }

  let verifierReport: VerificationReport;
  if (input.evalMode === "verifier_compiled") {
    const verification = verifyIr({
      artifact: parsed.artifact,
      ir: irResult.ir,
      requestSchemaPath: input.requestSchemaPath
    });
    if (!verification.ok) {
      return {
        compiledPolicy: null,
        verifierReport: verification.report,
        activationCode: verification.report.reason as ActivationRefusalCode,
        verifiedPolicyMeta: signature.meta,
        policyArtifact: null,
        costModel: null
      };
    }
    verifierReport = verification.report;
  } else {
    verifierReport = {
      pass: true,
      reason: "VERIFICATION_PASS",
      ruleCount: irResult.ir.nodes.length,
      branchDepth: irResult.ir.nodes.length,
      lookupOps: irResult.ir.nodes.reduce((sum, node) => sum + node.reads.length, 0),
      complexityScore: irResult.ir.nodes.length,
      complexityThreshold: parsed.artifact.verifier.complexity_threshold
    };
  }

  const compilation = compileIr({ artifact: parsed.artifact, ir: irResult.ir });
  if (!compilation.ok) {
    return {
      compiledPolicy: null,
      verifierReport: refusalReport(compilation.code, parsed.artifact.verifier.complexity_threshold),
      activationCode: compilation.code,
      verifiedPolicyMeta: signature.meta,
      policyArtifact: null,
      costModel: null
    };
  }

  return {
    compiledPolicy: compilation.compiled,
    verifierReport,
    activationCode: "VERIFICATION_PASS",
    verifiedPolicyMeta: signature.meta,
    policyArtifact: parsed.artifact,
    costModel: parsed.artifact.rules.cost_model
  };
}

function ensureStructuredAuditHook() {
  if (structuredAuditHookRegistered) {
    return;
  }
  registerAuditHook((entry) => {
    if (process.env.RAM0NA_AUDIT_STDOUT_JSON !== "true") {
      return;
    }
    console.log(JSON.stringify({
      type: "ram0na_audit",
      ts: entry.ts,
      entry_hash: entry.entry_hash,
      prev_hash: entry.prev_hash,
      request_hash: entry.request_hash,
      allow: entry.allow,
      reason: entry.reason,
      policy_version: entry.policy_version
    }));
  });
  structuredAuditHookRegistered = true;
}

function syncRuntimeMetrics(state: RuntimeState) {
  const gate = currentRuntimeGate(state);
  const audit = getAuditQueueState();
  ram0na_ready.set(gate.ready ? 1 : 0);
  ram0na_audit_queue_depth.set(audit.depth);
  ram0na_audit_queue_capacity.set(audit.capacity);
  ram0na_active_policy_version_info.reset();
  ram0na_active_policy_version_info.set({
    policy_version: state.verifiedPolicyMeta.policyVersion,
    artifact_hash: state.verifiedPolicyMeta.policyHash,
    eval_mode: state.evalMode
  }, 1);
}

function applyActivationResult(
  state: RuntimeState,
  activation: {
    compiledPolicy: CompiledPolicy | null;
    verifierReport: VerificationReport;
    activationCode: ActivationRefusalCode | "VERIFICATION_PASS";
    verifiedPolicyMeta: VerifiedPolicyMeta;
    costModel: PolicyRules["cost_model"] | null;
  }
) {
  state.compiledPolicy = activation.compiledPolicy;
  state.verifierReport = activation.verifierReport;
  state.activationCode = activation.activationCode;
  state.verifiedPolicyMeta = activation.verifiedPolicyMeta;
  state.costModel = activation.costModel;
  state.readyStatus = "FAIL_CLOSED_READY";
  state.bootStatus = "FAIL_CLOSED_ACTIVE";
  state.bootState = activation.activationCode === "VERIFICATION_PASS" ? "ARTIFACT_VERIFIED" : "FAIL_CLOSED_ACTIVE";
  state.selfCheck = {
    pass: false,
    reason: activation.activationCode === "VERIFICATION_PASS" ? "SELF_CHECK_NOT_RUN" : activation.activationCode
  };

  if (activation.compiledPolicy) {
    state.bootState = "POLICY_COMPILED";
    const selfCheck = runStartupSelfCheck(activation.compiledPolicy);
    state.selfCheck = selfCheck;
    if (!selfCheck.pass) {
      state.compiledPolicy = null;
      state.activationCode = "RUNTIME_SELF_CHECK_FAILED";
      state.bootState = "FAIL_CLOSED_ACTIVE";
      state.readyStatus = "FAIL_CLOSED_READY";
      state.bootStatus = "FAIL_CLOSED_ACTIVE";
    } else {
      state.activationCode = "VERIFICATION_PASS";
      state.bootStatus = "VERIFIED";
      state.bootState = "SELF_CHECK_PASSED";
      const gate = currentRuntimeGate(state);
      state.readyStatus = gate.readyStatus;
      if (gate.ready) {
        state.bootState = "READY";
      }
    }
  } else {
    ram0na_policy_load_failures_total.inc();
    ram0na_activation_failures_total.inc({ code: activation.activationCode });
  }

  syncRuntimeMetrics(state);
}

export function reloadRuntimeState(state: RuntimeState, nextPolicyPath?: string) {
  const started = process.hrtime.bigint();
  const policyPath = nextPolicyPath ?? state.policyPath;
  ram0na_policy_reload_total.inc();
  const activation = activatePolicy({ policyPath, requestSchemaPath: state.requestSchemaPath, evalMode: state.evalMode });
  if (activation.activationCode !== "VERIFICATION_PASS") {
    ram0na_policy_reload_failures_total.inc({ code: activation.activationCode });
    ram0na_policy_reload_latency_seconds.observe(Number(process.hrtime.bigint() - started) / 1e9);
    syncRuntimeMetrics(state);
    return { ok: false as const, activationCode: activation.activationCode, verifierReport: activation.verifierReport };
  }

  state.policyPath = policyPath;
  state.lastReloadAt = new Date().toISOString();
  applyActivationResult(state, activation);
  ram0na_policy_reload_latency_seconds.observe(Number(process.hrtime.bigint() - started) / 1e9);
  return { ok: true as const, activationCode: state.activationCode, verifierReport: state.verifierReport };
}

function runStartupSelfCheck(compiledPolicy: CompiledPolicy): SelfCheckState {
  const validation = validateRam0naRequest(SELF_CHECK_REQUEST);
  if (!validation.ok) {
    return { pass: false, reason: "SELF_CHECK_SCHEMA_INVALID" };
  }

  const decision = evaluateCompiled(compiledPolicy, SELF_CHECK_REQUEST as Ram0naRequest);
  if (!decision.allow) {
    return { pass: false, reason: decision.reason || "SELF_CHECK_DECISION_REFUSED" };
  }

  return { pass: true, reason: "SELF_CHECK_ALLOW_PASS" };
}

function currentRuntimeGate(state: RuntimeState): RuntimeGate {
  const signerHealthy = state.signerPool.getState().healthy;
  const auditHealthy = getAuditQueueState().healthy;

  if (!state.compiledPolicy) {
    return {
      ready: false,
      readyStatus: "FAIL_CLOSED_READY",
      bootState: "FAIL_CLOSED_ACTIVE",
      activationCode: state.activationCode,
      signerHealthy,
      auditHealthy
    };
  }

  if (!state.selfCheck.pass) {
    return {
      ready: false,
      readyStatus: "FAIL_CLOSED_READY",
      bootState: "FAIL_CLOSED_ACTIVE",
      activationCode: "RUNTIME_SELF_CHECK_FAILED",
      signerHealthy,
      auditHealthy
    };
  }

  return {
    ready: true,
    readyStatus: "READY",
    bootState: "READY",
    activationCode: "VERIFICATION_PASS",
    signerHealthy,
    auditHealthy
  };
}

function readyRefusalReason(state: RuntimeState): RuntimeActivationCode {
  return currentRuntimeGate(state).activationCode;
}

function failClosedDecision(_state: RuntimeState) {
  return {
    allow: false as const,
    reason: ReceiptReasonCode.ERR_RUNTIME_NOT_READY
  };
}

function evaluateDecision(state: RuntimeState, body: Ram0naRequest) {
  if (!currentRuntimeGate(state).ready || !state.compiledPolicy) {
    return failClosedDecision(state);
  }
  if (process.env.DEBUG_FAIL_EVALUATION === "true") {
    throw new Error("DEBUG_INJECTED_EVALUATOR_CRASH");
  }
  return evaluateCompiled(state.compiledPolicy, body);
}

async function signAndAuditDecision(state: RuntimeState, core: DecisionCore, body: unknown, allow: boolean) {
  const signed = await state.signerPool.sign({
    entry_hash: core.entry_hash
  });

  let ssig: string | undefined;
  if (!allow && validateRam0naRequest(body).ok) {
    const ssgRes = generateStructuralSignature(body as Ram0naRequest, "GLOBAL");
    if ("ssig" in ssgRes) {
      ssig = ssgRes.ssig;
    }
  }

  const auditEntry: Parameters<typeof appendDecision>[0] = {
    request_hash: core.request_hash,
    decision_hash: core.decision_hash,
    entry_hash: core.entry_hash,
    allow,
    reason: core.reason,
    policy_version: core.policy_version,
    signed
  };
  if (ssig) {
    auditEntry.ssig = ssig;
  }
  const auditResult = appendDecision(auditEntry);

  return { signed, ssig, auditResult };
}

function buildDecisionCore(
  state: RuntimeState,
  request_hash: string,
  decision: "ALLOW" | "REJECT",
  reason: string,
  pricing: {
    usd_per_gpu_hour: number;
    usd_per_cpu_hour: number;
    usd_per_gb_ram_hour: number;
  },
  cost: {
    total_cost_usd: number;
    allowed_cost_usd: number;
    prevented_cost_usd: number;
  }
): DecisionCore {
  const policy_version = state.verifiedPolicyMeta.policyVersion;
  const policy_hash = state.verifiedPolicyMeta.policyHash;
  const canonicalization_version = state.verifiedPolicyMeta.canonicalizationVersion;
  const policy_key_ids_used = state.verifiedPolicyMeta.policyKeyIdsUsed;
  const policy_signature_count = state.verifiedPolicyMeta.policySignatureCount;
  const decision_hash = computeDecisionHash({
    request_hash,
    decision,
    reason,
    policy_version,
    policy_hash,
    canonicalization_version,
    policy_key_ids_used,
    policy_signature_count,
    usd_per_gpu_hour: pricing.usd_per_gpu_hour,
    usd_per_cpu_hour: pricing.usd_per_cpu_hour,
    usd_per_gb_ram_hour: pricing.usd_per_gb_ram_hour,
    total_cost_usd: cost.total_cost_usd,
    allowed_cost_usd: cost.allowed_cost_usd,
    prevented_cost_usd: cost.prevented_cost_usd
  });
  const entry_hash = computeEntryHash({
    request_hash,
    decision_hash
  });

  return {
    request_hash,
    decision,
    allow: decision === "ALLOW",
    reason,
    policy_version,
    policy_hash,
    canonicalization_version,
    policy_key_ids_used,
    policy_signature_count,
    total_cost_usd: cost.total_cost_usd,
    allowed_cost_usd: cost.allowed_cost_usd,
    prevented_cost_usd: cost.prevented_cost_usd,
    decision_hash,
    entry_hash,
    decision_id: state.nextDecisionId()
  };
}

export function buildRuntimeState(policyPath: string, evalMode: EvalMode): RuntimeState {
  initMetrics();
  requireSigningMaterial();

  const requestSchemaPath = fileURLToPath(new URL("../schemas/ram0na-request.schema.json", import.meta.url));
  const perfProbe = monitorEventLoopDelay({ resolution: 20 });
  perfProbe.enable();

  const signerPool = new SignerPool();
  const nodeId = process.env.RAM0NA_NODE_ID || "node-local";
  const epochId = process.env.RAM0NA_EPOCH_ID || `${Date.now()}`;
  const workerId = process.env.RAM0NA_WORKER_ID || `${process.pid}`;
  initAuditClient({ nodeId, epochId, workerId });
  ensureStructuredAuditHook();

  let seq = 0;
  const state: RuntimeState = {
    evalMode,
    policyPath,
    requestSchemaPath,
    compiledPolicy: null,
    verifierReport: null,
    activationCode: "RUNTIME_NOT_READY",
    bootStatus: "FAIL_CLOSED_ACTIVE",
    bootState: "BOOTING",
    readyStatus: "FAIL_CLOSED_READY",
    verifiedPolicyMeta: unknownVerifiedMeta("BOOTING", readTrustRootPem()),
    policyArtifact: null,
    costModel: null,
    perfProbe,
    signerPool,
    selfCheck: { pass: false, reason: "SELF_CHECK_NOT_RUN" },
    lastReloadAt: null,
    receiptCache: new Map(),
    nextDecisionId: () => {
      seq += 1;
      return `${process.pid}-${seq}`;
    }
  };

  const activation = activatePolicy({ policyPath, requestSchemaPath, evalMode });
  applyActivationResult(state, activation);
  return state;
}
export function createVerifierApp(state: RuntimeState) {
  const app = Fastify({ logger: false });

  app.addHook("onRequest", async (req, reply) => {
    if (!req.url.startsWith("/v1/")) {
      return;
    }

    const apiVersion = req.headers[API_VERSION_HEADER];
    if (apiVersion === undefined) {
      reply
        .code(400)
        .header(API_VERSION_HEADER, API_VERSION_VALUE)
        .send({
          ok: false,
          allow: false,
          decision: "REJECT",
          reason: ReceiptReasonCode.ERR_API_VERSION_MISSING,
          expected_header: API_VERSION_HEADER,
          expected_value: API_VERSION_VALUE
        });
      return reply;
    }

    const normalized = Array.isArray(apiVersion) ? apiVersion[0] : apiVersion;
    if (normalized !== API_VERSION_VALUE) {
      reply
        .code(400)
        .header(API_VERSION_HEADER, API_VERSION_VALUE)
        .send({
          ok: false,
          allow: false,
          decision: "REJECT",
          reason: ReceiptReasonCode.ERR_API_VERSION_INVALID,
          expected_header: API_VERSION_HEADER,
          expected_value: API_VERSION_VALUE
        });
      return reply;
    }
  });

  app.addHook("onSend", async (req, reply, payload) => {
    if (req.url.startsWith("/v1/")) {
      reply.header(API_VERSION_HEADER, API_VERSION_VALUE);
    }
    return payload;
  });

  app.post("/v1/decide_static", async () => ({ decision: "allow", reason: "static", deterministic: true }));

  app.post("/v1/decide_policy", async (req, reply) => {
    const body = req.body as unknown;
    const start = process.hrtime.bigint();
    const validationStart = process.hrtime.bigint();
    const validation = validateRam0naRequest(body);
    ram0na_request_validation_latency_seconds.observe(Number(process.hrtime.bigint() - validationStart) / 1e9);

    if (!validation.ok) {
      ram0na_requests_total.inc({ action: (body as any)?.action || "UNKNOWN", result: "refuse" });
      ram0na_refusals_total.inc({ reason: validation.code });
      ram0na_decision_latency_seconds.observe(Number(process.hrtime.bigint() - start) / 1e9);
      reply.code(400);
      return validation;
    }

    const gate = currentRuntimeGate(state);
    if (!gate.ready) {
      const reason = gate.activationCode === "POLICY_SIGNATURE_INVALID" ? ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID : ReceiptReasonCode.ERR_RUNTIME_NOT_READY;
      const typedBody = body as Ram0naRequest;
      ram0na_requests_total.inc({ action: typedBody.action, result: "refuse" });
      ram0na_refusals_total.inc({ reason });
      ram0na_decisions_refuse_total.inc();
      ram0na_decision_latency_seconds.observe(Number(process.hrtime.bigint() - start) / 1e9);
      return { ok: true, allow: false, reason, deterministic: true, fail_closed: true };
    }

    const decision = evaluateDecision(state, body as Ram0naRequest);
    ram0na_requests_total.inc({ action: (body as Ram0naRequest).action, result: decision.allow ? "allow" : "refuse" });
    if (decision.allow) {
      ram0na_decisions_allow_total.inc();
    } else {
      ram0na_refusals_total.inc({ reason: decision.allow ? "POLICY_ALLOW" : normalizeRuntimeRejectReason(decision.reason) });
      ram0na_decisions_refuse_total.inc();
    }
    ram0na_decision_latency_seconds.observe(Number(process.hrtime.bigint() - start) / 1e9);

    return { ok: true, allow: decision.allow, reason: decision.allow ? "POLICY_ALLOW" : normalizeRuntimeRejectReason(decision.reason), deterministic: true };
  });

  function computeRequestHash(input: unknown) {
    try {
      return `sha256:${sha256HexStableJson(input)}`;
    } catch {
      throw new Error(ReceiptReasonCode.ERR_CANONICALIZATION);
    }
  }

  const handleFullDecision = async (body: unknown, reply: any) => {
    const start = process.hrtime.bigint();
    let requestHash: string;

    try {
      requestHash = computeRequestHash(body);
    } catch {
      reply.code(400);
      return {
        ok: false,
        decision: "REJECT",
        allow: false,
        reason: ReceiptReasonCode.ERR_CANONICALIZATION,
        request_hash: "",
        policy_hash: state.verifiedPolicyMeta.policyHash,
        total_cost_usd: 0,
        allowed_cost_usd: 0,
        prevented_cost_usd: 0,
        decision_hash: "",
        entry_hash: "",
        signature: ""
      };
    }

    const cached = state.receiptCache.get(requestHash);
    if (cached) {
      return structuredClone(cached);
    }

    const validation = validateRam0naRequest(body);
    const gate = currentRuntimeGate(state);
    const actionLabel = validation.ok ? (body as Ram0naRequest).action : ((body as any)?.action || "UNKNOWN");

    let decision: "ALLOW" | "REJECT" = "REJECT";
    let reason: string = ReceiptReasonCode.ERR_RUNTIME_NOT_READY;
    let cost = zeroCostBreakdown();
    let pricing = zeroPricingSnapshot();

    if (!validation.ok) {
      decision = "REJECT";
      reason = validation.code;
      reply.code(400);
    } else if (!gate.ready || !state.policyArtifact) {
      decision = "REJECT";
      reason = gate.activationCode === "POLICY_SIGNATURE_INVALID" ? ReceiptReasonCode.ERR_POLICY_SIGNATURE_INVALID : ReceiptReasonCode.ERR_RUNTIME_NOT_READY;
    } else {
      const request = body as Ram0naRequest;
      try {
        pricing = readPricingSnapshot(request.payload.resources, state.policyArtifact.rules.cost_model);
        cost = computeCost(request.payload.resources, request.payload.limits, state.policyArtifact.rules.cost_model);
        const evaluated = evaluateDecision(state, request);
        decision = evaluated.allow ? "ALLOW" : "REJECT";
        reason = evaluated.allow ? "POLICY_ALLOW" : normalizeRuntimeRejectReason(evaluated.reason);
      } catch {
        decision = "REJECT";
        reason = ReceiptReasonCode.ERR_COST_MODEL_INVALID;
        try {
          pricing = readPricingSnapshot(request.payload.resources, state.policyArtifact.rules.cost_model);
        } catch {
          pricing = zeroPricingSnapshot();
        }
        cost = zeroCostBreakdown();
      }
    }

    const allowed_cost_usd = decision === "ALLOW" ? cost.total_cost_usd : 0;
    const prevented_cost_usd = decision === "REJECT" ? cost.total_cost_usd : 0;

    const core = buildDecisionCore(state, requestHash, decision, reason, pricing, {
      total_cost_usd: cost.total_cost_usd,
      allowed_cost_usd,
      prevented_cost_usd
    });

    let signed;
    let ssig;
    let auditResult: ReturnType<typeof appendDecision> = { ok: false, reason: "AUDIT_IPC_UNAVAILABLE" };
    try {
      const signedDecision = await signAndAuditDecision(state, core, body, core.allow);
      signed = signedDecision.signed;
      ssig = signedDecision.ssig;
      auditResult = signedDecision.auditResult;
    } catch {
      reply.code(503);
      ram0na_requests_total.inc({ action: actionLabel, result: "refuse" });
      ram0na_refusals_total.inc({ reason: ReceiptReasonCode.ERR_SIGNER_UNAVAILABLE });
      ram0na_decisions_refuse_total.inc();
      ram0na_decision_latency_seconds.observe(Number(process.hrtime.bigint() - start) / 1e9);
      return {
        ok: false,
        decision: "REJECT",
        allow: false,
        reason: ReceiptReasonCode.ERR_SIGNER_UNAVAILABLE,
        request_hash: core.request_hash,
        policy_hash: core.policy_hash,
        canonicalization_version: core.canonicalization_version,
        policy_key_ids_used: core.policy_key_ids_used,
        policy_signature_count: core.policy_signature_count,
        total_cost_usd: core.total_cost_usd,
        allowed_cost_usd: core.allowed_cost_usd,
        prevented_cost_usd: core.prevented_cost_usd,
        decision_hash: core.decision_hash,
        entry_hash: core.entry_hash,
        signature: ""
      };
    }

    ram0na_requests_total.inc({ action: actionLabel, result: core.allow ? "allow" : "refuse" });
    if (core.allow) {
      ram0na_decisions_allow_total.inc();
    } else {
      ram0na_refusals_total.inc({ reason: core.reason });
      ram0na_decisions_refuse_total.inc();
    }
    ram0na_decision_latency_seconds.observe(Number(process.hrtime.bigint() - start) / 1e9);

    const response = {
      ok: true,
      decision: core.decision,
      allow: core.allow,
      reason: core.reason,
      request_hash: core.request_hash,
      policy_hash: core.policy_hash,
      canonicalization_version: core.canonicalization_version,
      policy_key_ids_used: core.policy_key_ids_used,
      policy_signature_count: core.policy_signature_count,
      total_cost_usd: core.total_cost_usd,
      allowed_cost_usd: core.allowed_cost_usd,
      prevented_cost_usd: core.prevented_cost_usd,
      decision_hash: core.decision_hash,
      entry_hash: core.entry_hash,
      decision_id: core.decision_id,
      signature: signed.signature.sig_b64,
      signed,
      verifier: {
        active: state.compiledPolicy !== null,
        pass: state.verifierReport?.pass ?? false,
        complexityScore: state.verifierReport?.complexityScore ?? null,
        reason: gate.activationCode,
        self_check_pass: state.selfCheck.pass,
        boot_state: gate.bootState
      },
      audit: auditResult,
      ...(ssig ? { ssig } : {})
    };

    state.receiptCache.set(requestHash, structuredClone(response));
    return response;
  };

  app.post("/v1/decide", async (req, reply) => handleFullDecision(req.body as unknown, reply));
  app.post("/v1/decide_full", async (req, reply) => handleFullDecision(req.body as unknown, reply));

  app.get("/diag/perf", async () => {
    const mem = process.memoryUsage();
    const cpu = process.cpuUsage();
    return {
      pid: process.pid,
      eval_mode: state.evalMode,
      worker_id: process.env.RAM0NA_WORKER_ID || `${process.pid}`,
      node_id: process.env.RAM0NA_NODE_ID || "node-local",
      epoch_id: process.env.RAM0NA_EPOCH_ID || "epoch-local",
      memory: {
        rss: mem.rss,
        heapUsed: mem.heapUsed,
        heapTotal: mem.heapTotal,
        external: mem.external,
        arrayBuffers: mem.arrayBuffers
      },
      cpu: {
        user: cpu.user,
        system: cpu.system
      },
      signer: state.signerPool.getState(),
      audit: getAuditQueueState(),
      event_loop_lag_ms: {
        p50: Number((state.perfProbe.percentile(50) / 1e6).toFixed(3)),
        p95: Number((state.perfProbe.percentile(95) / 1e6).toFixed(3)),
        p99: Number((state.perfProbe.percentile(99) / 1e6).toFixed(3))
      }
    };
  });

  app.get("/healthz", async () => {
    const gate = currentRuntimeGate(state);
    return {
      status: "OK",
      eval_mode: state.evalMode,
      boot_status: state.bootStatus,
      boot_state: gate.bootState,
      ready_status: gate.readyStatus,
      verifier_active: state.compiledPolicy !== null,
      signer_healthy: gate.signerHealthy,
      audit_healthy: gate.auditHealthy,
      self_check_pass: state.selfCheck.pass
    };
  });

  app.get("/readyz", async () => {
    const gate = currentRuntimeGate(state);
    return {
      status: gate.readyStatus,
      boot_state: gate.bootState,
      eval_mode: state.evalMode,
      artifact_hash: state.verifiedPolicyMeta.policyHash,
      policy_version: state.verifiedPolicyMeta.policyVersion,
      activation_code: gate.activationCode,
      signer_healthy: gate.signerHealthy,
      audit_healthy: gate.auditHealthy,
      self_check_pass: state.selfCheck.pass,
      self_check_reason: state.selfCheck.reason,
      last_reload_at: state.lastReloadAt,
      verifier: state.verifierReport,
      signer: state.signerPool.getState(),
      audit: getAuditQueueState()
    };
  });

  app.get("/policies", async () => ({
    policy_path: state.policyPath,
    artifact_hash: state.verifiedPolicyMeta.policyHash,
    policy_version: state.verifiedPolicyMeta.policyVersion,
    eval_mode: state.evalMode,
    activation_code: state.activationCode,
    last_reload_at: state.lastReloadAt
  }));

  app.post("/policies/reload", async (req, reply) => {
    const body = (req.body ?? {}) as { policyPath?: string };
    const reload = reloadRuntimeState(state, body.policyPath);
    if (!reload.ok) {
      reply.code(409);
      return {
        ok: false,
        activated: false,
        activation_code: reload.activationCode,
        verifier: reload.verifierReport,
        active_policy_version: state.verifiedPolicyMeta.policyVersion,
        active_artifact_hash: state.verifiedPolicyMeta.policyHash
      };
    }

    return {
      ok: true,
      activated: true,
      activation_code: state.activationCode,
      artifact_hash: state.verifiedPolicyMeta.policyHash,
      policy_version: state.verifiedPolicyMeta.policyVersion,
      last_reload_at: state.lastReloadAt,
      verifier: state.verifierReport
    };
  });

  app.get("/verifierz", async () => {
    const gate = currentRuntimeGate(state);
    return {
      active: state.compiledPolicy !== null,
      eval_mode: state.evalMode,
      activation_code: gate.activationCode,
      boot_state: gate.bootState,
      self_check_pass: state.selfCheck.pass,
      self_check_reason: state.selfCheck.reason,
      report: state.verifierReport
    };
  });

  app.get("/metrics", async (req, reply) => {
    syncRuntimeMetrics(state);
    const metrics = await getMetrics();
    reply.header("Content-Type", "text/plain").send(metrics);
  });

  return app;
}

export function installShutdownHooks(state?: RuntimeState) {
  const flushAndExit = async (code: number) => {
    try {
      flushAuditQueueSync();
      if (state) {
        await state.signerPool.close();
      }
    } catch (err) {
      console.error("AUDIT_FLUSH_FAILURE", err);
    }
    process.exit(code);
  };

  process.on("SIGINT", () => {
    void flushAndExit(0);
  });
  process.on("SIGTERM", () => {
    void flushAndExit(0);
  });
  process.on("beforeExit", () => {
    try {
      flushAuditQueueSync();
    } catch (err) {
      console.error("AUDIT_FLUSH_FAILURE", err);
    }
  });
}
















