import { readFileSync } from "node:fs";

import { buildIr, buildPolicyIr } from "../policy/compiler/buildIr.js";
import { compileIr } from "../policy/compiler/compileIr.js";
import { parsePolicy } from "../policy/compiler/parsePolicy.js";
import { verifyIr } from "../policy/compiler/verifyIr.js";
import { evaluateCompiled } from "../policy/runtime/evaluateCompiled.js";
import { CompiledPolicy, PolicyArtifact, PolicyIr, VerificationReport } from "../policy/runtime/types.js";

export type { CompiledPolicy, PolicyArtifact, PolicyIr, VerificationReport };
export { buildPolicyIr };
export const evaluateCompiledPolicy = evaluateCompiled;

function refusalReport(reason: string, threshold = 0): VerificationReport {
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

export function verifyAndCompilePolicyBundle(input: {
  policyPath: string;
  requestSchemaPath: string;
}): { ok: true; compiled: CompiledPolicy; report: VerificationReport; artifact: PolicyArtifact; ir: PolicyIr } | { ok: false; report: VerificationReport } {
  let rawPolicy: unknown;
  try {
    rawPolicy = JSON.parse(readFileSync(input.policyPath, "utf8"));
  } catch {
    return { ok: false, report: refusalReport("POLICY_BUNDLE_CORRUPTED") };
  }

  const parsed = parsePolicy(rawPolicy);
  if (!parsed.ok) {
    return { ok: false, report: refusalReport(parsed.code) };
  }

  const irResult = buildIr(parsed.artifact);
  if (!irResult.ok) {
    return {
      ok: false,
      report: refusalReport(irResult.code, parsed.artifact.verifier.complexity_threshold)
    };
  }

  const verification = verifyIr({
    artifact: parsed.artifact,
    ir: irResult.ir,
    requestSchemaPath: input.requestSchemaPath
  });
  if (!verification.ok) {
    return { ok: false, report: verification.report };
  }

  const compilation = compileIr({ artifact: parsed.artifact, ir: irResult.ir });
  if (!compilation.ok) {
    return {
      ok: false,
      report: refusalReport(compilation.code, parsed.artifact.verifier.complexity_threshold)
    };
  }

  return {
    ok: true,
    compiled: compilation.compiled,
    report: verification.report,
    artifact: parsed.artifact,
    ir: irResult.ir
  };
}
