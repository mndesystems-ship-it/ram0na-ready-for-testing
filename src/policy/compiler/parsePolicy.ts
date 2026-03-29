import { validateRam0naPolicy } from "../../validate/validatePolicy.js";
import { ParsePolicyResult, PolicyArtifact } from "../runtime/types.js";

function asObject(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

export function parsePolicy(input: unknown): ParsePolicyResult {
  const root = asObject(input);
  if (!root) {
    return { ok: false, code: "POLICY_SCHEMA_INVALID" };
  }

  if (!("verifier" in root)) {
    return { ok: false, code: "VERIFIER_SECTION_MISSING" };
  }

  const verifier = asObject(root.verifier);
  if (!verifier) {
    return { ok: false, code: "VERIFIER_SECTION_MISSING" };
  }

  if (!("mode" in verifier)) {
    return { ok: false, code: "VERIFIER_MODE_MISSING" };
  }

  if (verifier.mode !== "compiled_graph_v1" && verifier.mode !== "compiled_derived_v1") {
    return { ok: false, code: "VERIFIER_MODE_INVALID" };
  }

  if (verifier.mode === "compiled_graph_v1") {
    const graph = asObject(verifier.graph);
    if (!graph || !Array.isArray(graph.nodes)) {
      return { ok: false, code: "VERIFIER_GRAPH_MISSING" };
    }
  }

  if (verifier.mode === "compiled_derived_v1" && verifier.derivation_profile !== "ram0na_v1") {
    return { ok: false, code: "VERIFIER_DERIVATION_PROFILE_MISSING" };
  }

  const schema = validateRam0naPolicy(input);
  if (!schema.ok) {
    return { ok: false, code: "POLICY_SCHEMA_INVALID" };
  }

  return { ok: true, artifact: input as PolicyArtifact };
}
