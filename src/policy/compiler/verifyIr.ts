import { readFileSync } from "node:fs";
import {
  ActivationRefusalCode,
  ConditionSpec,
  FieldRef,
  OperandSpec,
  PolicyArtifact,
  PolicyIr,
  PrimitiveType,
  VerificationReport,
  VerifyIrResult
} from "../runtime/types.js";

function asObject(value: unknown): Record<string, unknown> | null {
  return value && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function getByPath(source: unknown, path: string): unknown {
  if (!path) return source;
  let current: unknown = source;
  for (const part of path.split(".")) {
    const obj = asObject(current);
    if (!obj) return undefined;
    current = obj[part];
  }
  return current;
}

function primitiveTypeOfValue(value: unknown): PrimitiveType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  switch (typeof value) {
    case "string": return "string";
    case "boolean": return "boolean";
    case "number": return Number.isInteger(value) ? "integer" : "number";
    case "object": return "object";
    default: return "object";
  }
}

function typeCompatible(actual: PrimitiveType | PrimitiveType[], expected: PrimitiveType | PrimitiveType[]): boolean {
  const actualTypes = Array.isArray(actual) ? actual : [actual];
  const expectedTypes = Array.isArray(expected) ? expected : [expected];
  return actualTypes.some((a) =>
    expectedTypes.some((e) => a === e || (a === "integer" && e === "number") || (a === "number" && e === "integer"))
  );
}

function extractSchemaTypes(schema: unknown, prefix = ""): Record<string, PrimitiveType | PrimitiveType[]> {
  const out: Record<string, PrimitiveType | PrimitiveType[]> = {};
  const walk = (node: unknown, path: string) => {
    const obj = asObject(node);
    if (!obj) return;
    if (obj.type && path) out[path] = obj.type as PrimitiveType | PrimitiveType[];
    const properties = asObject(obj.properties);
    if (properties) {
      for (const [key, value] of Object.entries(properties)) {
        const next = path ? `${path}.${key}` : key;
        walk(value, next);
      }
    }
    if (obj.items) {
      const next = path ? `${path}[]` : "[]";
      walk(obj.items, next);
    }
  };
  walk(schema, prefix);
  return out;
}

function transitionTargetKey(transition: { kind: string; node?: string; allow?: boolean; reason?: string }): string {
  if (transition.kind === "node") return transition.node || "";
  return `${transition.allow ? "ALLOW" : "REFUSE"}_${transition.reason || "UNKNOWN"}`;
}

function verifyStructure(ir: PolicyIr): { ok: true; hasLoops: boolean } | { ok: false; code: ActivationRefusalCode; hasLoops: boolean } {
  const map = new Map(ir.nodes.map((node) => [node.id, node]));
  const visiting = new Set<string>();
  const visited = new Set<string>();
  let hasLoops = false;

  const dfs = (id: string): { ok: true } | { ok: false; code: ActivationRefusalCode } => {
    if (id.startsWith("ALLOW_") || id.startsWith("REFUSE_")) return { ok: true };
    const node = map.get(id);
    if (!node) return { ok: false, code: "VERIFIER_UNKNOWN_NODE" };
    if (visiting.has(id)) {
      hasLoops = true;
      return node.loopBound > 0 ? { ok: true } : { ok: false, code: "VERIFIER_UNBOUNDED_CYCLE" };
    }
    if (visited.has(id)) return { ok: true };

    visiting.add(id);
    for (const next of [transitionTargetKey(node.onTrue), transitionTargetKey(node.onFalse)]) {
      const result = dfs(next);
      if (!result.ok) return result;
    }
    visiting.delete(id);
    visited.add(id);
    return { ok: true };
  };

  const root = dfs(ir.entrypoint);
  if (!root.ok) {
    return { ok: false, code: root.code, hasLoops };
  }
  return { ok: true, hasLoops };
}

function verifyDecisionCoverage(ir: PolicyIr): boolean {
  const map = new Map(ir.nodes.map((node) => [node.id, node]));
  const queue = [ir.entrypoint];
  const seen = new Set<string>();

  while (queue.length > 0) {
    const id = queue.shift()!;
    if (seen.has(id)) continue;
    seen.add(id);
    if (id.startsWith("ALLOW_") || id.startsWith("REFUSE_")) continue;
    const node = map.get(id);
    if (!node) return false;
    queue.push(transitionTargetKey(node.onTrue), transitionTargetKey(node.onFalse));
  }

  return true;
}

function verifyConditionType(
  artifact: PolicyArtifact,
  schemaTypes: Record<string, PrimitiveType | PrimitiveType[]>,
  condition: ConditionSpec
): { ok: boolean; code?: ActivationRefusalCode } {
  const getFieldType = (field: FieldRef): PrimitiveType | PrimitiveType[] | null => {
    if (field.source === "request") {
      return schemaTypes[field.path] ?? null;
    }
    const value = getByPath(artifact, field.path);
    return value === undefined ? null : primitiveTypeOfValue(value);
  };

  const inferOperandType = (operand: OperandSpec): PrimitiveType | PrimitiveType[] | null => {
    if (operand.kind === "literal") return primitiveTypeOfValue(operand.value);
    return getFieldType(operand.field);
  };

  switch (condition.kind) {
    case "compare": {
      const left = getFieldType(condition.left);
      const right = inferOperandType(condition.right);
      if (!left || !right) return { ok: false, code: "VERIFIER_GRAPH_INVALID" };
      return typeCompatible(left, right) ? { ok: true } : { ok: false, code: "VERIFIER_GRAPH_INVALID" };
    }
    case "set_contains": {
      const fieldType = getFieldType(condition.field);
      if (!fieldType) return { ok: false, code: "VERIFIER_GRAPH_INVALID" };
      return typeCompatible(fieldType, ["string", "integer", "number", "boolean", "array"])
        ? { ok: true }
        : { ok: false, code: "VERIFIER_GRAPH_INVALID" };
    }
    case "starts_with_any": {
      const fieldType = getFieldType(condition.field);
      if (!fieldType) return { ok: false, code: "VERIFIER_GRAPH_INVALID" };
      return typeCompatible(fieldType, "string") ? { ok: true } : { ok: false, code: "VERIFIER_GRAPH_INVALID" };
    }
    case "array_length_compare": {
      const fieldType = getFieldType(condition.field);
      if (!fieldType) return { ok: false, code: "VERIFIER_GRAPH_INVALID" };
      return typeCompatible(fieldType, "array") ? { ok: true } : { ok: false, code: "VERIFIER_GRAPH_INVALID" };
    }
    case "truthy": {
      return getFieldType(condition.field) ? { ok: true } : { ok: false, code: "VERIFIER_GRAPH_INVALID" };
    }
    case "all":
    case "any": {
      for (const child of condition.conditions) {
        const result = verifyConditionType(artifact, schemaTypes, child);
        if (!result.ok) return result;
      }
      return { ok: true };
    }
    default:
      return { ok: false, code: "VERIFIER_GRAPH_INVALID" };
  }
}

function computeBranchDepth(ir: PolicyIr): number {
  const map = new Map(ir.nodes.map((node) => [node.id, node]));
  const depth = (id: string, seen = new Set<string>()): number => {
    if (id.startsWith("ALLOW_") || id.startsWith("REFUSE_")) return 0;
    const node = map.get(id);
    if (!node) return 0;
    if (seen.has(id)) return node.loopBound;
    const nextSeen = new Set(seen);
    nextSeen.add(id);
    return 1 + Math.max(depth(transitionTargetKey(node.onTrue), nextSeen), depth(transitionTargetKey(node.onFalse), nextSeen));
  };
  return depth(ir.entrypoint);
}

export function verifyIr(input: { artifact: PolicyArtifact; ir: PolicyIr; requestSchemaPath: string }): VerifyIrResult {
  let requestSchema: unknown;
  try {
    requestSchema = JSON.parse(readFileSync(input.requestSchemaPath, "utf8"));
  } catch {
    return {
      ok: false,
      report: {
        pass: false,
        reason: "VERIFIER_GRAPH_INVALID",
        ruleCount: input.ir.nodes.length,
        branchDepth: 0,
        lookupOps: 0,
        complexityScore: 0,
        complexityThreshold: input.ir.complexityThreshold
      }
    };
  }

  const structure = verifyStructure(input.ir);
  if (!structure.ok) {
    return {
      ok: false,
      report: {
        pass: false,
        reason: structure.code,
        ruleCount: input.ir.nodes.length,
        branchDepth: 0,
        lookupOps: 0,
        complexityScore: 0,
        complexityThreshold: input.ir.complexityThreshold
      }
    };
  }

  const schemaTypes = extractSchemaTypes(requestSchema);
  for (const node of input.ir.nodes) {
    for (const ref of node.reads) {
      if (ref.source === "request" && !schemaTypes[ref.path]) {
        return {
          ok: false,
          report: {
            pass: false,
            reason: "VERIFIER_GRAPH_INVALID",
            ruleCount: input.ir.nodes.length,
            branchDepth: 0,
            lookupOps: 0,
            complexityScore: 0,
            complexityThreshold: input.ir.complexityThreshold
          }
        };
      }
      if (ref.source === "policy" && getByPath(input.artifact, ref.path) === undefined) {
        return {
          ok: false,
          report: {
            pass: false,
            reason: "VERIFIER_GRAPH_INVALID",
            ruleCount: input.ir.nodes.length,
            branchDepth: 0,
            lookupOps: 0,
            complexityScore: 0,
            complexityThreshold: input.ir.complexityThreshold
          }
        };
      }
    }
    const typeResult = verifyConditionType(input.artifact, schemaTypes, node.condition);
    if (!typeResult.ok) {
      return {
        ok: false,
        report: {
          pass: false,
          reason: typeResult.code!,
          ruleCount: input.ir.nodes.length,
          branchDepth: 0,
          lookupOps: 0,
          complexityScore: 0,
          complexityThreshold: input.ir.complexityThreshold
        }
      };
    }
  }

  if (!verifyDecisionCoverage(input.ir)) {
    return {
      ok: false,
      report: {
        pass: false,
        reason: "VERIFIER_GRAPH_INVALID",
        ruleCount: input.ir.nodes.length,
        branchDepth: 0,
        lookupOps: 0,
        complexityScore: 0,
        complexityThreshold: input.ir.complexityThreshold
      }
    };
  }

  const branchDepth = computeBranchDepth(input.ir);
  const lookupOps = input.ir.nodes.reduce((sum, node) => sum + node.reads.length, 0);
  const loopPenalty = input.ir.nodes.reduce((sum, node) => sum + Math.max(node.loopBound - 1, 0), 0);
  const complexityScore = input.ir.nodes.length + branchDepth * 3 + lookupOps * 2 + loopPenalty * 5;

  if (complexityScore > input.ir.complexityThreshold) {
    return {
      ok: false,
      report: {
        pass: false,
        reason: "VERIFIER_COMPLEXITY_EXCEEDED",
        ruleCount: input.ir.nodes.length,
        branchDepth,
        lookupOps,
        complexityScore,
        complexityThreshold: input.ir.complexityThreshold
      }
    };
  }

  return {
    ok: true,
    report: {
      pass: true,
      reason: "VERIFICATION_PASS",
      ruleCount: input.ir.nodes.length,
      branchDepth,
      lookupOps,
      complexityScore,
      complexityThreshold: input.ir.complexityThreshold
    }
  };
}
