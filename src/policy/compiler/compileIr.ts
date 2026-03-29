import { CompileIrResult, CompiledInstruction, CompiledPolicy, CompiledTarget, ConditionSpec, FieldRef, JsonPrimitive, PolicyArtifact, PolicyIr, Ram0naRequest } from "../runtime/types.js";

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

function compareValues(left: unknown, op: string, right: unknown): boolean {
  switch (op) {
    case "eq": return left === right;
    case "neq": return left !== right;
    case "gt": return typeof left === "number" && typeof right === "number" && left > right;
    case "gte": return typeof left === "number" && typeof right === "number" && left >= right;
    case "lt": return typeof left === "number" && typeof right === "number" && left < right;
    case "lte": return typeof left === "number" && typeof right === "number" && left <= right;
    default: return false;
  }
}

function compileCondition(policy: PolicyArtifact, condition: ConditionSpec): (request: Ram0naRequest) => boolean {
  const getFieldValue = (field: FieldRef, request: Ram0naRequest) =>
    getByPath(field.source === "request" ? request : policy, field.path);

  switch (condition.kind) {
    case "compare":
      return (request) => {
        const left = getFieldValue(condition.left, request);
        const right = condition.right.kind === "literal"
          ? condition.right.value
          : getFieldValue(condition.right.field, request);
        return compareValues(left, condition.op, right);
      };
    case "set_contains": {
      const values = condition.values ?? (() => {
        const fromPolicy = condition.policyPath ? getByPath(policy, condition.policyPath) : undefined;
        return Array.isArray(fromPolicy) ? (fromPolicy as JsonPrimitive[]) : [];
      })();
      const set = new Set(values);
      return (request) => {
        const matched = set.has(getFieldValue(condition.field, request) as JsonPrimitive);
        return condition.negate ? !matched : matched;
      };
    }
    case "starts_with_any": {
      const prefixes = condition.values ?? (() => {
        const fromPolicy = condition.policyPath ? getByPath(policy, condition.policyPath) : undefined;
        return Array.isArray(fromPolicy) ? (fromPolicy as string[]) : [];
      })();
      return (request) => {
        const value = getFieldValue(condition.field, request);
        const matched = typeof value === "string" && prefixes.some((prefix) => value.startsWith(prefix));
        return condition.negate ? !matched : matched;
      };
    }
    case "array_length_compare":
      return (request) => {
        const value = getFieldValue(condition.field, request);
        const length = Array.isArray(value) ? value.length : -1;
        return compareValues(length, condition.op, condition.value);
      };
    case "truthy":
      return (request) => {
        const matched = !!getFieldValue(condition.field, request);
        return condition.negate ? !matched : matched;
      };
    case "all": {
      const children = condition.conditions.map((child) => compileCondition(policy, child));
      return (request) => children.every((child) => child(request));
    }
    case "any": {
      const children = condition.conditions.map((child) => compileCondition(policy, child));
      return (request) => children.some((child) => child(request));
    }
    default:
      throw new Error("VERIFIER_COMPILATION_FAILED");
  }
}

function toTarget(edge: { kind: string; node?: string; allow?: boolean; reason?: string }, nodeIndex: Map<string, number>): CompiledTarget {
  if (edge.kind === "decision") {
    return { kind: "decision", decision: { allow: !!edge.allow, reason: edge.reason || "UNKNOWN" } };
  }
  const index = nodeIndex.get(edge.node || "");
  if (index === undefined) {
    throw new Error("VERIFIER_COMPILATION_FAILED");
  }
  return { kind: "node", index };
}

export function compileIr(input: { artifact: PolicyArtifact; ir: PolicyIr }): CompileIrResult {
  if (process.env.DEBUG_FAIL_COMPILATION === "true") {
    return { ok: false, code: "VERIFIER_COMPILATION_FAILED" };
  }

  try {
    const nodeIndex = new Map(input.ir.nodes.map((node, index) => [node.id, index]));
    const instructions: CompiledInstruction[] = input.ir.nodes.map((node) => ({
      id: node.id,
      predicate: compileCondition(input.artifact, node.condition),
      onTrue: toTarget(node.onTrue, nodeIndex),
      onFalse: toTarget(node.onFalse, nodeIndex),
      loopBound: node.loopBound
    }));

    const compiled: CompiledPolicy = {
      policyVersion: input.ir.policyVersion,
      mode: input.ir.mode,
      entryIndex: nodeIndex.get(input.ir.entrypoint) ?? 0,
      instructions,
      maxSteps: input.ir.nodes.length + input.ir.nodes.reduce((sum, node) => sum + Math.max(node.loopBound - 1, 0), 0) + 1,
      allowReason: "POLICY_ALLOW"
    };

    return { ok: true, compiled };
  } catch {
    return { ok: false, code: "VERIFIER_COMPILATION_FAILED" };
  }
}
