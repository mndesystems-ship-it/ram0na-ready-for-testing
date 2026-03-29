import { Decision, Ram0naRequest } from "../decision/evaluator.js";

type PrimitiveType = "string" | "number" | "integer" | "boolean" | "object" | "array" | "null";
type JsonPrimitive = string | number | boolean | null;

type FieldRef = {
  source: "request" | "policy";
  path: string;
};

type OperandSpec =
  | { kind: "literal"; value: JsonPrimitive }
  | { kind: "field"; field: FieldRef };

type ConditionSpec =
  | {
      kind: "compare";
      left: FieldRef;
      op: "eq" | "neq" | "gt" | "gte" | "lt" | "lte";
      right: OperandSpec;
    }
  | {
      kind: "set_contains";
      field: FieldRef;
      values?: readonly JsonPrimitive[];
      policyPath?: string;
      negate?: boolean;
    }
  | {
      kind: "starts_with_any";
      field: FieldRef;
      values?: readonly string[];
      policyPath?: string;
      negate?: boolean;
    }
  | {
      kind: "array_length_compare";
      field: FieldRef;
      op: "eq" | "neq" | "gt" | "gte" | "lt" | "lte";
      value: number;
    }
  | {
      kind: "truthy";
      field: FieldRef;
      negate?: boolean;
    }
  | {
      kind: "all";
      conditions: readonly ConditionSpec[];
    }
  | {
      kind: "any";
      conditions: readonly ConditionSpec[];
    };

type TransitionSpec =
  | { kind: "node"; node: string }
  | { kind: "decision"; allow: boolean; reason: string };

type ExperimentalVerifierNode = {
  id: string;
  condition: ConditionSpec;
  on_true: TransitionSpec;
  on_false: TransitionSpec;
  loop_bound?: number;
};

type RuleNode = {
  id: string;
  reads: string[];
  expectedTypes: Record<string, PrimitiveType | PrimitiveType[]>;
  onTrue: string;
  onFalse: string;
  terminalTrue?: { allow: boolean; reason: string };
  terminalFalse?: { allow: boolean; reason: string };
  loopBound?: number;
  condition?: ConditionSpec;
};

type GraphInstruction = {
  id: string;
  predicate: (req: Ram0naRequest) => boolean;
  onTrue: CompiledTarget;
  onFalse: CompiledTarget;
  loopBound: number;
};

type CompiledTarget =
  | { kind: "node"; index: number }
  | { kind: "decision"; decision: Decision };

export type GraphCompiledPolicy = {
  kind: "graph";
  policyVersion: string;
  entryIndex: number;
  instructions: ReadonlyArray<GraphInstruction>;
  hasLoops: boolean;
  maxSteps: number;
  allowReason: string;
};

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

function getByPath(source: unknown, path: string): unknown {
  if (!path) return source;
  const parts = path.split(".");
  let current: unknown = source;
  for (const part of parts) {
    if (!isRecord(current)) return undefined;
    current = current[part];
  }
  return current;
}

function primitiveTypeOfValue(value: unknown): PrimitiveType {
  if (value === null) return "null";
  if (Array.isArray(value)) return "array";
  switch (typeof value) {
    case "string":
      return "string";
    case "boolean":
      return "boolean";
    case "number":
      return Number.isInteger(value) ? "integer" : "number";
    case "object":
      return "object";
    default:
      return "object";
  }
}

function typeCompatible(actual: PrimitiveType | PrimitiveType[], expected: PrimitiveType | PrimitiveType[]): boolean {
  const actualTypes = Array.isArray(actual) ? actual : [actual];
  const expectedTypes = Array.isArray(expected) ? expected : [expected];
  return actualTypes.some((a) =>
    expectedTypes.some((e) =>
      a === e ||
      (a === "integer" && e === "number") ||
      (a === "number" && e === "integer")
    )
  );
}

function transitionKey(edge: TransitionSpec): string {
  return edge.kind === "node"
    ? edge.node
    : `${edge.allow ? "ALLOW" : "REFUSE"}_${edge.reason}`;
}

function transitionOutcome(edge: TransitionSpec): { allow: boolean; reason: string } | undefined {
  if (edge.kind !== "decision") return undefined;
  return { allow: edge.allow, reason: edge.reason };
}

export function hasExperimentalVerifier(policy: unknown): boolean {
  return isRecord(policy) && isRecord(policy.verifier);
}

export function buildExperimentalGraphIr(policy: any) {
  const verifier = policy.verifier as { entrypoint: string; nodes: ExperimentalVerifierNode[] };
  return {
    policyVersion: String(policy.version || "unknown"),
    entrypoint: verifier.entrypoint,
    graph: verifier.nodes.map((node) => ({
      id: node.id,
      reads: collectFieldRefs(node.condition)
        .filter((field) => field.source === "request")
        .map((field) => field.path),
      expectedTypes: {},
      onTrue: transitionKey(node.on_true),
      onFalse: transitionKey(node.on_false),
      terminalTrue: transitionOutcome(node.on_true),
      terminalFalse: transitionOutcome(node.on_false),
      loopBound: node.loop_bound,
      condition: node.condition
    } as RuleNode))
  };
}

export function collectFieldRefs(condition: ConditionSpec, refs: FieldRef[] = []): FieldRef[] {
  switch (condition.kind) {
    case "compare":
      refs.push(condition.left);
      if (condition.right.kind === "field") refs.push(condition.right.field);
      return refs;
    case "set_contains":
    case "starts_with_any":
    case "array_length_compare":
    case "truthy":
      refs.push(condition.field);
      return refs;
    case "all":
    case "any":
      for (const child of condition.conditions) collectFieldRefs(child, refs);
      return refs;
    default:
      return refs;
  }
}

export function verifyExperimentalStructure(entrypoint: string, graph: ReadonlyArray<RuleNode>) {
  const map = new Map(graph.map((node) => [node.id, node]));
  const visiting = new Set<string>();
  const visited = new Set<string>();
  let hasLoops = false;

  const dfs = (id: string): { ok: boolean; reason: string } => {
    if (id.startsWith("REFUSE_") || id.startsWith("ALLOW_")) return { ok: true, reason: "OK" };
    const node = map.get(id);
    if (!node) return { ok: false, reason: `UNKNOWN_NODE:${id}` };
    if (visiting.has(id)) {
      hasLoops = true;
      return node.loopBound && node.loopBound > 0
        ? { ok: true, reason: "BOUNDED_LOOP" }
        : { ok: false, reason: `UNBOUNDED_CYCLE:${id}` };
    }
    if (visited.has(id)) return { ok: true, reason: "OK" };

    visiting.add(id);
    for (const next of [node.onTrue, node.onFalse]) {
      const result = dfs(next);
      if (!result.ok) return result;
    }
    visiting.delete(id);
    visited.add(id);
    return { ok: true, reason: "OK" };
  };

  const result = dfs(entrypoint);
  return { ...result, hasLoops };
}
export function verifyExperimentalFieldSafety(
  policy: any,
  graph: ReadonlyArray<RuleNode>,
  schemaTypes: Record<string, PrimitiveType | PrimitiveType[]>
) {
  for (const node of graph) {
    if (!node.condition) continue;
    for (const ref of collectFieldRefs(node.condition)) {
      if (ref.source === "request") {
        if (!schemaTypes[ref.path]) {
          return { ok: false, reason: `UNKNOWN_ATTRIBUTE:${ref.path}` };
        }
      } else if (getByPath(policy, ref.path) === undefined) {
        return { ok: false, reason: `UNKNOWN_POLICY_ATTRIBUTE:${ref.path}` };
      }
    }

    if ((node.condition.kind === "set_contains" || node.condition.kind === "starts_with_any") &&
        node.condition.policyPath &&
        getByPath(policy, node.condition.policyPath) === undefined) {
      return { ok: false, reason: `UNKNOWN_POLICY_ATTRIBUTE:${node.condition.policyPath}` };
    }
  }

  return { ok: true, reason: "OK" };
}

function inferOperandType(policy: any, operand: OperandSpec): PrimitiveType | PrimitiveType[] | null {
  if (operand.kind === "literal") return primitiveTypeOfValue(operand.value);
  const source = operand.field.source === "policy" ? policy : null;
  const value = getByPath(source, operand.field.path);
  return value === undefined ? null : primitiveTypeOfValue(value);
}

function verifyConditionTypes(
  policy: any,
  condition: ConditionSpec,
  schemaTypes: Record<string, PrimitiveType | PrimitiveType[]>
): { ok: boolean; reason: string } {
  switch (condition.kind) {
    case "compare": {
      const leftType = condition.left.source === "request"
        ? schemaTypes[condition.left.path]
        : primitiveTypeOfValue(getByPath(policy, condition.left.path));
      if (!leftType) return { ok: false, reason: `UNKNOWN_ATTRIBUTE:${condition.left.path}` };
      const rightType = inferOperandType(policy, condition.right);
      if (!rightType) {
        return {
          ok: false,
          reason: condition.right.kind === "field"
            ? `UNKNOWN_ATTRIBUTE:${condition.right.field.path}`
            : "OPERAND_INVALID"
        };
      }
      if (!typeCompatible(leftType, rightType)) {
        return {
          ok: false,
          reason: `TYPE_MISMATCH:${condition.left.path}:expected=${JSON.stringify(leftType)}:actual=${JSON.stringify(rightType)}`
        };
      }
      return { ok: true, reason: "OK" };
    }
    case "set_contains": {
      const fieldType = condition.field.source === "request"
        ? schemaTypes[condition.field.path]
        : primitiveTypeOfValue(getByPath(policy, condition.field.path));
      if (!fieldType) return { ok: false, reason: `UNKNOWN_ATTRIBUTE:${condition.field.path}` };
      if (!typeCompatible(fieldType, ["string", "integer", "number", "boolean"])) {
        return { ok: false, reason: `TYPE_MISMATCH:${condition.field.path}:expected=primitive:actual=${JSON.stringify(fieldType)}` };
      }
      return { ok: true, reason: "OK" };
    }
    case "starts_with_any": {
      const fieldType = condition.field.source === "request"
        ? schemaTypes[condition.field.path]
        : primitiveTypeOfValue(getByPath(policy, condition.field.path));
      if (!fieldType) return { ok: false, reason: `UNKNOWN_ATTRIBUTE:${condition.field.path}` };
      if (!typeCompatible(fieldType, "string")) {
        return { ok: false, reason: `TYPE_MISMATCH:${condition.field.path}:expected=string:actual=${JSON.stringify(fieldType)}` };
      }
      return { ok: true, reason: "OK" };
    }
    case "array_length_compare": {
      const fieldType = condition.field.source === "request"
        ? schemaTypes[condition.field.path]
        : primitiveTypeOfValue(getByPath(policy, condition.field.path));
      if (!fieldType) return { ok: false, reason: `UNKNOWN_ATTRIBUTE:${condition.field.path}` };
      if (!typeCompatible(fieldType, "array")) {
        return { ok: false, reason: `TYPE_MISMATCH:${condition.field.path}:expected=array:actual=${JSON.stringify(fieldType)}` };
      }
      return { ok: true, reason: "OK" };
    }
    case "truthy":
      return { ok: true, reason: "OK" };
    case "all":
    case "any":
      for (const child of condition.conditions) {
        const result = verifyConditionTypes(policy, child, schemaTypes);
        if (!result.ok) return result;
      }
      return { ok: true, reason: "OK" };
    default:
      return { ok: false, reason: "UNSUPPORTED_CONDITION" };
  }
}

export function verifyExperimentalTypeSafety(
  policy: any,
  graph: ReadonlyArray<RuleNode>,
  schemaTypes: Record<string, PrimitiveType | PrimitiveType[]>
) {
  for (const node of graph) {
    if (!node.condition) continue;
    const result = verifyConditionTypes(policy, node.condition, schemaTypes);
    if (!result.ok) return result;
  }
  return { ok: true, reason: "OK" };
}

export function computeExperimentalLookupOps(graph: ReadonlyArray<RuleNode>): number {
  return graph.reduce((sum, node) => sum + (node.condition ? collectFieldRefs(node.condition).length : 0), 0);
}

export function computeExperimentalBranchDepth(entrypoint: string, graph: ReadonlyArray<RuleNode>): number {
  const map = new Map(graph.map((node) => [node.id, node]));

  const depth = (id: string, seen = new Set<string>()): number => {
    if (id.startsWith("REFUSE_") || id.startsWith("ALLOW_")) return 0;
    const node = map.get(id);
    if (!node) return 0;
    if (seen.has(id)) return node.loopBound ?? 1;
    const nextSeen = new Set(seen);
    nextSeen.add(id);
    return 1 + Math.max(depth(node.onTrue, nextSeen), depth(node.onFalse, nextSeen));
  };

  return depth(entrypoint);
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

function compileCondition(policy: any, condition: ConditionSpec): (req: Ram0naRequest) => boolean {
  const getFieldValue = (field: FieldRef, req: Ram0naRequest) =>
    getByPath(field.source === "request" ? req : policy, field.path);

  switch (condition.kind) {
    case "compare":
      return (req) => {
        const left = getFieldValue(condition.left, req);
        const right = condition.right.kind === "literal"
          ? condition.right.value
          : getFieldValue(condition.right.field, req);
        return compareValues(left, condition.op, right);
      };
    case "set_contains": {
      const values = condition.values ?? (() => {
        const fromPolicy = condition.policyPath ? getByPath(policy, condition.policyPath) : undefined;
        return Array.isArray(fromPolicy) ? (fromPolicy as JsonPrimitive[]) : [];
      })();
      const set = new Set(values);
      return (req) => {
        const matched = set.has(getFieldValue(condition.field, req) as JsonPrimitive);
        return condition.negate ? !matched : matched;
      };
    }
    case "starts_with_any": {
      const values = condition.values ?? (() => {
        const fromPolicy = condition.policyPath ? getByPath(policy, condition.policyPath) : undefined;
        return Array.isArray(fromPolicy) ? (fromPolicy as string[]) : [];
      })();
      return (req) => {
        const value = getFieldValue(condition.field, req);
        const matched = typeof value === "string" && values.some((prefix) => value.startsWith(prefix));
        return condition.negate ? !matched : matched;
      };
    }
    case "array_length_compare":
      return (req) => compareValues(
        Array.isArray(getFieldValue(condition.field, req)) ? (getFieldValue(condition.field, req) as unknown[]).length : -1,
        condition.op,
        condition.value
      );
    case "truthy":
      return (req) => condition.negate ? !getFieldValue(condition.field, req) : !!getFieldValue(condition.field, req);
    case "all": {
      const children = condition.conditions.map((child) => compileCondition(policy, child));
      return (req) => children.every((child) => child(req));
    }
    case "any": {
      const children = condition.conditions.map((child) => compileCondition(policy, child));
      return (req) => children.some((child) => child(req));
    }
    default:
      return () => false;
  }
}
export function compileExperimentalGraph(policy: any, ir: { policyVersion: string; entrypoint: string; graph: ReadonlyArray<RuleNode> }, hasLoops: boolean): GraphCompiledPolicy {
  const nodeIndex = new Map(ir.graph.map((node, index) => [node.id, index]));

  const toTarget = (edge: string, terminal?: { allow: boolean; reason: string }): CompiledTarget => {
    if (terminal) {
      return { kind: "decision", decision: { allow: terminal.allow, reason: terminal.reason } };
    }
    if (edge.startsWith("ALLOW_")) {
      return { kind: "decision", decision: { allow: true, reason: edge.slice("ALLOW_".length) || "POLICY_ALLOW" } };
    }
    if (edge.startsWith("REFUSE_")) {
      return { kind: "decision", decision: { allow: false, reason: edge.slice("REFUSE_".length) } };
    }
    const index = nodeIndex.get(edge);
    return index === undefined
      ? { kind: "decision", decision: { allow: false, reason: `UNKNOWN_NODE:${edge}` } }
      : { kind: "node", index };
  };

  const instructions = ir.graph.map((node) => ({
    id: node.id,
    predicate: compileCondition(policy, node.condition!),
    onTrue: toTarget(node.onTrue, node.terminalTrue),
    onFalse: toTarget(node.onFalse, node.terminalFalse),
    loopBound: node.loopBound ?? 1
  }));

  return {
    kind: "graph",
    policyVersion: ir.policyVersion,
    entryIndex: nodeIndex.get(ir.entrypoint) ?? 0,
    instructions,
    hasLoops,
    maxSteps: ir.graph.length + ir.graph.reduce((sum, node) => sum + Math.max((node.loopBound ?? 1) - 1, 0), 0) + 1,
    allowReason: "POLICY_ALLOW"
  };
}

export function evaluateExperimentalPolicy(compiled: GraphCompiledPolicy, req: Ram0naRequest): Decision {
  const visitBudget = compiled.hasLoops
    ? Int32Array.from(compiled.instructions.map((inst) => inst.loopBound))
    : null;
  let index = compiled.entryIndex;

  for (let step = 0; step < compiled.maxSteps; step += 1) {
    const inst = compiled.instructions[index];
    if (visitBudget) {
      visitBudget[index] -= 1;
      if (visitBudget[index] < 0) {
        return { allow: false, reason: "POLICY_EVALUATION_BOUNDS_EXCEEDED" };
      }
    }
    const target = inst.predicate(req) ? inst.onTrue : inst.onFalse;
    if (target.kind === "decision") {
      return target.decision;
    }
    index = target.index;
  }

  return { allow: false, reason: "POLICY_EVALUATION_BOUNDS_EXCEEDED" };
}

