import { CompiledPolicy, CompiledTarget, Decision, Ram0naRequest } from "./types.js";

const FAIL_CLOSED_DECISION: Decision = { allow: false, reason: "VERIFIER_UNBOUNDED_CYCLE" };
const INVALID_DECISION: Decision = { allow: false, reason: "INVALID_COMPILED_DECISION" };

type EvalState = {
  compiled: CompiledPolicy;
  request: Ram0naRequest;
  visitBudget: Int32Array;
  index: number;
};

type StepResult =
  | { kind: "decision"; decision: Decision }
  | { kind: "continue"; nextIndex: number };

type DecisionKey = "allow" | "refuse";

type DecisionTarget = Extract<CompiledTarget, { kind: "decision" }>;
type NodeTarget = Extract<CompiledTarget, { kind: "node" }>;

function decisionKeyOf(decision: Decision): DecisionKey | null {
  if (decision.allow === true) return "allow";
  if (decision.allow === false) return "refuse";
  return null;
}

const decisionDispatch: Record<DecisionKey, (target: DecisionTarget) => Decision> = {
  allow: (target) => target.decision,
  refuse: (target) => target.decision
};

const targetDispatch: Record<CompiledTarget["kind"], (target: DecisionTarget | NodeTarget, state: EvalState) => StepResult> = {
  decision: (target) => {
    const decisionTarget = target as DecisionTarget;
    const key = decisionKeyOf(decisionTarget.decision);
    if (key === null) {
      return { kind: "decision", decision: INVALID_DECISION };
    }
    return { kind: "decision", decision: decisionDispatch[key](decisionTarget) };
  },
  node: (target, state) => {
    const nodeTarget = target as NodeTarget;
    if (!Number.isInteger(nodeTarget.index) || nodeTarget.index < 0 || nodeTarget.index >= state.compiled.instructions.length) {
      return { kind: "decision", decision: INVALID_DECISION };
    }
    return { kind: "continue", nextIndex: nodeTarget.index };
  }
};

export function evaluateCompiled(compiled: CompiledPolicy, request: Ram0naRequest): Decision {
  const visitBudget = Int32Array.from(compiled.instructions, (instruction) => instruction.loopBound);
  const state: EvalState = {
    compiled,
    request,
    visitBudget,
    index: compiled.entryIndex
  };

  for (let step = 0; step < compiled.maxSteps; step += 1) {
    const instruction = compiled.instructions[state.index];
    state.visitBudget[state.index] -= 1;
    if (state.visitBudget[state.index] < 0) {
      return FAIL_CLOSED_DECISION;
    }

    const target = instruction.predicate(state.request) ? instruction.onTrue : instruction.onFalse;
    const dispatch = targetDispatch[target.kind];
    if (!dispatch) {
      return INVALID_DECISION;
    }

    const result = dispatch(target, state);
    if (result.kind === "decision") {
      return result.decision;
    }
    state.index = result.nextIndex;
  }

  return FAIL_CLOSED_DECISION;
}
