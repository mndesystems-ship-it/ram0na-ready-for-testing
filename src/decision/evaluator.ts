import { evaluateCompiled } from "../policy/runtime/evaluateCompiled.js";
import { CompiledPolicy, Decision, PolicyArtifact, Ram0naRequest } from "../policy/runtime/types.js";

export type Policy = PolicyArtifact;
export type { CompiledPolicy, Decision, Ram0naRequest };

export function evaluate(compiled: CompiledPolicy, request: Ram0naRequest): Decision {
  return evaluateCompiled(compiled, request);
}
