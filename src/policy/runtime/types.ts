export type Decision =
  | { allow: true; reason: string }
  | { allow: false; reason: string };

export interface Ram0naRequest {
  action: string;
  payload: {
    workload: {
      kind: string;
      name: string;
      risk_assessment_id?: string;
      project_id?: string;
      is_high_risk?: boolean;
      data_classification?: "public" | "internal" | "sensitive" | "pii";
    };
    artifacts: {
      container_image: string;
      code_hash?: string;
      dataset_hashes?: string[];
      cve_score_max?: number;
      is_attested?: boolean;
      contains_secrets?: boolean;
      is_deprecated_data?: boolean;
    };
    resources: {
      cpu_cores?: number;
      ram_gb?: number;
      gpu: string;
      gpu_count: number;
      region?: string;
      queue?: string;
      node_exclusive?: boolean;
      expected_gpu_utilization?: number;
    };
    limits: {
      max_runtime_minutes: number;
      max_parallelism: number;
      max_retries?: number;
      has_convergence_guards?: boolean;
      batch_size?: number;
      max_tool_calls?: number;
      human_in_loop_required?: boolean;
    };
    budget: {
      max_usd: number;
      currency: string;
      cost_center: string;
    };
  };
}

export type ActivationRefusalCode =
  | "POLICY_MISSING"
  | "POLICY_BUNDLE_CORRUPTED"
  | "POLICY_SCHEMA_INVALID"
  | "POLICY_SIGNATURE_INVALID"
  | "VERIFIER_SECTION_MISSING"
  | "VERIFIER_MODE_MISSING"
  | "VERIFIER_MODE_INVALID"
  | "VERIFIER_GRAPH_MISSING"
  | "VERIFIER_DERIVATION_PROFILE_MISSING"
  | "VERIFIER_GRAPH_INVALID"
  | "VERIFIER_UNKNOWN_NODE"
  | "VERIFIER_UNBOUNDED_CYCLE"
  | "VERIFIER_COMPLEXITY_EXCEEDED"
  | "VERIFIER_COMPILATION_FAILED";

export type VerifierMode = "compiled_graph_v1" | "compiled_derived_v1";
export type PrimitiveType = "string" | "number" | "integer" | "boolean" | "object" | "array" | "null";
export type JsonPrimitive = string | number | boolean | null;

export type FieldRef = {
  source: "request" | "policy";
  path: string;
};

export type OperandSpec =
  | { kind: "literal"; value: JsonPrimitive }
  | { kind: "field"; field: FieldRef };

export type ConditionSpec =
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

export type TransitionSpec =
  | { kind: "node"; node: string }
  | { kind: "decision"; allow: boolean; reason: string };

export type GraphNodeSpec = {
  id: string;
  condition: ConditionSpec;
  on_true: TransitionSpec;
  on_false: TransitionSpec;
  loop_bound?: number;
};

export type PolicyRules = {
  allow: {
    actions: string[];
    gpu_types: string[];
    regions: string[];
    queues: string[];
    images_prefix: string[];
  };
  deny: {
    container_images_exact: string[];
  };
  budgets: {
    max_usd_per_request: number;
    max_runtime_minutes: number;
    max_gpu_count: number;
    max_parallelism: number;
  };
  cost_model: {
    usd_per_gpu_hour: Record<string, number>;
    usd_per_cpu_hour: number;
    usd_per_gb_ram_hour: number;
  };
};

export type VerifierContract = {
  mode: VerifierMode;
  entrypoint: string;
  complexity_threshold: number;
  graph?: {
    nodes: GraphNodeSpec[];
  };
  derivation_profile?: "ram0na_v1";
};

export interface PolicyArtifact {
  ram0na: "ram0na-policy";
  version: string;
  issued_at: string;
  canonicalization_version: "JCS-RFC8785-v1";
  signatures: Array<{
    key_id: string;
    algorithm: "ed25519";
    signature: string;
  }>;
  required_signatures: number;
  allowed_key_ids: string[];
  key_set_version: string;
  rules: PolicyRules;
  verifier: VerifierContract;
}

export type TerminalOutcome = {
  allow: boolean;
  reason: string;
};

export type PolicyIrNode = {
  id: string;
  condition: ConditionSpec;
  onTrue: TransitionSpec;
  onFalse: TransitionSpec;
  reads: FieldRef[];
  loopBound: number;
};

export type PolicyIr = {
  policyVersion: string;
  mode: VerifierMode;
  entrypoint: string;
  complexityThreshold: number;
  nodes: PolicyIrNode[];
};

export type VerificationReport = {
  pass: boolean;
  reason: string;
  ruleCount: number;
  branchDepth: number;
  lookupOps: number;
  complexityScore: number;
  complexityThreshold: number;
};

export type CompiledTarget =
  | { kind: "node"; index: number }
  | { kind: "decision"; decision: Decision };

export type CompiledInstruction = {
  id: string;
  predicate: (request: Ram0naRequest) => boolean;
  onTrue: CompiledTarget;
  onFalse: CompiledTarget;
  loopBound: number;
};

export type CompiledPolicy = {
  policyVersion: string;
  mode: VerifierMode;
  entryIndex: number;
  instructions: ReadonlyArray<CompiledInstruction>;
  maxSteps: number;
  allowReason: string;
};

export type ParsePolicyResult =
  | { ok: true; artifact: PolicyArtifact }
  | { ok: false; code: ActivationRefusalCode };

export type BuildIrResult =
  | { ok: true; ir: PolicyIr }
  | { ok: false; code: ActivationRefusalCode };

export type VerifyIrResult =
  | { ok: true; report: VerificationReport }
  | { ok: false; report: VerificationReport };

export type CompileIrResult =
  | { ok: true; compiled: CompiledPolicy }
  | { ok: false; code: ActivationRefusalCode };

