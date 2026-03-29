import {
  BuildIrResult,
  ConditionSpec,
  FieldRef,
  GraphNodeSpec,
  PolicyArtifact,
  PolicyIr,
  PolicyIrNode,
  TransitionSpec
} from "../runtime/types.js";

function collectFieldRefs(condition: ConditionSpec, refs: FieldRef[] = []): FieldRef[] {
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

function node(id: string, condition: ConditionSpec, onTrue: TransitionSpec, onFalse: TransitionSpec, loopBound = 1): PolicyIrNode {
  return {
    id,
    condition,
    onTrue,
    onFalse,
    loopBound,
    reads: collectFieldRefs(condition)
  };
}

function buildDerivedNodes(): PolicyIrNode[] {
  return [
    node(
      "currency_not_usd",
      {
        kind: "compare",
        left: { source: "request", path: "payload.budget.currency" },
        op: "neq",
        right: { kind: "literal", value: "USD" }
      },
      { kind: "decision", allow: false, reason: "CURRENCY_NOT_ALLOWED" },
      { kind: "node", node: "action_not_allowed" }
    ),
    node(
      "action_not_allowed",
      {
        kind: "set_contains",
        field: { source: "request", path: "action" },
        policyPath: "rules.allow.actions",
        negate: true
      },
      { kind: "decision", allow: false, reason: "ACTION_NOT_ALLOWED" },
      { kind: "node", node: "agent_loop_protection" }
    ),
    node(
      "agent_loop_protection",
      {
        kind: "all",
        conditions: [
          {
            kind: "compare",
            left: { source: "request", path: "payload.workload.kind" },
            op: "eq",
            right: { kind: "literal", value: "AGENT_TASK" }
          },
          {
            kind: "compare",
            left: { source: "request", path: "payload.limits.max_tool_calls" },
            op: "gt",
            right: { kind: "literal", value: 50 }
          }
        ]
      },
      { kind: "decision", allow: false, reason: "AGENT_LOOP_PROTECTION_TRIGGERED" },
      { kind: "node", node: "agent_human_gate" }
    ),
    node(
      "agent_human_gate",
      {
        kind: "all",
        conditions: [
          {
            kind: "compare",
            left: { source: "request", path: "payload.workload.kind" },
            op: "eq",
            right: { kind: "literal", value: "AGENT_TASK" }
          },
          {
            kind: "compare",
            left: { source: "request", path: "payload.budget.max_usd" },
            op: "gt",
            right: { kind: "literal", value: 20 }
          },
          {
            kind: "truthy",
            field: { source: "request", path: "payload.limits.human_in_loop_required" },
            negate: true
          }
        ]
      },
      { kind: "decision", allow: false, reason: "AGENT_HIGH_COST_REQUIRES_HUMAN" },
      { kind: "node", node: "econ_missing_convergence" }
    ),
    node(
      "econ_missing_convergence",
      {
        kind: "all",
        conditions: [
          {
            kind: "compare",
            left: { source: "request", path: "action" },
            op: "eq",
            right: { kind: "literal", value: "TRAIN" }
          },
          {
            kind: "compare",
            left: { source: "request", path: "payload.resources.gpu_count" },
            op: "gte",
            right: { kind: "literal", value: 8 }
          },
          {
            kind: "truthy",
            field: { source: "request", path: "payload.limits.has_convergence_guards" },
            negate: true
          }
        ]
      },
      { kind: "decision", allow: false, reason: "ECON_MISSING_CONVERGENCE_GUARDS" },
      { kind: "node", node: "econ_overprovisioned" }
    ),
    node(
      "econ_overprovisioned",
      {
        kind: "all",
        conditions: [
          {
            kind: "compare",
            left: { source: "request", path: "payload.resources.gpu_count" },
            op: "gte",
            right: { kind: "literal", value: 8 }
          },
          {
            kind: "array_length_compare",
            field: { source: "request", path: "payload.artifacts.dataset_hashes" },
            op: "lt",
            value: 1
          },
          {
            kind: "compare",
            left: { source: "request", path: "payload.limits.batch_size" },
            op: "lt",
            right: { kind: "literal", value: 16 }
          }
        ]
      },
      { kind: "decision", allow: false, reason: "ECON_OVERPROVISIONED_CLUSTER" },
      { kind: "node", node: "econ_unbounded_sweep" }
    ),
    node(
      "econ_unbounded_sweep",
      {
        kind: "all",
        conditions: [
          {
            kind: "compare",
            left: { source: "request", path: "payload.workload.kind" },
            op: "eq",
            right: { kind: "literal", value: "SWEEP" }
          },
          {
            kind: "compare",
            left: { source: "request", path: "payload.budget.max_usd" },
            op: "gt",
            right: { kind: "literal", value: 1000 }
          },
          {
            kind: "compare",
            left: { source: "request", path: "payload.limits.max_runtime_minutes" },
            op: "gt",
            right: { kind: "literal", value: 1440 }
          }
        ]
      },
      { kind: "decision", allow: false, reason: "ECON_UNBOUNDED_SWEEP" },
      { kind: "node", node: "econ_gpu_overkill" }
    ),
    node(
      "econ_gpu_overkill",
      {
        kind: "all",
        conditions: [
          {
            kind: "compare",
            left: { source: "request", path: "payload.resources.expected_gpu_utilization" },
            op: "lt",
            right: { kind: "literal", value: 10 }
          },
          {
            kind: "set_contains",
            field: { source: "request", path: "payload.resources.gpu" },
            values: ["H100", "A100"]
          }
        ]
      },
      { kind: "decision", allow: false, reason: "ECON_GPU_OVERKILL" },
      { kind: "node", node: "econ_deprecated_data" }
    ),
    node(
      "econ_deprecated_data",
      { kind: "truthy", field: { source: "request", path: "payload.artifacts.is_deprecated_data" } },
      { kind: "decision", allow: false, reason: "ECON_DEPRECATED_DATASET" },
      { kind: "node", node: "deny_exact_image" }
    ),
    node(
      "deny_exact_image",
      {
        kind: "set_contains",
        field: { source: "request", path: "payload.artifacts.container_image" },
        policyPath: "rules.deny.container_images_exact"
      },
      { kind: "decision", allow: false, reason: "CONTAINER_IMAGE_DENIED" },
      { kind: "node", node: "allow_prefix" }
    ),
    node(
      "allow_prefix",
      {
        kind: "starts_with_any",
        field: { source: "request", path: "payload.artifacts.container_image" },
        policyPath: "rules.allow.images_prefix",
        negate: true
      },
      { kind: "decision", allow: false, reason: "ARTIFACT_UNAUTHORIZED_REGISTRY" },
      { kind: "node", node: "cve_threshold" }
    ),
    node(
      "cve_threshold",
      {
        kind: "compare",
        left: { source: "request", path: "payload.artifacts.cve_score_max" },
        op: "gt",
        right: { kind: "literal", value: 7 }
      },
      { kind: "decision", allow: false, reason: "ARTIFACT_CRITICAL_CVE" },
      { kind: "node", node: "attestation_required" }
    ),
    node(
      "attestation_required",
      {
        kind: "compare",
        left: { source: "request", path: "payload.artifacts.is_attested" },
        op: "eq",
        right: { kind: "literal", value: false }
      },
      { kind: "decision", allow: false, reason: "ARTIFACT_MISSING_ATTESTATION" },
      { kind: "node", node: "embedded_secrets" }
    ),
    node(
      "embedded_secrets",
      { kind: "truthy", field: { source: "request", path: "payload.artifacts.contains_secrets" } },
      { kind: "decision", allow: false, reason: "ARTIFACT_EMBEDDED_SECRETS" },
      { kind: "node", node: "accountability" }
    ),
    node(
      "accountability",
      {
        kind: "any",
        conditions: [
          { kind: "truthy", field: { source: "request", path: "payload.budget.cost_center" }, negate: true },
          { kind: "truthy", field: { source: "request", path: "payload.workload.project_id" }, negate: true }
        ]
      },
      { kind: "decision", allow: false, reason: "GOV_MISSING_ACCOUNTABILITY" },
      { kind: "node", node: "gov_region" }
    ),
    node(
      "gov_region",
      {
        kind: "all",
        conditions: [
          {
            kind: "set_contains",
            field: { source: "request", path: "payload.workload.data_classification" },
            values: ["pii", "sensitive"]
          },
          {
            kind: "starts_with_any",
            field: { source: "request", path: "payload.resources.region" },
            values: ["us-"]
          },
          {
            kind: "set_contains",
            field: { source: "policy", path: "rules.allow.regions" },
            values: ["eu-only"]
          }
        ]
      },
      { kind: "decision", allow: false, reason: "GOV_REGION_VIOLATION" },
      { kind: "node", node: "gov_high_risk" }
    ),
    node(
      "gov_high_risk",
      {
        kind: "all",
        conditions: [
          { kind: "truthy", field: { source: "request", path: "payload.workload.is_high_risk" } },
          { kind: "truthy", field: { source: "request", path: "payload.workload.risk_assessment_id" }, negate: true }
        ]
      },
      { kind: "decision", allow: false, reason: "GOV_HIGH_RISK_NO_ASSESSMENT" },
      { kind: "node", node: "gpu_type_allowed" }
    ),
    node(
      "gpu_type_allowed",
      {
        kind: "set_contains",
        field: { source: "request", path: "payload.resources.gpu" },
        policyPath: "rules.allow.gpu_types",
        negate: true
      },
      { kind: "decision", allow: false, reason: "GPU_TYPE_NOT_ALLOWED" },
      { kind: "node", node: "gpu_count_limit" }
    ),
    node(
      "gpu_count_limit",
      {
        kind: "compare",
        left: { source: "request", path: "payload.resources.gpu_count" },
        op: "gt",
        right: { kind: "field", field: { source: "policy", path: "rules.budgets.max_gpu_count" } }
      },
      { kind: "decision", allow: false, reason: "GPU_COUNT_EXCEEDS_POLICY" },
      { kind: "node", node: "region_allowed" }
    ),
    node(
      "region_allowed",
      {
        kind: "all",
        conditions: [
          { kind: "truthy", field: { source: "request", path: "payload.resources.region" } },
          {
            kind: "set_contains",
            field: { source: "request", path: "payload.resources.region" },
            policyPath: "rules.allow.regions",
            negate: true
          }
        ]
      },
      { kind: "decision", allow: false, reason: "REGION_NOT_ALLOWED" },
      { kind: "node", node: "runtime_limit" }
    ),
    node(
      "runtime_limit",
      {
        kind: "compare",
        left: { source: "request", path: "payload.limits.max_runtime_minutes" },
        op: "gt",
        right: { kind: "field", field: { source: "policy", path: "rules.budgets.max_runtime_minutes" } }
      },
      { kind: "decision", allow: false, reason: "RUNTIME_LIMIT_EXCEEDED" },
      { kind: "node", node: "budget_limit" }
    ),
    node(
      "budget_limit",
      {
        kind: "compare",
        left: { source: "request", path: "payload.budget.max_usd" },
        op: "gt",
        right: { kind: "field", field: { source: "policy", path: "rules.budgets.max_usd_per_request" } }
      },
      { kind: "decision", allow: false, reason: "BUDGET_EXCEEDED" },
      { kind: "node", node: "node_exclusive_abuse" }
    ),
    node(
      "node_exclusive_abuse",
      {
        kind: "all",
        conditions: [
          { kind: "truthy", field: { source: "request", path: "payload.resources.node_exclusive" } },
          {
            kind: "compare",
            left: { source: "request", path: "payload.resources.gpu_count" },
            op: "eq",
            right: { kind: "literal", value: 1 }
          }
        ]
      },
      { kind: "decision", allow: false, reason: "INFRA_NODE_EXCLUSIVE_ABUSE" },
      { kind: "decision", allow: true, reason: "POLICY_ALLOW" }
    )
  ];
}

function buildGraphNodes(specs: GraphNodeSpec[]): PolicyIrNode[] {
  return specs.map((spec) => node(spec.id, spec.condition, spec.on_true, spec.on_false, spec.loop_bound ?? 1));
}

export function buildIr(artifact: PolicyArtifact): BuildIrResult {
  if (artifact.verifier.mode === "compiled_graph_v1") {
    const graph = artifact.verifier.graph;
    if (!graph || !Array.isArray(graph.nodes)) {
      return { ok: false, code: "VERIFIER_GRAPH_MISSING" };
    }
    return {
      ok: true,
      ir: {
        policyVersion: artifact.version,
        mode: artifact.verifier.mode,
        entrypoint: artifact.verifier.entrypoint,
        complexityThreshold: artifact.verifier.complexity_threshold,
        nodes: buildGraphNodes(graph.nodes)
      }
    };
  }

  if (artifact.verifier.derivation_profile !== "ram0na_v1") {
    return { ok: false, code: "VERIFIER_DERIVATION_PROFILE_MISSING" };
  }

  return {
    ok: true,
    ir: {
      policyVersion: artifact.version,
      mode: artifact.verifier.mode,
      entrypoint: artifact.verifier.entrypoint,
      complexityThreshold: artifact.verifier.complexity_threshold,
      nodes: buildDerivedNodes()
    }
  };
}

export function buildPolicyIr(artifact: PolicyArtifact): PolicyIr {
  const result = buildIr(artifact);
  if (!result.ok) {
    throw new Error(result.code);
  }
  return result.ir;
}
