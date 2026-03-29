# RAM0na Refusal Taxonomy v1.1.0
**Status:** HARDENED
**Focus:** Economic Leakage & Governance Integrity

This registry defines the canonical refusal reasons used by the RAM0na Authority.

## 1. Economic Leakage (Category: ECON)
| Code | Description | Est. Savings (per event) |
| :--- | :--- | :--- |
| `ECON_MISSING_CONVERGENCE_GUARDS` | Large training job lacks early-stopping or max-step guards. | $1,000 - $10,000 |
| `ECON_OVERPROVISIONED_CLUSTER` | High-resource request for tiny dataset or batch size. | $500 - $5,000 |
| `ECON_UNBOUNDED_SWEEP` | Hyperparameter sweep lacks a global budget or trial limit. | $10,000 - $25,000 |
| `ECON_GPU_OVERKILL` | Using H100/A100 class for CPU or I/O bound tasks. | $500 - $20,000 |
| `ECON_PROFILING_EXCESS` | Full-scale profiling on production shards without justification. | $1,000 - $10,000 |
| `ECON_DEPRECATED_DATASET` | Attempting to train on datasets marked as failed or deprecated. | $1,000 - $15,000 |

## 2. Artifact Integrity (Category: ARTIFACT)
| Code | Description | Risk Avoidance |
| :--- | :--- | :--- |
| `ARTIFACT_CRITICAL_CVE` | Base image contains unresolved high/critical CVEs. | $25,000+ |
| `ARTIFACT_UNAUTHORIZED_REGISTRY` | Image pulled from non-approved personal or public hub. | $50,000+ |
| `ARTIFACT_MISSING_ATTESTATION` | No SLSA or binary authorization signature present. | $50,000+ |
| `ARTIFACT_EMBEDDED_SECRETS` | Image scan reveals hard-coded keys or credentials. | $10,000+ |
| `ARTIFACT_VULNERABLE_RUNTIME` | Vulnerable NVIDIA driver or CUDA runtime version. | $50,000+ |

## 3. Governance & Regulation (Category: GOV)
| Code | Description | Risk Avoidance |
| :--- | :--- | :--- |
| `GOV_MISSING_ACCOUNTABILITY` | No cost_center, project_id, or owner tag attached. | $1,000+ |
| `GOV_REGION_VIOLATION` | Sensitive data job targeting restricted cloud jurisdiction. | $100,000+ |
| `GOV_HIGH_RISK_NO_ASSESSMENT` | Biometric/High-risk AI without registered impact record. | $50,000+ |
| `GOV_SENSITIVE_DATA_NO_PRIVACY` | PII/Health data job without data-minimization approval. | $100,000+ |

## 4. Infrastructure Abuse (Category: INFRA)
| Code | Description | Est. Savings |
| :--- | :--- | :--- |
| `INFRA_NODE_EXCLUSIVE_ABUSE` | Reserving entire nodes for single-GPU jobs. | $2,000/mo |
| `INFRA_ORPHANED_PROCESS` | Workers remain active after controller/master crash. | $1,500+ |
| `INFRA_INEFFICIENT_DISTRIBUTED` | Multi-node job with systematic idle subsets. | $1,000+ |
