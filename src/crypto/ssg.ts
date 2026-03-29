import { createHash, createHmac } from "node:crypto";
import { Ram0naRequest } from "../decision/evaluator.js";

const SSG_VERSION = "SSG_V1";

export type StructuralSignatureResult =
  | { ssig: string; ssg_version: "SSG_V1"; mode: "GLOBAL" | "COHORT" }
  | { code: "SSG_NORMALIZATION_FAILURE"; reason: string };

function normalizeContainer(image: string): string | null {
  if (typeof image !== "string" || image.length > 512) return null;
  const parts = image.split('/');
  if (parts.length < 2) return null;
  return parts[0] + '/' + parts[1];
}

function mapGpuClass(gpu: string): string {
  if (typeof gpu !== "string") return "UNKNOWN_CLASS";
  const g = gpu.toUpperCase();
  if (g === "H100" || g === "H200") return "H_CLASS";
  if (g === "A100" || g === "A40") return "A_CLASS";
  if (g === "L40" || g === "L4") return "L_CLASS";
  if (g === "T4") return "T_CLASS";
  return "UNKNOWN_CLASS";
}

function bucketGpuCount(n: number): string | null {
  if (!Number.isInteger(n) || n < 0 || Number.isNaN(n)) return null;
  if (n === 0) return "0";
  if (n === 1) return "1";
  if (n === 2) return "2";
  if (n >= 3 && n <= 4) return "3_4";
  if (n >= 5 && n <= 8) return "5_8";
  if (n >= 9 && n <= 16) return "9_16";
  return "17_PLUS";
}

function bucketRuntime(m: number): string | null {
  if (!Number.isInteger(m) || m < 0 || Number.isNaN(m)) return null;
  if (m <= 5) return "0_5";
  if (m <= 15) return "6_15";
  if (m <= 30) return "16_30";
  if (m <= 60) return "31_60";
  if (m <= 120) return "61_120";
  if (m <= 240) return "121_240";
  return "241_PLUS";
}

function bucketBudget(u: number): string | null {
  if (typeof u !== "number" || u < 0 || Number.isNaN(u)) return null;
  if (u <= 10.0) return "0_10";
  if (u <= 50.0) return "11_50";
  if (u <= 200.0) return "51_200";
  if (u <= 1000.0) return "201_1000";
  return "1001_PLUS";
}

function mapRegionClass(r: string | undefined): string {
  if (typeof r !== "string") return "OTHER";
  const lower = r.toLowerCase();
  if (lower.startsWith("us-")) return "US";
  if (lower.startsWith("eu-")) return "EU";
  if (lower.startsWith("ap-")) return "APAC";
  return "OTHER";
}

function bucketDatasetCount(n: number): string | null {
  if (!Number.isInteger(n) || n < 0 || Number.isNaN(n)) return null;
  if (n === 0) return "0";
  if (n === 1) return "1";
  if (n >= 2 && n <= 3) return "2_3";
  if (n >= 4 && n <= 7) return "4_7";
  return "8_PLUS";
}

function canonicalizeTemplate(template: {
  action: string;
  budget_bucket_usd: string;
  container_prefix: string;
  dataset_count_bucket: string;
  gpu_class: string;
  gpu_count_bucket: string;
  region_class: string;
  runtime_bucket_minutes: string;
  ssg_version: string;
}): string {
  // Keys are inserted in sorted order to preserve the exact canonical JSON output.
  return JSON.stringify(template);
}

export function generateStructuralSignature(
  request: Ram0naRequest,
  mode: "GLOBAL" | "COHORT",
  cohortKey?: string
): StructuralSignatureResult {
  try {
    if (mode === "COHORT" && !cohortKey) {
      return { code: "SSG_NORMALIZATION_FAILURE", reason: "COHORT_KEY_MISSING" };
    }

    if (!request || !request.action || !request.payload) {
      return { code: "SSG_NORMALIZATION_FAILURE", reason: "MALFORMED_REQUEST" };
    }

    const { artifacts, resources, limits, budget } = request.payload;

    if (!artifacts || !resources || !limits || !budget) {
      return { code: "SSG_NORMALIZATION_FAILURE", reason: "MISSING_PAYLOAD_SECTION" };
    }

    const container_prefix = normalizeContainer(artifacts.container_image);
    if (!container_prefix) return { code: "SSG_NORMALIZATION_FAILURE", reason: "INVALID_CONTAINER_IMAGE" };

    const gpu_count_bucket = bucketGpuCount(resources.gpu_count ?? 0);
    if (!gpu_count_bucket) return { code: "SSG_NORMALIZATION_FAILURE", reason: "INVALID_GPU_COUNT" };

    const runtime_bucket_minutes = bucketRuntime(limits.max_runtime_minutes);
    if (!runtime_bucket_minutes) return { code: "SSG_NORMALIZATION_FAILURE", reason: "INVALID_RUNTIME" };

    const budget_bucket_usd = bucketBudget(budget.max_usd);
    if (!budget_bucket_usd) return { code: "SSG_NORMALIZATION_FAILURE", reason: "INVALID_BUDGET" };

    const dataset_count = artifacts.dataset_hashes ? artifacts.dataset_hashes.length : 0;
    const dataset_count_bucket = bucketDatasetCount(dataset_count);
    if (!dataset_count_bucket) return { code: "SSG_NORMALIZATION_FAILURE", reason: "INVALID_DATASET_COUNT" };

    const template = {
      action: request.action,
      budget_bucket_usd,
      container_prefix,
      dataset_count_bucket,
      gpu_class: mapGpuClass(resources.gpu),
      gpu_count_bucket,
      region_class: mapRegionClass(resources.region),
      runtime_bucket_minutes,
      ssg_version: SSG_VERSION
    };

    const jcs = canonicalizeTemplate(template);

    if (mode === "GLOBAL") {
      const hash = createHash("sha256").update(jcs, "utf8").digest("hex");
      return { ssig: `ram0na_ssig_v1_global:${hash}`, ssg_version: SSG_VERSION, mode };
    }

    const hash = createHmac("sha256", cohortKey!).update(jcs, "utf8").digest("hex");
    return { ssig: `ram0na_ssig_v1_cohort:${hash}`, ssg_version: SSG_VERSION, mode };
  } catch {
    return { code: "SSG_NORMALIZATION_FAILURE", reason: "UNEXPECTED_ERROR" };
  }
}
