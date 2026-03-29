// cost meter for deterministic billing
// simple on purpose, no hidden behavior
// #fuck this

import { ReceiptReasonCode } from "../runtime/reasonCodes.js";

type ResourcesInput = {
  gpu: unknown;
  gpu_count: unknown;
  cpu_cores?: unknown;
  ram_gb?: unknown;
};

type LimitsInput = {
  max_runtime_minutes: unknown;
  max_parallelism: unknown;
};

type CostModelInput = {
  usd_per_gpu_hour: unknown;
  usd_per_cpu_hour: unknown;
  usd_per_gb_ram_hour: unknown;
};

export type PricingSnapshot = {
  usd_per_gpu_hour_micro_usd: bigint;
  usd_per_cpu_hour_micro_usd: bigint;
  usd_per_gb_ram_hour_micro_usd: bigint;
  usd_per_gpu_hour: number;
  usd_per_cpu_hour: number;
  usd_per_gb_ram_hour: number;
};

export type CostBreakdown = PricingSnapshot & {
  gpu_cost_micro_usd: bigint;
  cpu_cost_micro_usd: bigint;
  ram_cost_micro_usd: bigint;
  total_cost_micro_usd: bigint;
  gpu_cost_usd: number;
  cpu_cost_usd: number;
  ram_cost_usd: number;
  total_cost_usd: number;
};

const MICRO_USD_PER_USD = 1_000_000n;
const MINUTES_PER_HOUR = 60n;

function fail(): never {
  throw new Error(ReceiptReasonCode.ERR_COST_MODEL_INVALID);
}

function readString(value: unknown): string {
  if (typeof value !== "string" || value.length === 0) {
    fail();
  }
  return value;
}

function readSafeNumber(value: unknown): number {
  if (typeof value !== "number" || !Number.isFinite(value)) {
    fail();
  }
  return value;
}

function readInteger(value: unknown): bigint {
  const parsed = readSafeNumber(value);
  if (!Number.isInteger(parsed)) {
    fail();
  }
  return BigInt(parsed);
}

function readPositiveInteger(value: unknown): bigint {
  const parsed = readInteger(value);
  if (parsed < 1n) {
    fail();
  }
  return parsed;
}

function readNonNegativeInteger(value: unknown): bigint {
  const parsed = readInteger(value);
  if (parsed < 0n) {
    fail();
  }
  return parsed;
}

function readObject(value: unknown): Record<string, unknown> {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    fail();
  }
  return value as Record<string, unknown>;
}

function canonicalDecimalString(value: number): string {
  const text = readSafeNumber(value).toString();
  if (text.includes("e") || text.includes("E")) {
    fail();
  }
  if (!/^\d+(\.\d+)?$/.test(text)) {
    fail();
  }
  return text;
}

export function roundHalfUp(numerator: bigint, denominator: bigint): bigint {
  if (denominator <= 0n || numerator < 0n) {
    fail();
  }
  const quotient = numerator / denominator;
  const remainder = numerator % denominator;
  if (remainder * 2n >= denominator) {
    return quotient + 1n;
  }
  return quotient;
}

export function toMicroUsd(valueNumber: number): bigint {
  const text = canonicalDecimalString(valueNumber);
  const [wholePart, fractionPart = ""] = text.split(".");
  const whole = BigInt(wholePart);
  const padded = (fractionPart + "0000000").slice(0, 7);
  const micros = BigInt(padded.slice(0, 6));
  const seventhDigit = BigInt(padded.slice(6, 7) || "0");
  let total = whole * MICRO_USD_PER_USD + micros;
  if (seventhDigit >= 5n) {
    total += 1n;
  }
  return total;
}

export function fromMinutesToHoursMicro(minutes: bigint): { numerator: bigint; denominator: bigint } {
  if (minutes < 0n) {
    fail();
  }
  return {
    numerator: minutes,
    denominator: MINUTES_PER_HOUR
  };
}

function microUsdToDecimalString(microUsd: bigint): string {
  if (microUsd < 0n) {
    fail();
  }
  const whole = microUsd / MICRO_USD_PER_USD;
  const fraction = (microUsd % MICRO_USD_PER_USD).toString().padStart(6, "0");
  return whole.toString() + "." + fraction;
}

function microUsdToUsdNumber(microUsd: bigint): number {
  return Number(microUsdToDecimalString(microUsd));
}

export function zeroPricingSnapshot(): PricingSnapshot {
  return {
    usd_per_gpu_hour_micro_usd: 0n,
    usd_per_cpu_hour_micro_usd: 0n,
    usd_per_gb_ram_hour_micro_usd: 0n,
    usd_per_gpu_hour: 0,
    usd_per_cpu_hour: 0,
    usd_per_gb_ram_hour: 0
  };
}

export function zeroCostBreakdown(): CostBreakdown {
  const pricing = zeroPricingSnapshot();
  return {
    ...pricing,
    gpu_cost_micro_usd: 0n,
    cpu_cost_micro_usd: 0n,
    ram_cost_micro_usd: 0n,
    total_cost_micro_usd: 0n,
    gpu_cost_usd: 0,
    cpu_cost_usd: 0,
    ram_cost_usd: 0,
    total_cost_usd: 0
  };
}

export function readPricingSnapshot(resources: ResourcesInput, costModel: CostModelInput): PricingSnapshot {
  const gpu = readString(resources.gpu);
  const rates = readObject(costModel.usd_per_gpu_hour);
  if (!(gpu in rates)) {
    fail();
  }

  const usdPerGpuHourMicroUsd = toMicroUsd(readSafeNumber(rates[gpu]));
  const usdPerCpuHourMicroUsd = toMicroUsd(readSafeNumber(costModel.usd_per_cpu_hour));
  const usdPerGbRamHourMicroUsd = toMicroUsd(readSafeNumber(costModel.usd_per_gb_ram_hour));

  return {
    usd_per_gpu_hour_micro_usd: usdPerGpuHourMicroUsd,
    usd_per_cpu_hour_micro_usd: usdPerCpuHourMicroUsd,
    usd_per_gb_ram_hour_micro_usd: usdPerGbRamHourMicroUsd,
    usd_per_gpu_hour: microUsdToUsdNumber(usdPerGpuHourMicroUsd),
    usd_per_cpu_hour: microUsdToUsdNumber(usdPerCpuHourMicroUsd),
    usd_per_gb_ram_hour: microUsdToUsdNumber(usdPerGbRamHourMicroUsd)
  };
}

export function computeCost(
  resources: ResourcesInput,
  limits: LimitsInput,
  costModel: CostModelInput
): CostBreakdown {
  const gpuCount = readNonNegativeInteger(resources.gpu_count);
  const cpuCores = readPositiveInteger(resources.cpu_cores);
  const ramGb = readPositiveInteger(resources.ram_gb);
  const maxRuntimeMinutes = readPositiveInteger(limits.max_runtime_minutes);
  // max_parallelism = number of concurrent identical workload replicas
  const maxParallelism = readPositiveInteger(limits.max_parallelism);
  const pricing = readPricingSnapshot(resources, costModel);
  const runtime = fromMinutesToHoursMicro(maxRuntimeMinutes);

  const gpuCostMicroUsd = roundHalfUp(
    gpuCount * pricing.usd_per_gpu_hour_micro_usd * runtime.numerator,
    runtime.denominator
  );
  const cpuCostMicroUsd = roundHalfUp(
    cpuCores * pricing.usd_per_cpu_hour_micro_usd * runtime.numerator,
    runtime.denominator
  );
  const ramCostMicroUsd = roundHalfUp(
    ramGb * pricing.usd_per_gb_ram_hour_micro_usd * runtime.numerator,
    runtime.denominator
  );
  const subtotalMicroUsd = gpuCostMicroUsd + cpuCostMicroUsd + ramCostMicroUsd;
  const totalCostMicroUsd = subtotalMicroUsd * maxParallelism;

  return {
    ...pricing,
    gpu_cost_micro_usd: gpuCostMicroUsd,
    cpu_cost_micro_usd: cpuCostMicroUsd,
    ram_cost_micro_usd: ramCostMicroUsd,
    total_cost_micro_usd: totalCostMicroUsd,
    gpu_cost_usd: microUsdToUsdNumber(gpuCostMicroUsd),
    cpu_cost_usd: microUsdToUsdNumber(cpuCostMicroUsd),
    ram_cost_usd: microUsdToUsdNumber(ramCostMicroUsd),
    total_cost_usd: microUsdToUsdNumber(totalCostMicroUsd)
  };
}
