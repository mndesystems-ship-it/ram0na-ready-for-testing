import { Registry, Counter, Gauge, Histogram } from "prom-client";

const register = new Registry();

export const ram0na_requests_total = new Counter({
  name: "ram0na_requests_total",
  help: "Total compute refusal requests",
  labelNames: ["action", "result"],
  registers: [register]
});

export const ram0na_refusals_total = new Counter({
  name: "ram0na_refusals_total",
  help: "Total refused compute requests by reason code",
  labelNames: ["reason"],
  registers: [register]
});

export const ram0na_decision_latency_seconds = new Histogram({
  name: "ram0na_decision_latency_seconds",
  help: "Latency of RAM0NA policy evaluation in seconds",
  buckets: [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1],
  registers: [register]
});

export const ram0na_policy_load_failures_total = new Counter({
  name: "ram0na_policy_load_failures_total",
  help: "Total failures to load or verify policy at startup",
  registers: [register]
});

export const ram0na_decisions_allow_total = new Counter({
  name: "ram0na_decisions_allow_total",
  help: "Total allowed RAM0NA decisions",
  registers: [register]
});

export const ram0na_decisions_refuse_total = new Counter({
  name: "ram0na_decisions_refuse_total",
  help: "Total refused RAM0NA decisions",
  registers: [register]
});

export const ram0na_activation_failures_total = new Counter({
  name: "ram0na_activation_failures_total",
  help: "Total runtime activation failures",
  labelNames: ["code"],
  registers: [register]
});

export const ram0na_policy_reload_total = new Counter({
  name: "ram0na_policy_reload_total",
  help: "Total policy reload attempts",
  registers: [register]
});

export const ram0na_policy_reload_failures_total = new Counter({
  name: "ram0na_policy_reload_failures_total",
  help: "Total failed policy reload attempts",
  labelNames: ["code"],
  registers: [register]
});

export const ram0na_request_validation_latency_seconds = new Histogram({
  name: "ram0na_request_validation_latency_seconds",
  help: "Latency of RAM0NA request validation in seconds",
  buckets: [0.00005, 0.0001, 0.0005, 0.001, 0.005, 0.01, 0.05],
  registers: [register]
});

export const ram0na_policy_reload_latency_seconds = new Histogram({
  name: "ram0na_policy_reload_latency_seconds",
  help: "Latency of RAM0NA policy reload operations in seconds",
  buckets: [0.001, 0.005, 0.01, 0.05, 0.1, 0.5, 1],
  registers: [register]
});

export const ram0na_ready = new Gauge({
  name: "ram0na_ready",
  help: "Whether the RAM0NA runtime is ready to serve decisions",
  registers: [register]
});

export const ram0na_audit_queue_depth = new Gauge({
  name: "ram0na_audit_queue_depth",
  help: "Current RAM0NA audit queue depth",
  registers: [register]
});

export const ram0na_audit_queue_capacity = new Gauge({
  name: "ram0na_audit_queue_capacity",
  help: "Configured RAM0NA audit queue capacity",
  registers: [register]
});

export const ram0na_active_policy_version_info = new Gauge({
  name: "ram0na_active_policy_version_info",
  help: "Active RAM0NA policy version information",
  labelNames: ["policy_version", "artifact_hash", "eval_mode"],
  registers: [register]
});

export async function getMetrics() {
  return await register.metrics();
}

export function initMetrics() {
  try {
    register.contentType;
  } catch (err) {
    throw new Error(`METRICS_INIT_FAILED: ${err}`);
  }
}
