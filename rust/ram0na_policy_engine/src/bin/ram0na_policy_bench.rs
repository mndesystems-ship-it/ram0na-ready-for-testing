use std::{collections::BTreeMap, env, fs, path::PathBuf, time::{Duration, Instant}};

use ram0na_policy_engine::engine::{CompiledPolicy, PolicyInput, RuleSpec, DECISION_ALLOW};
use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
struct FixtureFile {
    sample_stride: u64,
    rules: Vec<RuleSpecJson>,
    scenarios: BTreeMap<String, Vec<PolicyInputJson>>,
}

#[derive(Deserialize)]
struct RuleSpecJson {
    decision: u8,
    method_id: u16,
    role_id: u16,
    path_id: u16,
    resource_id: u16,
    port: u16,
    ip_prefix_id: u16,
}

#[derive(Clone, Copy, Deserialize)]
struct PolicyInputJson {
    method_id: u16,
    role_id: u16,
    path_id: u16,
    resource_id: u16,
    port: u16,
    ip_prefix_id: u16,
}

#[derive(Serialize)]
struct TrialSummary {
    trial: usize,
    scenario: String,
    path: &'static str,
    throughput_rps: f64,
    latency_avg_ms: f64,
    latency_p95_ms: f64,
    latency_min_ms: f64,
    latency_max_ms: f64,
    allow_count: u64,
    refuse_count: u64,
    sample_count: usize,
    sample_stride: u64,
}

#[derive(Serialize)]
struct MetricAggregate {
    median: f64,
    spread: Spread,
}

#[derive(Serialize)]
struct Spread {
    min: f64,
    max: f64,
    range: f64,
}

#[derive(Serialize)]
struct ScenarioAggregate {
    path: &'static str,
    scenario: String,
    trial_count: usize,
    throughput_rps: MetricAggregate,
    latency_avg_ms: MetricAggregate,
    latency_p95_ms: MetricAggregate,
    latency_min_ms: MetricAggregate,
    latency_max_ms: MetricAggregate,
    allow_count: MetricAggregate,
    refuse_count: MetricAggregate,
}

#[derive(Serialize)]
struct RustSummary {
    generated_at_epoch_ms: u128,
    warmup_seconds: u64,
    duration_seconds: u64,
    trials: usize,
    scenarios: BTreeMap<String, ScenarioOutput>,
}

#[derive(Serialize)]
struct ScenarioOutput {
    trials: Vec<TrialSummary>,
    aggregate: ScenarioAggregate,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let fixture_path = PathBuf::from(args.next().ok_or("missing fixture path")?);
    let out_path = PathBuf::from(args.next().ok_or("missing output path")?);
    let warmup_seconds: u64 = args.next().ok_or("missing warmup")?.parse()?;
    let duration_seconds: u64 = args.next().ok_or("missing duration")?.parse()?;
    let trials: usize = args.next().ok_or("missing trials")?.parse()?;

    let fixture: FixtureFile = serde_json::from_str(&fs::read_to_string(&fixture_path)?)?;
    let compiled = CompiledPolicy::compile(&fixture.rules.iter().map(to_rule_spec).collect::<Vec<_>>())?;

    let mut scenarios = BTreeMap::new();
    for (scenario_name, inputs) in fixture.scenarios.iter() {
      let concrete_inputs = inputs.iter().map(to_policy_input).collect::<Vec<_>>();
      let mut trial_summaries = Vec::with_capacity(trials);
      for trial in 1..=trials {
        let summary = run_trial(
            &compiled,
            scenario_name.clone(),
            &concrete_inputs,
            fixture.sample_stride,
            warmup_seconds,
            duration_seconds,
            trial,
        );
        trial_summaries.push(summary);
      }
      let aggregate = aggregate_trials("rust_direct", scenario_name.clone(), &trial_summaries);
      scenarios.insert(
        scenario_name.clone(),
        ScenarioOutput {
          trials: trial_summaries,
          aggregate,
        },
      );
    }

    let summary = RustSummary {
        generated_at_epoch_ms: std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_millis(),
        warmup_seconds,
        duration_seconds,
        trials,
        scenarios,
    };

    if let Some(parent) = out_path.parent() {
        fs::create_dir_all(parent)?;
    }
    fs::write(out_path, serde_json::to_vec_pretty(&summary)?)?;
    Ok(())
}

fn to_rule_spec(value: &RuleSpecJson) -> RuleSpec {
    RuleSpec {
        decision: value.decision,
        method_id: value.method_id,
        role_id: value.role_id,
        path_id: value.path_id,
        resource_id: value.resource_id,
        port: value.port,
        ip_prefix_id: value.ip_prefix_id,
    }
}

fn to_policy_input(value: &PolicyInputJson) -> PolicyInput {
    PolicyInput {
        method_id: value.method_id,
        role_id: value.role_id,
        path_id: value.path_id,
        resource_id: value.resource_id,
        port: value.port,
        ip_prefix_id: value.ip_prefix_id,
    }
}

fn run_trial(
    compiled: &CompiledPolicy,
    scenario_name: String,
    inputs: &[PolicyInput],
    sample_stride: u64,
    warmup_seconds: u64,
    duration_seconds: u64,
    trial: usize,
) -> TrialSummary {
    debug_assert!(inputs.len().is_power_of_two());
    warmup(compiled, inputs, warmup_seconds);

    let deadline = Duration::from_secs(duration_seconds);
    let start = Instant::now();
    let mut samples = Vec::with_capacity(65_536);
    let mut total: u64 = 0;
    let mut allow_count: u64 = 0;
    let mut refuse_count: u64 = 0;
    let mut index: usize = 0;
    let input_mask = inputs.len() - 1;

    while start.elapsed() < deadline {
        let input = &inputs[index & input_mask];
        if total % sample_stride == 0 {
            let sample_start = Instant::now();
            let decision = compiled.evaluate(input);
            let sample_ms = sample_start.elapsed().as_secs_f64() * 1000.0;
            samples.push(sample_ms);
            if decision == DECISION_ALLOW {
                allow_count += 1;
            } else {
                refuse_count += 1;
            }
        } else {
            let decision = compiled.evaluate(input);
            if decision == DECISION_ALLOW {
                allow_count += 1;
            } else {
                refuse_count += 1;
            }
        }
        total += 1;
        index = index.wrapping_add(1);
    }

    let elapsed = start.elapsed().as_secs_f64();
    TrialSummary {
        trial,
        scenario: scenario_name,
        path: "rust_direct",
        throughput_rps: total as f64 / elapsed,
        latency_avg_ms: (elapsed * 1000.0) / total.max(1) as f64,
        latency_p95_ms: percentile(&samples, 0.95),
        latency_min_ms: samples.iter().copied().fold(f64::INFINITY, f64::min),
        latency_max_ms: samples.iter().copied().fold(0.0, f64::max),
        allow_count,
        refuse_count,
        sample_count: samples.len(),
        sample_stride,
    }
}

fn warmup(compiled: &CompiledPolicy, inputs: &[PolicyInput], warmup_seconds: u64) {
    let deadline = Duration::from_secs(warmup_seconds);
    let start = Instant::now();
    let mut index: usize = 0;
    let input_mask = inputs.len() - 1;
    while start.elapsed() < deadline {
        let _ = compiled.evaluate(&inputs[index & input_mask]);
        index = index.wrapping_add(1);
    }
}

fn percentile(values: &[f64], ratio: f64) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let index = ((sorted.len() as f64 * ratio).ceil() as usize).saturating_sub(1).min(sorted.len() - 1);
    sorted[index]
}

fn median(values: &[f64]) -> f64 {
    if values.is_empty() {
        return 0.0;
    }
    let mut sorted = values.to_vec();
    sorted.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let mid = sorted.len() / 2;
    if sorted.len() % 2 == 0 {
        (sorted[mid - 1] + sorted[mid]) / 2.0
    } else {
        sorted[mid]
    }
}

fn spread(values: &[f64]) -> Spread {
    let min = values.iter().copied().fold(f64::INFINITY, f64::min);
    let max = values.iter().copied().fold(f64::NEG_INFINITY, f64::max);
    Spread { min, max, range: max - min }
}

fn aggregate_trials(path: &'static str, scenario_name: String, trials: &[TrialSummary]) -> ScenarioAggregate {
    let throughput_values = trials.iter().map(|trial| trial.throughput_rps).collect::<Vec<_>>();
    let avg_values = trials.iter().map(|trial| trial.latency_avg_ms).collect::<Vec<_>>();
    let p95_values = trials.iter().map(|trial| trial.latency_p95_ms).collect::<Vec<_>>();
    let min_values = trials.iter().map(|trial| trial.latency_min_ms).collect::<Vec<_>>();
    let max_values = trials.iter().map(|trial| trial.latency_max_ms).collect::<Vec<_>>();
    let allow_values = trials.iter().map(|trial| trial.allow_count as f64).collect::<Vec<_>>();
    let refuse_values = trials.iter().map(|trial| trial.refuse_count as f64).collect::<Vec<_>>();

    ScenarioAggregate {
        path,
        scenario: scenario_name,
        trial_count: trials.len(),
        throughput_rps: MetricAggregate { median: median(&throughput_values), spread: spread(&throughput_values) },
        latency_avg_ms: MetricAggregate { median: median(&avg_values), spread: spread(&avg_values) },
        latency_p95_ms: MetricAggregate { median: median(&p95_values), spread: spread(&p95_values) },
        latency_min_ms: MetricAggregate { median: median(&min_values), spread: spread(&min_values) },
        latency_max_ms: MetricAggregate { median: median(&max_values), spread: spread(&max_values) },
        allow_count: MetricAggregate { median: median(&allow_values), spread: spread(&allow_values) },
        refuse_count: MetricAggregate { median: median(&refuse_values), spread: spread(&refuse_values) },
    }
}
