pub mod engine;

use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{OnceLock, RwLock, RwLockReadGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use engine::{
    CompiledPolicy, PolicyInput as CorePolicyInput, RuleSpec, ANY_ID, DECISION_ALLOW,
    DECISION_REFUSE,
};
use napi::bindgen_prelude::{Buffer, Error};
use napi_derive::napi;

struct StoredPolicy {
    compiled: CompiledPolicy,
    policy_version: String,
    artifact_hash: String,
    reload_count: u64,
    last_reload_epoch_ms: u64,
}

static GLOBAL_POLICY: OnceLock<RwLock<StoredPolicy>> = OnceLock::new();
static DECISIONS_ALLOW_TOTAL: AtomicU64 = AtomicU64::new(0);
static DECISIONS_REFUSE_TOTAL: AtomicU64 = AtomicU64::new(0);
static POLICY_RELOAD_TOTAL: AtomicU64 = AtomicU64::new(0);
static POLICY_RELOAD_FAILURES_TOTAL: AtomicU64 = AtomicU64::new(0);
static LAST_REFUSAL_CODE: AtomicU32 = AtomicU32::new(0);

const NUMERIC_FRAME_V1_VERSION: u16 = 1;
const NUMERIC_FRAME_V1_LEN: usize = 14;
const NUMERIC_RESPONSE_V1_VERSION: u16 = 1;
const REFUSAL_CODE_NONE: u32 = 0;
const REFUSAL_CODE_NO_MATCH: u32 = 1;
const REFUSAL_CODE_INVALID_FRAME: u32 = 2;
const REFUSAL_CODE_POLICY_UNAVAILABLE: u32 = 3;

#[napi(object)]
pub struct PolicyInput {
    pub method_id: u16,
    pub role_id: u16,
    pub path_id: u16,
    pub resource_id: u16,
    pub port: u16,
    pub ip_prefix_id: u16,
}

#[napi(object)]
pub struct CompiledRuleSpec {
    pub decision: u8,
    pub method_id: u16,
    pub role_id: u16,
    pub path_id: u16,
    pub resource_id: u16,
    pub port: u16,
    pub ip_prefix_id: u16,
}

#[napi(object)]
pub struct PolicyMetadata {
    pub policy_version: String,
    pub artifact_hash: String,
}

#[napi(object)]
pub struct RuntimeStatus {
    pub initialized: bool,
    pub policy_version: String,
    pub artifact_hash: String,
    pub reload_count: u32,
    pub last_reload_epoch_ms: u32,
    pub decisions_allow_total: u32,
    pub decisions_refuse_total: u32,
    pub policy_reload_total: u32,
    pub policy_reload_failures_total: u32,
    pub last_refusal_code: u32,
}

impl From<PolicyInput> for CorePolicyInput {
    fn from(value: PolicyInput) -> Self {
        Self {
            method_id: value.method_id,
            role_id: value.role_id,
            path_id: value.path_id,
            resource_id: value.resource_id,
            port: value.port,
            ip_prefix_id: value.ip_prefix_id,
        }
    }
}

impl From<CompiledRuleSpec> for RuleSpec {
    fn from(value: CompiledRuleSpec) -> Self {
        Self {
            decision: value.decision,
            method_id: value.method_id,
            role_id: value.role_id,
            path_id: value.path_id,
            resource_id: value.resource_id,
            port: value.port,
            ip_prefix_id: value.ip_prefix_id,
        }
    }
}

#[napi]
pub fn any_id() -> u16 {
    ANY_ID
}

#[napi]
pub fn decision_allow() -> u8 {
    DECISION_ALLOW
}

#[napi]
pub fn decision_refuse() -> u8 {
    DECISION_REFUSE
}

#[napi]
pub fn numeric_frame_v1_version() -> u16 {
    NUMERIC_FRAME_V1_VERSION
}

fn saturating_u64_to_u32(value: u64) -> u32 {
    value.min(u32::MAX as u64) as u32
}

fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_millis() as u64)
        .unwrap_or(0)
}

fn default_metadata() -> PolicyMetadata {
    PolicyMetadata {
        policy_version: "unknown".to_string(),
        artifact_hash: "unversioned".to_string(),
    }
}

fn compile_rules(compiled_rules: Vec<CompiledRuleSpec>) -> napi::Result<CompiledPolicy> {
    let rules: Vec<RuleSpec> = compiled_rules.into_iter().map(Into::into).collect();
    CompiledPolicy::compile(&rules)
        .map_err(|err| Error::from_reason(format!("policy compile failed: {err}")))
}

fn read_policy() -> napi::Result<RwLockReadGuard<'static, StoredPolicy>> {
    let policy = GLOBAL_POLICY
        .get()
        .ok_or_else(|| Error::from_reason("policy not initialized".to_string()))?;
    policy
        .read()
        .map_err(|_| Error::from_reason("policy state poisoned".to_string()))
}

fn store_policy(compiled: CompiledPolicy, metadata: PolicyMetadata, is_reload: bool) -> napi::Result<()> {
    let now = now_epoch_ms();

    if let Some(policy) = GLOBAL_POLICY.get() {
        let mut guard = policy
            .write()
            .map_err(|_| Error::from_reason("policy state poisoned".to_string()))?;
        let reload_count = if is_reload {
            guard.reload_count.saturating_add(1)
        } else {
            guard.reload_count
        };
        *guard = StoredPolicy {
            compiled,
            policy_version: metadata.policy_version,
            artifact_hash: metadata.artifact_hash,
            reload_count,
            last_reload_epoch_ms: now,
        };
        return Ok(());
    }

    let _ = GLOBAL_POLICY.set(RwLock::new(StoredPolicy {
        compiled,
        policy_version: metadata.policy_version,
        artifact_hash: metadata.artifact_hash,
        reload_count: 0,
        last_reload_epoch_ms: now,
    }));
    Ok(())
}

fn compile_and_store(compiled_rules: Vec<CompiledRuleSpec>, metadata: PolicyMetadata, is_reload: bool) -> napi::Result<()> {
    match compile_rules(compiled_rules) {
        Ok(compiled) => {
            if is_reload {
                POLICY_RELOAD_TOTAL.fetch_add(1, Ordering::Relaxed);
            }
            store_policy(compiled, metadata, is_reload)
        }
        Err(err) => {
            POLICY_RELOAD_FAILURES_TOTAL.fetch_add(1, Ordering::Relaxed);
            Err(err)
        }
    }
}

fn observe_decision(decision: u8, refusal_code: u32) -> u8 {
    if decision == DECISION_ALLOW {
        DECISIONS_ALLOW_TOTAL.fetch_add(1, Ordering::Relaxed);
        LAST_REFUSAL_CODE.store(REFUSAL_CODE_NONE, Ordering::Relaxed);
        DECISION_ALLOW
    } else {
        DECISIONS_REFUSE_TOTAL.fetch_add(1, Ordering::Relaxed);
        LAST_REFUSAL_CODE.store(refusal_code, Ordering::Relaxed);
        DECISION_REFUSE
    }
}

fn runtime_status_inner() -> RuntimeStatus {
    if let Some(policy) = GLOBAL_POLICY.get() {
        if let Ok(guard) = policy.read() {
            return RuntimeStatus {
                initialized: true,
                policy_version: guard.policy_version.clone(),
                artifact_hash: guard.artifact_hash.clone(),
                reload_count: saturating_u64_to_u32(guard.reload_count),
                last_reload_epoch_ms: saturating_u64_to_u32(guard.last_reload_epoch_ms),
                decisions_allow_total: saturating_u64_to_u32(DECISIONS_ALLOW_TOTAL.load(Ordering::Relaxed)),
                decisions_refuse_total: saturating_u64_to_u32(DECISIONS_REFUSE_TOTAL.load(Ordering::Relaxed)),
                policy_reload_total: saturating_u64_to_u32(POLICY_RELOAD_TOTAL.load(Ordering::Relaxed)),
                policy_reload_failures_total: saturating_u64_to_u32(POLICY_RELOAD_FAILURES_TOTAL.load(Ordering::Relaxed)),
                last_refusal_code: LAST_REFUSAL_CODE.load(Ordering::Relaxed),
            };
        }
    }

    RuntimeStatus {
        initialized: false,
        policy_version: "unknown".to_string(),
        artifact_hash: "unversioned".to_string(),
        reload_count: 0,
        last_reload_epoch_ms: 0,
        decisions_allow_total: saturating_u64_to_u32(DECISIONS_ALLOW_TOTAL.load(Ordering::Relaxed)),
        decisions_refuse_total: saturating_u64_to_u32(DECISIONS_REFUSE_TOTAL.load(Ordering::Relaxed)),
        policy_reload_total: saturating_u64_to_u32(POLICY_RELOAD_TOTAL.load(Ordering::Relaxed)),
        policy_reload_failures_total: saturating_u64_to_u32(POLICY_RELOAD_FAILURES_TOTAL.load(Ordering::Relaxed)),
        last_refusal_code: LAST_REFUSAL_CODE.load(Ordering::Relaxed),
    }
}

#[napi]
pub fn init_policy(compiled_rules: Vec<CompiledRuleSpec>) -> napi::Result<()> {
    compile_and_store(compiled_rules, default_metadata(), false)
}

#[napi]
pub fn init_policy_with_meta(compiled_rules: Vec<CompiledRuleSpec>, metadata: PolicyMetadata) -> napi::Result<()> {
    compile_and_store(compiled_rules, metadata, false)
}

#[napi]
pub fn replace_policy(compiled_rules: Vec<CompiledRuleSpec>) -> napi::Result<()> {
    compile_and_store(compiled_rules, default_metadata(), true)
}

#[napi]
pub fn replace_policy_with_meta(compiled_rules: Vec<CompiledRuleSpec>, metadata: PolicyMetadata) -> napi::Result<()> {
    compile_and_store(compiled_rules, metadata, true)
}

#[napi]
pub fn reset_runtime_metrics() {
    DECISIONS_ALLOW_TOTAL.store(0, Ordering::Relaxed);
    DECISIONS_REFUSE_TOTAL.store(0, Ordering::Relaxed);
    POLICY_RELOAD_TOTAL.store(0, Ordering::Relaxed);
    POLICY_RELOAD_FAILURES_TOTAL.store(0, Ordering::Relaxed);
    LAST_REFUSAL_CODE.store(0, Ordering::Relaxed);
}

#[napi]
pub fn runtime_status() -> RuntimeStatus {
    runtime_status_inner()
}

#[napi]
pub fn evaluate_policy(input: PolicyInput) -> napi::Result<u8> {
    let guard = read_policy()?;
    let decision = guard.compiled.evaluate(&input.into());
    Ok(observe_decision(decision, REFUSAL_CODE_NO_MATCH))
}

#[napi]
pub fn evaluate_policy_batch(inputs: Vec<PolicyInput>) -> napi::Result<Vec<u8>> {
    let guard = read_policy()?;
    let mut results = Vec::with_capacity(inputs.len());
    for input in inputs {
        let decision = guard.compiled.evaluate(&input.into());
        results.push(observe_decision(decision, REFUSAL_CODE_NO_MATCH));
    }
    Ok(results)
}

#[napi]
pub fn evaluate_policy_direct(compiled_rules: Vec<CompiledRuleSpec>, input: PolicyInput) -> napi::Result<u8> {
    let compiled = compile_rules(compiled_rules)?;
    Ok(compiled.evaluate(&input.into()))
}

#[napi]
pub fn evaluate_policy_batch_direct(compiled_rules: Vec<CompiledRuleSpec>, inputs: Vec<PolicyInput>) -> napi::Result<Vec<u8>> {
    let compiled = compile_rules(compiled_rules)?;
    let mut results = Vec::with_capacity(inputs.len());
    for input in inputs {
        results.push(compiled.evaluate(&input.into()));
    }
    Ok(results)
}

fn parse_numeric_frame(frame: &[u8]) -> Result<CorePolicyInput, u32> {
    if frame.len() != NUMERIC_FRAME_V1_LEN {
        return Err(REFUSAL_CODE_INVALID_FRAME);
    }

    let version = u16::from_le_bytes([frame[0], frame[1]]);
    if version != NUMERIC_FRAME_V1_VERSION {
        return Err(REFUSAL_CODE_INVALID_FRAME);
    }

    Ok(CorePolicyInput {
        method_id: u16::from_le_bytes([frame[2], frame[3]]),
        role_id: u16::from_le_bytes([frame[4], frame[5]]),
        path_id: u16::from_le_bytes([frame[6], frame[7]]),
        resource_id: u16::from_le_bytes([frame[8], frame[9]]),
        port: u16::from_le_bytes([frame[10], frame[11]]),
        ip_prefix_id: u16::from_le_bytes([frame[12], frame[13]]),
    })
}

fn encode_numeric_response(decision: u8, refusal_code_id: u32) -> Buffer {
    let mut out = vec![0u8; 56];
    out[0..2].copy_from_slice(&NUMERIC_RESPONSE_V1_VERSION.to_le_bytes());
    out[2] = decision;
    out[4..8].copy_from_slice(&refusal_code_id.to_le_bytes());
    Buffer::from(out)
}

fn evaluate_numeric_with_policy(policy: &CompiledPolicy, frame: &[u8]) -> Buffer {
    match parse_numeric_frame(frame) {
        Ok(input) => {
            let decision = policy.evaluate(&input);
            if decision == DECISION_ALLOW {
                observe_decision(DECISION_ALLOW, REFUSAL_CODE_NONE);
                encode_numeric_response(DECISION_ALLOW, REFUSAL_CODE_NONE)
            } else {
                observe_decision(DECISION_REFUSE, REFUSAL_CODE_NO_MATCH);
                encode_numeric_response(DECISION_REFUSE, REFUSAL_CODE_NO_MATCH)
            }
        }
        Err(code) => {
            observe_decision(DECISION_REFUSE, code);
            encode_numeric_response(DECISION_REFUSE, code)
        }
    }
}

#[napi]
pub fn evaluate_policy_numeric_frame(frame: Buffer) -> napi::Result<Buffer> {
    match read_policy() {
        Ok(guard) => Ok(evaluate_numeric_with_policy(&guard.compiled, frame.as_ref())),
        Err(_) => {
            observe_decision(DECISION_REFUSE, REFUSAL_CODE_POLICY_UNAVAILABLE);
            Ok(encode_numeric_response(
                DECISION_REFUSE,
                REFUSAL_CODE_POLICY_UNAVAILABLE,
            ))
        }
    }
}

#[napi]
pub fn evaluate_policy_numeric_frame_direct(
    compiled_rules: Vec<CompiledRuleSpec>,
    frame: Buffer,
) -> napi::Result<Buffer> {
    let compiled = compile_rules(compiled_rules)?;
    Ok(evaluate_numeric_with_policy(&compiled, frame.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::{
        compile_rules, decision_allow, decision_refuse, encode_numeric_response,
        evaluate_numeric_with_policy, init_policy_with_meta, parse_numeric_frame,
        replace_policy_with_meta, reset_runtime_metrics, runtime_status_inner, CompiledRuleSpec,
        PolicyInput, PolicyMetadata, REFUSAL_CODE_INVALID_FRAME, REFUSAL_CODE_NO_MATCH,
        NUMERIC_FRAME_V1_VERSION,
    };
    use crate::evaluate_policy;

    fn frame(method_id: u16, role_id: u16, path_id: u16, resource_id: u16, port: u16, ip_prefix_id: u16) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(14);
        bytes.extend_from_slice(&NUMERIC_FRAME_V1_VERSION.to_le_bytes());
        bytes.extend_from_slice(&method_id.to_le_bytes());
        bytes.extend_from_slice(&role_id.to_le_bytes());
        bytes.extend_from_slice(&path_id.to_le_bytes());
        bytes.extend_from_slice(&resource_id.to_le_bytes());
        bytes.extend_from_slice(&port.to_le_bytes());
        bytes.extend_from_slice(&ip_prefix_id.to_le_bytes());
        bytes
    }

    fn allow_rule() -> CompiledRuleSpec {
        CompiledRuleSpec {
            decision: decision_allow(),
            method_id: 1,
            role_id: 2,
            path_id: 3,
            resource_id: 4,
            port: 443,
            ip_prefix_id: 5,
        }
    }

    #[test]
    fn numeric_frame_parser_accepts_valid_frame() {
        let parsed = parse_numeric_frame(&frame(1, 2, 3, 4, 443, 5)).expect("valid frame");
        assert_eq!(parsed.method_id, 1);
        assert_eq!(parsed.role_id, 2);
        assert_eq!(parsed.path_id, 3);
        assert_eq!(parsed.resource_id, 4);
        assert_eq!(parsed.port, 443);
        assert_eq!(parsed.ip_prefix_id, 5);
    }

    #[test]
    fn numeric_frame_parser_rejects_invalid_version() {
        let mut invalid = frame(1, 2, 3, 4, 443, 5);
        invalid[0] = 9;
        let err = parse_numeric_frame(&invalid).expect_err("invalid version should refuse");
        assert_eq!(err, REFUSAL_CODE_INVALID_FRAME);
    }

    #[test]
    fn numeric_frame_path_fails_closed_when_no_rule_matches() {
        let compiled = compile_rules(vec![allow_rule()]).expect("policy should compile");

        let response = evaluate_numeric_with_policy(&compiled, &frame(7, 2, 3, 4, 443, 5));
        assert_eq!(response[2], decision_refuse());
        assert_eq!(u32::from_le_bytes([response[4], response[5], response[6], response[7]]), REFUSAL_CODE_NO_MATCH);
    }

    #[test]
    fn numeric_frame_path_returns_allow_for_exact_match() {
        let compiled = compile_rules(vec![allow_rule()]).expect("policy should compile");

        let response = evaluate_numeric_with_policy(&compiled, &frame(1, 2, 3, 4, 443, 5));
        assert_eq!(response[2], decision_allow());
        assert_eq!(u32::from_le_bytes([response[4], response[5], response[6], response[7]]), 0);
    }

    #[test]
    fn numeric_response_encoder_uses_stable_layout() {
        let encoded = encode_numeric_response(decision_refuse(), REFUSAL_CODE_INVALID_FRAME);
        assert_eq!(encoded.len(), 56);
        assert_eq!(encoded[2], decision_refuse());
        assert_eq!(u32::from_le_bytes([encoded[4], encoded[5], encoded[6], encoded[7]]), REFUSAL_CODE_INVALID_FRAME);
    }

    #[test]
    fn runtime_status_tracks_policy_metadata_and_reload() {
        reset_runtime_metrics();
        init_policy_with_meta(vec![allow_rule()], PolicyMetadata {
            policy_version: "v1".to_string(),
            artifact_hash: "sha256:one".to_string(),
        }).expect("initial policy should load");
        replace_policy_with_meta(vec![allow_rule()], PolicyMetadata {
            policy_version: "v2".to_string(),
            artifact_hash: "sha256:two".to_string(),
        }).expect("replacement policy should load");

        let status = runtime_status_inner();
        assert!(status.initialized);
        assert_eq!(status.policy_version, "v2");
        assert_eq!(status.artifact_hash, "sha256:two");
        assert_eq!(status.reload_count, 1);
        assert_eq!(status.policy_reload_total, 1);
        assert!(status.last_reload_epoch_ms > 0);
    }

    #[test]
    fn runtime_status_tracks_allow_and_refuse_counters() {
        reset_runtime_metrics();
        init_policy_with_meta(vec![allow_rule()], PolicyMetadata {
            policy_version: "v3".to_string(),
            artifact_hash: "sha256:three".to_string(),
        }).expect("policy should load");

        let allow = evaluate_policy(PolicyInput {
            method_id: 1,
            role_id: 2,
            path_id: 3,
            resource_id: 4,
            port: 443,
            ip_prefix_id: 5,
        }).expect("allow decision");
        let refuse = evaluate_policy(PolicyInput {
            method_id: 9,
            role_id: 2,
            path_id: 3,
            resource_id: 4,
            port: 443,
            ip_prefix_id: 5,
        }).expect("refuse decision");

        assert_eq!(allow, decision_allow());
        assert_eq!(refuse, decision_refuse());

        let status = runtime_status_inner();
        assert_eq!(status.decisions_allow_total, 1);
        assert_eq!(status.decisions_refuse_total, 1);
        assert_eq!(status.last_refusal_code, REFUSAL_CODE_NO_MATCH);
    }
}

