use std::fmt;

pub const METHOD_TABLE_SIZE: usize = 256;
pub const ROLE_TABLE_SIZE: usize = 256;
pub const PATH_TABLE_SIZE: usize = 1024;
pub const RESOURCE_TABLE_SIZE: usize = 1024;
pub const IP_PREFIX_TABLE_SIZE: usize = 256;
pub const PORT_TABLE_SIZE: usize = 65_536;
pub const MAX_RULES: usize = 64;
pub const ANY_ID: u16 = u16::MAX;
pub const DECISION_REFUSE: u8 = 0;
pub const DECISION_ALLOW: u8 = 1;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PolicyInput {
    pub method_id: u16,
    pub role_id: u16,
    pub path_id: u16,
    pub resource_id: u16,
    pub port: u16,
    pub ip_prefix_id: u16,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RuleSpec {
    pub decision: u8,
    pub method_id: u16,
    pub role_id: u16,
    pub path_id: u16,
    pub resource_id: u16,
    pub port: u16,
    pub ip_prefix_id: u16,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompileError {
    TooManyRules,
    InvalidDecision(u8),
    FieldOutOfRange {
        field: &'static str,
        value: u16,
        max_inclusive: u16,
    },
}

impl fmt::Display for CompileError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            CompileError::TooManyRules => write!(f, "too many rules"),
            CompileError::InvalidDecision(value) => {
                write!(f, "invalid decision value {value}")
            }
            CompileError::FieldOutOfRange {
                field,
                value,
                max_inclusive,
            } => write!(
                f,
                "field {field} is out of range: {value} > {max_inclusive}"
            ),
        }
    }
}

impl std::error::Error for CompileError {}

#[derive(Debug)]
pub struct CompiledPolicy {
    active_mask: u64,
    allow_mask: u64,
    refuse_mask: u64,
    method_any_mask: u64,
    role_any_mask: u64,
    path_any_mask: u64,
    resource_any_mask: u64,
    port_any_mask: u64,
    ip_prefix_any_mask: u64,
    method_masks: Box<[u64; METHOD_TABLE_SIZE]>,
    role_masks: Box<[u64; ROLE_TABLE_SIZE]>,
    path_masks: Box<[u64; PATH_TABLE_SIZE]>,
    resource_masks: Box<[u64; RESOURCE_TABLE_SIZE]>,
    port_masks: Box<[u64; PORT_TABLE_SIZE]>,
    ip_prefix_masks: Box<[u64; IP_PREFIX_TABLE_SIZE]>,
}

impl CompiledPolicy {
    pub fn compile(rules: &[RuleSpec]) -> Result<Self, CompileError> {
        if rules.len() > MAX_RULES {
            return Err(CompileError::TooManyRules);
        }

        let mut compiled = Self {
            active_mask: 0,
            allow_mask: 0,
            refuse_mask: 0,
            method_any_mask: 0,
            role_any_mask: 0,
            path_any_mask: 0,
            resource_any_mask: 0,
            port_any_mask: 0,
            ip_prefix_any_mask: 0,
            method_masks: Box::new([0; METHOD_TABLE_SIZE]),
            role_masks: Box::new([0; ROLE_TABLE_SIZE]),
            path_masks: Box::new([0; PATH_TABLE_SIZE]),
            resource_masks: Box::new([0; RESOURCE_TABLE_SIZE]),
            port_masks: Box::new([0; PORT_TABLE_SIZE]),
            ip_prefix_masks: Box::new([0; IP_PREFIX_TABLE_SIZE]),
        };

        for (index, rule) in rules.iter().enumerate() {
            if rule.decision != DECISION_ALLOW && rule.decision != DECISION_REFUSE {
                return Err(CompileError::InvalidDecision(rule.decision));
            }

            validate_field("method_id", rule.method_id, METHOD_TABLE_SIZE)?;
            validate_field("role_id", rule.role_id, ROLE_TABLE_SIZE)?;
            validate_field("path_id", rule.path_id, PATH_TABLE_SIZE)?;
            validate_field("resource_id", rule.resource_id, RESOURCE_TABLE_SIZE)?;
            validate_field("port", rule.port, PORT_TABLE_SIZE)?;
            validate_field("ip_prefix_id", rule.ip_prefix_id, IP_PREFIX_TABLE_SIZE)?;

            let bit = 1u64 << index;
            compiled.active_mask |= bit;

            if rule.decision == DECISION_ALLOW {
                compiled.allow_mask |= bit;
            } else {
                compiled.refuse_mask |= bit;
            }

            apply_field_mask(
                rule.method_id,
                bit,
                &mut compiled.method_any_mask,
                &mut compiled.method_masks,
            );
            apply_field_mask(
                rule.role_id,
                bit,
                &mut compiled.role_any_mask,
                &mut compiled.role_masks,
            );
            apply_field_mask(
                rule.path_id,
                bit,
                &mut compiled.path_any_mask,
                &mut compiled.path_masks,
            );
            apply_field_mask(
                rule.resource_id,
                bit,
                &mut compiled.resource_any_mask,
                &mut compiled.resource_masks,
            );
            apply_field_mask(
                rule.port,
                bit,
                &mut compiled.port_any_mask,
                &mut compiled.port_masks,
            );
            apply_field_mask(
                rule.ip_prefix_id,
                bit,
                &mut compiled.ip_prefix_any_mask,
                &mut compiled.ip_prefix_masks,
            );
        }

        Ok(compiled)
    }

    #[inline]
    pub fn evaluate(&self, input: &PolicyInput) -> u8 {
        let mut candidates = self.active_mask;
        candidates &= self.method_any_mask | self.method_masks[input.method_id as usize];
        candidates &= self.role_any_mask | self.role_masks[input.role_id as usize];
        candidates &= self.path_any_mask | self.path_masks[input.path_id as usize];
        candidates &= self.resource_any_mask | self.resource_masks[input.resource_id as usize];
        candidates &= self.port_any_mask | self.port_masks[input.port as usize];
        candidates &= self.ip_prefix_any_mask | self.ip_prefix_masks[input.ip_prefix_id as usize];

        if candidates == 0 {
            return DECISION_REFUSE;
        }

        let winning_rule = lowest_set_bit(candidates);
        if (winning_rule & self.allow_mask) != 0 {
            DECISION_ALLOW
        } else if (winning_rule & self.refuse_mask) != 0 {
            DECISION_REFUSE
        } else {
            DECISION_REFUSE
        }
    }
}

#[inline]
fn lowest_set_bit(mask: u64) -> u64 {
    1u64 << mask.trailing_zeros()
}

fn validate_field(field: &'static str, value: u16, table_len: usize) -> Result<(), CompileError> {
    if value == ANY_ID {
        return Ok(());
    }

    let max_inclusive = (table_len - 1) as u16;
    if value > max_inclusive {
        return Err(CompileError::FieldOutOfRange {
            field,
            value,
            max_inclusive,
        });
    }

    Ok(())
}

fn apply_field_mask<const N: usize>(
    value: u16,
    bit: u64,
    wildcard_mask: &mut u64,
    table: &mut Box<[u64; N]>,
) {
    if value == ANY_ID {
        *wildcard_mask |= bit;
    } else {
        table[value as usize] |= bit;
    }
}

#[cfg(test)]
mod tests {
    use super::{
        CompiledPolicy, PolicyInput, RuleSpec, ANY_ID, DECISION_ALLOW, DECISION_REFUSE,
    };

    #[test]
    fn evaluator_returns_allow_for_exact_rule_match() {
        let compiled = CompiledPolicy::compile(&[
            RuleSpec {
                decision: DECISION_REFUSE,
                method_id: 9,
                role_id: ANY_ID,
                path_id: ANY_ID,
                resource_id: ANY_ID,
                port: ANY_ID,
                ip_prefix_id: ANY_ID,
            },
            RuleSpec {
                decision: DECISION_ALLOW,
                method_id: 1,
                role_id: 7,
                path_id: 4,
                resource_id: 2,
                port: 443,
                ip_prefix_id: 3,
            },
        ])
        .expect("policy should compile");

        let decision = compiled.evaluate(&PolicyInput {
            method_id: 1,
            role_id: 7,
            path_id: 4,
            resource_id: 2,
            port: 443,
            ip_prefix_id: 3,
        });

        assert_eq!(decision, DECISION_ALLOW);
    }

    #[test]
    fn evaluator_fails_closed_when_no_rule_matches() {
        let compiled = CompiledPolicy::compile(&[RuleSpec {
            decision: DECISION_ALLOW,
            method_id: 1,
            role_id: 1,
            path_id: 1,
            resource_id: 1,
            port: 443,
            ip_prefix_id: 1,
        }])
        .expect("policy should compile");

        let decision = compiled.evaluate(&PolicyInput {
            method_id: 2,
            role_id: 1,
            path_id: 1,
            resource_id: 1,
            port: 443,
            ip_prefix_id: 1,
        });

        assert_eq!(decision, DECISION_REFUSE);
    }

    #[test]
    fn evaluator_uses_lowest_rule_bit_as_priority() {
        let compiled = CompiledPolicy::compile(&[
            RuleSpec {
                decision: DECISION_REFUSE,
                method_id: 3,
                role_id: ANY_ID,
                path_id: ANY_ID,
                resource_id: ANY_ID,
                port: ANY_ID,
                ip_prefix_id: ANY_ID,
            },
            RuleSpec {
                decision: DECISION_ALLOW,
                method_id: 3,
                role_id: ANY_ID,
                path_id: ANY_ID,
                resource_id: ANY_ID,
                port: ANY_ID,
                ip_prefix_id: ANY_ID,
            },
        ])
        .expect("policy should compile");

        let decision = compiled.evaluate(&PolicyInput {
            method_id: 3,
            role_id: 2,
            path_id: 10,
            resource_id: 99,
            port: 8080,
            ip_prefix_id: 4,
        });

        assert_eq!(decision, DECISION_REFUSE);
    }
}
