use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};

use crate::aho::AhoAutomaton;
use crate::ast::{
    Expr, MAX_AST_DEPTH, MAX_GAS_BUDGET, MAX_PATTERN_BYTES, MAX_PATTERNS, MAX_RULES, PolicySpec,
    RuleAction, RuleCategory, RuleCompileError, RuleDef, RuleField,
};

/// Verified flat instruction set executed by the deterministic Rule VM.
#[derive(Debug, Clone)]
pub enum Op {
    CheckPat { field: RuleField, pat_id: usize },
    CmpGt { field: RuleField, threshold: f64 },
    CmpLt { field: RuleField, threshold: f64 },
    CheckBool { field: RuleField, expected: bool },
    CheckEqStr { field: RuleField, expected: String },
    Not,
    And(usize),
    Or(usize),
}

#[derive(Debug, Clone)]
struct CompiledRule {
    id: String,
    program: Vec<Op>,
    action: RuleAction,
}

/// Static verification metrics returned before/after hot-swap activation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct VerifySummary {
    pub version: u64,
    pub name: String,
    pub active_rules: usize,
    pub compiled_patterns: usize,
    pub estimated_worst_case_gas: u32,
    pub max_ast_depth_seen: usize,
}

/// Immutable compiled policy shared lock-free across HTTP/packet workers.
#[derive(Debug, Clone)]
pub struct CompiledPolicy {
    pub spec: PolicySpec,
    pub summary: VerifySummary,
    automata: HashMap<RuleField, (AhoAutomaton, usize)>,
    rules: Vec<CompiledRule>,
}

pub struct EvalContext<'a> {
    pub target: &'a [u8],
    pub headers: &'a [u8],
    pub body: &'a [u8],
    pub ssrf_surface: &'a [u8],
    pub full_lower: &'a [u8],
    pub rps: f64,
    pub syn_ratio: f32,
    pub ja4_hex: &'a str,
    pub cgnat_shared: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct EvalReport {
    pub policy_version: u64,
    pub blocked: bool,
    pub allowed_explicitly: bool,
    pub matched_category: Option<RuleCategory>,
    pub reason: Option<String>,
    pub total_score: u32,
    pub matched_rules: Vec<String>,
    pub gas_used: u32,
}

struct PatternCollector {
    by_field: HashMap<RuleField, Vec<Vec<u8>>>,
    total_count: usize,
}

impl PatternCollector {
    fn new() -> Self {
        Self {
            by_field: HashMap::new(),
            total_count: 0,
        }
    }

    fn intern(
        &mut self,
        rule_id: &str,
        field: RuleField,
        pattern: &str,
    ) -> Result<usize, RuleCompileError> {
        if !field.is_text_buffer() {
            return Err(RuleCompileError::FieldTypeMismatch(
                rule_id.to_string(),
                field,
            ));
        }
        if pattern.is_empty() || pattern.len() > MAX_PATTERN_BYTES {
            return Err(RuleCompileError::InvalidPattern(rule_id.to_string()));
        }
        let bytes = pattern.to_ascii_lowercase().into_bytes();
        let list = self.by_field.entry(field).or_default();
        if let Some(pos) = list.iter().position(|existing| *existing == bytes) {
            return Ok(pos);
        }
        self.total_count += 1;
        if self.total_count > MAX_PATTERNS {
            return Err(RuleCompileError::TooManyPatterns);
        }
        let id = list.len();
        list.push(bytes);
        Ok(id)
    }
}

fn verify_and_emit(
    rule_id: &str,
    expr: &Expr,
    depth: usize,
    max_depth_seen: &mut usize,
    collector: &mut PatternCollector,
    ops: &mut Vec<Op>,
) -> Result<(), RuleCompileError> {
    if depth > MAX_AST_DEPTH {
        return Err(RuleCompileError::MaxDepthExceeded(rule_id.to_string()));
    }
    if depth > *max_depth_seen {
        *max_depth_seen = depth;
    }

    match expr {
        Expr::Contains { field, pattern } => {
            let pat_id = collector.intern(rule_id, *field, pattern)?;
            ops.push(Op::CheckPat {
                field: *field,
                pat_id,
            });
        }
        Expr::NumericGt { field, threshold } => {
            if !field.is_numeric() {
                return Err(RuleCompileError::FieldTypeMismatch(
                    rule_id.to_string(),
                    *field,
                ));
            }
            if !threshold.is_finite() {
                return Err(RuleCompileError::NonFiniteThreshold(rule_id.to_string()));
            }
            ops.push(Op::CmpGt {
                field: *field,
                threshold: *threshold,
            });
        }
        Expr::NumericLt { field, threshold } => {
            if !field.is_numeric() {
                return Err(RuleCompileError::FieldTypeMismatch(
                    rule_id.to_string(),
                    *field,
                ));
            }
            if !threshold.is_finite() {
                return Err(RuleCompileError::NonFiniteThreshold(rule_id.to_string()));
            }
            ops.push(Op::CmpLt {
                field: *field,
                threshold: *threshold,
            });
        }
        Expr::BoolIs { field, expected } => {
            if !field.is_bool() {
                return Err(RuleCompileError::FieldTypeMismatch(
                    rule_id.to_string(),
                    *field,
                ));
            }
            ops.push(Op::CheckBool {
                field: *field,
                expected: *expected,
            });
        }
        Expr::EqStr { field, value } => {
            if *field != RuleField::Ja4Hex {
                return Err(RuleCompileError::FieldTypeMismatch(
                    rule_id.to_string(),
                    *field,
                ));
            }
            if value.is_empty() || value.len() > MAX_PATTERN_BYTES {
                return Err(RuleCompileError::InvalidPattern(rule_id.to_string()));
            }
            ops.push(Op::CheckEqStr {
                field: *field,
                expected: value.to_ascii_lowercase(),
            });
        }
        Expr::Not { inner } => {
            verify_and_emit(rule_id, inner, depth + 1, max_depth_seen, collector, ops)?;
            ops.push(Op::Not);
        }
        Expr::And { items } => {
            if items.is_empty() {
                return Err(RuleCompileError::InvalidPattern(rule_id.to_string()));
            }
            for item in items {
                verify_and_emit(rule_id, item, depth + 1, max_depth_seen, collector, ops)?;
            }
            ops.push(Op::And(items.len()));
        }
        Expr::Or { items } => {
            if items.is_empty() {
                return Err(RuleCompileError::InvalidPattern(rule_id.to_string()));
            }
            for item in items {
                verify_and_emit(rule_id, item, depth + 1, max_depth_seen, collector, ops)?;
            }
            ops.push(Op::Or(items.len()));
        }
    }
    Ok(())
}

/// Verify safety limits and compile a `PolicySpec` into deterministic Aho-Corasick + VM bytecode.
pub fn verify_and_compile(spec: &PolicySpec) -> Result<CompiledPolicy, RuleCompileError> {
    if spec.rules.len() > MAX_RULES {
        return Err(RuleCompileError::TooManyRules(spec.rules.len()));
    }

    let mut seen_ids = HashSet::new();
    let mut enabled_rules: Vec<RuleDef> = Vec::new();
    for rule in &spec.rules {
        if rule.id.trim().is_empty() {
            return Err(RuleCompileError::EmptyRuleId(rule.id.clone()));
        }
        if !seen_ids.insert(rule.id.clone()) {
            return Err(RuleCompileError::DuplicateRuleId(rule.id.clone()));
        }
        if rule.enabled {
            enabled_rules.push(rule.clone());
        }
    }

    // Highest priority rules evaluate first, with deterministic id tie-breaker.
    enabled_rules.sort_by(|a, b| b.priority.cmp(&a.priority).then_with(|| a.id.cmp(&b.id)));

    let mut collector = PatternCollector::new();
    let mut compiled_rules = Vec::with_capacity(enabled_rules.len());
    let mut max_depth_seen = 0usize;
    let mut total_ops = 0u32;

    for rule in &enabled_rules {
        let mut program = Vec::new();
        verify_and_emit(
            &rule.id,
            &rule.condition,
            1,
            &mut max_depth_seen,
            &mut collector,
            &mut program,
        )?;
        total_ops = total_ops.saturating_add(program.len() as u32 + 1);
        compiled_rules.push(CompiledRule {
            id: rule.id.clone(),
            program,
            action: rule.action.clone(),
        });
    }

    // Account for single linear Aho-Corasick scan gas per populated text buffer.
    let scan_gas = (collector.by_field.len() as u32).saturating_mul(25)
        + (collector.total_count as u32).saturating_mul(2);
    let estimated_worst_case_gas = total_ops.saturating_add(scan_gas);
    if estimated_worst_case_gas > MAX_GAS_BUDGET {
        return Err(RuleCompileError::GasBudgetExceeded(
            estimated_worst_case_gas,
        ));
    }

    let mut automata = HashMap::new();
    for (field, pats) in collector.by_field {
        let count = pats.len();
        automata.insert(field, (AhoAutomaton::build(&pats), count));
    }

    let summary = VerifySummary {
        version: spec.version,
        name: spec.name.clone(),
        active_rules: compiled_rules.len(),
        compiled_patterns: collector.total_count,
        estimated_worst_case_gas,
        max_ast_depth_seen: max_depth_seen,
    };

    Ok(CompiledPolicy {
        spec: spec.clone(),
        summary,
        automata,
        rules: compiled_rules,
    })
}

impl CompiledPolicy {
    pub fn evaluate(&self, ctx: &EvalContext<'_>) -> EvalReport {
        let mut pat_matches: HashMap<RuleField, Vec<bool>> =
            HashMap::with_capacity(self.automata.len());
        let mut gas_used = 0u32;

        for (field, (dfa, count)) in &self.automata {
            let buf = match field {
                RuleField::Target => ctx.target,
                RuleField::Headers => ctx.headers,
                RuleField::Body => ctx.body,
                RuleField::SsrfSurface => ctx.ssrf_surface,
                RuleField::FullLower => ctx.full_lower,
                _ => &[],
            };
            let mut flags = vec![false; *count];
            dfa.scan_into(buf, &mut flags);
            gas_used = gas_used.saturating_add(25);
            pat_matches.insert(*field, flags);
        }

        let mut stack: Vec<bool> = Vec::with_capacity(16);
        let mut matched_rules = Vec::new();
        let mut total_score = 0u32;
        let mut matched_category = None;
        let mut block_reason = None;
        let mut blocked = false;
        let mut allowed_explicitly = false;

        for rule in &self.rules {
            stack.clear();
            for op in &rule.program {
                gas_used = gas_used.saturating_add(1);
                if gas_used > MAX_GAS_BUDGET {
                    break;
                }
                match op {
                    Op::CheckPat { field, pat_id } => {
                        let hit = pat_matches
                            .get(field)
                            .and_then(|v| v.get(*pat_id))
                            .copied()
                            .unwrap_or(false);
                        stack.push(hit);
                    }
                    Op::CmpGt { field, threshold } => {
                        let val = match field {
                            RuleField::Rps => ctx.rps,
                            RuleField::SynRatio => f64::from(ctx.syn_ratio),
                            _ => 0.0,
                        };
                        stack.push(val > *threshold);
                    }
                    Op::CmpLt { field, threshold } => {
                        let val = match field {
                            RuleField::Rps => ctx.rps,
                            RuleField::SynRatio => f64::from(ctx.syn_ratio),
                            _ => 0.0,
                        };
                        stack.push(val < *threshold);
                    }
                    Op::CheckBool { field, expected } => {
                        let val = match field {
                            RuleField::CgnatShared => ctx.cgnat_shared,
                            _ => false,
                        };
                        stack.push(val == *expected);
                    }
                    Op::CheckEqStr { field, expected } => {
                        let hit = match field {
                            RuleField::Ja4Hex => ctx.ja4_hex.eq_ignore_ascii_case(expected),
                            _ => false,
                        };
                        stack.push(hit);
                    }
                    Op::Not => {
                        let top = stack.pop().unwrap_or(false);
                        stack.push(!top);
                    }
                    Op::And(n) => {
                        let start = stack.len().saturating_sub(*n);
                        let res = stack[start..].iter().all(|&b| b);
                        stack.truncate(start);
                        stack.push(res);
                    }
                    Op::Or(n) => {
                        let start = stack.len().saturating_sub(*n);
                        let res = stack[start..].iter().any(|&b| b);
                        stack.truncate(start);
                        stack.push(res);
                    }
                }
            }

            if stack.pop() == Some(true) {
                matched_rules.push(rule.id.clone());
                match &rule.action {
                    RuleAction::Allow => {
                        allowed_explicitly = true;
                        break;
                    }
                    RuleAction::Block {
                        reason,
                        category,
                        score,
                    } => {
                        total_score = total_score.saturating_add(*score);
                        matched_category = Some(*category);
                        block_reason = Some(reason.clone());
                        blocked = true;
                        break;
                    }
                    RuleAction::Score {
                        points,
                        category,
                        tag,
                    } => {
                        total_score = total_score.saturating_add(*points);
                        if matched_category.is_none() {
                            matched_category = Some(*category);
                        }
                        if total_score >= self.spec.block_score_threshold {
                            block_reason = Some(format!("score-threshold:{tag}"));
                            blocked = true;
                            break;
                        }
                    }
                }
            }
        }

        EvalReport {
            policy_version: self.spec.version,
            blocked,
            allowed_explicitly,
            matched_category,
            reason: block_reason,
            total_score,
            matched_rules,
            gas_used,
        }
    }
}

/// Lock-free hot-swappable policy handle backed by `ArcSwap`.
#[derive(Clone)]
pub struct PolicyHandle {
    inner: Arc<ArcSwap<CompiledPolicy>>,
}

impl Default for PolicyHandle {
    fn default() -> Self {
        match Self::from_spec(&crate::default_policy::default_waf_policy()) {
            Ok(handle) => handle,
            Err(_) => {
                let empty = PolicySpec {
                    version: 0,
                    name: "empty-fallback".to_string(),
                    block_score_threshold: 100,
                    rules: Vec::new(),
                };
                let compiled = CompiledPolicy {
                    spec: empty.clone(),
                    summary: VerifySummary {
                        version: 0,
                        name: empty.name,
                        active_rules: 0,
                        compiled_patterns: 0,
                        estimated_worst_case_gas: 0,
                        max_ast_depth_seen: 0,
                    },
                    automata: HashMap::new(),
                    rules: Vec::new(),
                };
                Self::from_compiled(compiled)
            }
        }
    }
}

impl PolicyHandle {
    pub fn from_compiled(compiled: CompiledPolicy) -> Self {
        Self {
            inner: Arc::new(ArcSwap::from_pointee(compiled)),
        }
    }

    pub fn from_spec(spec: &PolicySpec) -> Result<Self, RuleCompileError> {
        let compiled = verify_and_compile(spec)?;
        Ok(Self::from_compiled(compiled))
    }

    /// Snapshot the current immutable compiled policy lock-free.
    pub fn load(&self) -> Arc<CompiledPolicy> {
        self.inner.load_full()
    }

    pub fn evaluate(&self, ctx: &EvalContext<'_>) -> EvalReport {
        self.inner.load().evaluate(ctx)
    }

    pub fn current_spec(&self) -> PolicySpec {
        self.inner.load().spec.clone()
    }

    pub fn summary(&self) -> VerifySummary {
        self.inner.load().summary.clone()
    }

    /// Validate a candidate JSON policy without activating it.
    pub fn verify_json(json: &str) -> Result<VerifySummary, RuleCompileError> {
        let spec: PolicySpec = serde_json::from_str(json)?;
        let compiled = verify_and_compile(&spec)?;
        Ok(compiled.summary)
    }

    /// Atomically verify and hot-swap the active policy; rolls back automatically on error.
    pub fn swap_json(&self, json: &str) -> Result<VerifySummary, RuleCompileError> {
        let spec: PolicySpec = serde_json::from_str(json)?;
        let compiled = verify_and_compile(&spec)?;
        let summary = compiled.summary.clone();
        self.inner.store(Arc::new(compiled));
        Ok(summary)
    }
}
