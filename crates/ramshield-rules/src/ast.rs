use serde::{Deserialize, Serialize};
use thiserror::Error;

pub const MAX_RULES: usize = 256;
pub const MAX_AST_DEPTH: usize = 8;
pub const MAX_PATTERNS: usize = 1024;
pub const MAX_PATTERN_BYTES: usize = 512;
pub const MAX_GAS_BUDGET: u32 = 10_000;

#[derive(Debug, Error)]
pub enum RuleCompileError {
    #[error("invalid JSON rule policy: {0}")]
    Json(#[from] serde_json::Error),
    #[error("policy contains {0} rules, exceeding limit {MAX_RULES}")]
    TooManyRules(usize),
    #[error("duplicate rule id: {0}")]
    DuplicateRuleId(String),
    #[error("rule '{0}' has empty id")]
    EmptyRuleId(String),
    #[error("rule '{0}' exceeds maximum AST depth {MAX_AST_DEPTH}")]
    MaxDepthExceeded(String),
    #[error("rule '{0}' has empty pattern or invalid literal")]
    InvalidPattern(String),
    #[error("pattern count exceeds limit {MAX_PATTERNS}")]
    TooManyPatterns,
    #[error("rule '{0}' uses non-string field '{1:?}' in pattern matcher")]
    FieldTypeMismatch(String, RuleField),
    #[error("rule '{0}' contains non-finite numeric threshold")]
    NonFiniteThreshold(String),
    #[error("policy exceeds static gas budget {MAX_GAS_BUDGET} (estimated {0})")]
    GasBudgetExceeded(u32),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleField {
    Target,
    Headers,
    Body,
    SsrfSurface,
    FullLower,
    Rps,
    SynRatio,
    Ja4Hex,
    CgnatShared,
}

impl RuleField {
    pub fn is_text_buffer(self) -> bool {
        matches!(
            self,
            Self::Target | Self::Headers | Self::Body | Self::SsrfSurface | Self::FullLower
        )
    }

    pub fn is_numeric(self) -> bool {
        matches!(self, Self::Rps | Self::SynRatio)
    }

    pub fn is_bool(self) -> bool {
        matches!(self, Self::CgnatShared)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuleCategory {
    SqlInjection,
    Xss,
    PathTraversal,
    CommandInjection,
    Ssrf,
    Custom,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum Expr {
    Contains { field: RuleField, pattern: String },
    NumericGt { field: RuleField, threshold: f64 },
    NumericLt { field: RuleField, threshold: f64 },
    BoolIs { field: RuleField, expected: bool },
    EqStr { field: RuleField, value: String },
    And { items: Vec<Expr> },
    Or { items: Vec<Expr> },
    Not { inner: Box<Expr> },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum RuleAction {
    Block {
        reason: String,
        category: RuleCategory,
        score: u32,
    },
    Score {
        points: u32,
        category: RuleCategory,
        tag: String,
    },
    Allow,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuleDef {
    pub id: String,
    pub priority: i32,
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    pub condition: Expr,
    pub action: RuleAction,
}

fn default_enabled() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PolicySpec {
    pub version: u64,
    pub name: String,
    pub block_score_threshold: u32,
    pub rules: Vec<RuleDef>,
}
