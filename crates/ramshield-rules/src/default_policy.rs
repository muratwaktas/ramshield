use crate::ast::{Expr, PolicySpec, RuleAction, RuleCategory, RuleDef, RuleField};

/// Built-in deterministic WAF signature policy matching RamShield's L7 security gate.
pub fn default_waf_policy() -> PolicySpec {
    let contains_any = |field: RuleField, patterns: &[&str]| Expr::Or {
        items: patterns
            .iter()
            .map(|p| Expr::Contains {
                field,
                pattern: (*p).to_string(),
            })
            .collect(),
    };

    PolicySpec {
        version: 1,
        name: "ramshield-default-waf-v1".to_string(),
        block_score_threshold: 100,
        rules: vec![
            RuleDef {
                id: "waf-path-traversal".to_string(),
                priority: 100,
                enabled: true,
                condition: contains_any(RuleField::FullLower, &["../", "%2e%2e/", "%2e%2e%2f"]),
                action: RuleAction::Block {
                    reason: "waf:path-traversal".to_string(),
                    category: RuleCategory::PathTraversal,
                    score: 100,
                },
            },
            RuleDef {
                id: "waf-sqli".to_string(),
                priority: 95,
                enabled: true,
                condition: contains_any(
                    RuleField::FullLower,
                    &[
                        "union select",
                        " or 1=1",
                        "' or '",
                        "information_schema",
                        "sleep(",
                    ],
                ),
                action: RuleAction::Block {
                    reason: "waf:sqli".to_string(),
                    category: RuleCategory::SqlInjection,
                    score: 100,
                },
            },
            RuleDef {
                id: "waf-xss".to_string(),
                priority: 90,
                enabled: true,
                condition: contains_any(
                    RuleField::FullLower,
                    &["<script", "javascript:", "onerror=", "onload="],
                ),
                action: RuleAction::Block {
                    reason: "waf:xss".to_string(),
                    category: RuleCategory::Xss,
                    score: 100,
                },
            },
            RuleDef {
                id: "waf-cmd-injection".to_string(),
                priority: 85,
                enabled: true,
                condition: contains_any(
                    RuleField::FullLower,
                    &["/bin/sh", "/bin/bash", "cmd.exe", "powershell -"],
                ),
                action: RuleAction::Block {
                    reason: "waf:command-injection".to_string(),
                    category: RuleCategory::CommandInjection,
                    score: 100,
                },
            },
            RuleDef {
                id: "waf-ssrf".to_string(),
                priority: 80,
                enabled: true,
                condition: contains_any(
                    RuleField::SsrfSurface,
                    &["169.254.169.254", "127.0.0.1", "localhost", "[::1]"],
                ),
                action: RuleAction::Block {
                    reason: "waf:ssrf".to_string(),
                    category: RuleCategory::Ssrf,
                    score: 100,
                },
            },
        ],
    }
}
