pub mod aho;
pub mod ast;
pub mod default_policy;
pub mod vm;

pub use aho::AhoAutomaton;
pub use ast::{
    Expr, MAX_AST_DEPTH, MAX_GAS_BUDGET, MAX_PATTERN_BYTES, MAX_PATTERNS, MAX_RULES, PolicySpec,
    RuleAction, RuleCategory, RuleCompileError, RuleDef, RuleField,
};
pub use default_policy::default_waf_policy;
pub use vm::{
    CompiledPolicy, EvalContext, EvalReport, PolicyHandle, VerifySummary, verify_and_compile,
};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_verifies_and_matches_signatures() {
        let handle = PolicyHandle::from_spec(&default_waf_policy()).unwrap();
        let summary = handle.summary();
        assert_eq!(summary.active_rules, 5);
        assert!(summary.compiled_patterns >= 15);
        assert!(summary.estimated_worst_case_gas <= MAX_GAS_BUDGET);

        let sqli = handle.evaluate(&EvalContext {
            target: b"/items?id=1%20union%20select%201",
            headers: b"host: example.com",
            body: b"",
            ssrf_surface: b"/items?id=1 union select 1",
            full_lower: b"/items?id=1 union select 1\nhost: example.com\n",
            rps: 10.0,
            syn_ratio: 0.1,
            ja4_hex: "",
            cgnat_shared: false,
        });
        assert!(sqli.blocked);
        assert_eq!(sqli.matched_category, Some(RuleCategory::SqlInjection));

        // Loopback Host header must not trigger SSRF when SsrfSurface excludes headers.
        let clean = handle.evaluate(&EvalContext {
            target: b"/healthz",
            headers: b"Host: 127.0.0.1:9100",
            body: b"",
            ssrf_surface: b"/healthz\n",
            full_lower: b"/healthz\nhost: 127.0.0.1:9100\n",
            rps: 5.0,
            syn_ratio: 0.0,
            ja4_hex: "",
            cgnat_shared: false,
        });
        assert!(!clean.blocked);
    }

    #[test]
    fn verifier_rejects_excessive_ast_depth_and_preserves_old_policy() {
        let handle = PolicyHandle::from_spec(&default_waf_policy()).unwrap();
        let mut expr = Expr::Contains {
            field: RuleField::Body,
            pattern: "attack".into(),
        };
        for _ in 0..=MAX_AST_DEPTH {
            expr = Expr::Not {
                inner: Box::new(expr),
            };
        }
        let bad = PolicySpec {
            version: 99,
            name: "too-deep".into(),
            block_score_threshold: 100,
            rules: vec![RuleDef {
                id: "deep".into(),
                priority: 1,
                enabled: true,
                condition: expr,
                action: RuleAction::Allow,
            }],
        };
        let bad_json = serde_json::to_string(&bad).unwrap();
        let err = handle.swap_json(&bad_json).unwrap_err();
        assert!(matches!(err, RuleCompileError::MaxDepthExceeded(_)));
        // Active policy must stay untouched at version 1.
        assert_eq!(handle.summary().version, 1);
    }

    #[test]
    fn atomic_hot_swap_and_compound_score_rule() {
        let handle = PolicyHandle::from_spec(&default_waf_policy()).unwrap();
        let custom = PolicySpec {
            version: 2,
            name: "ja4-plus-scoring".into(),
            block_score_threshold: 90,
            rules: vec![
                RuleDef {
                    id: "whitelist-health".into(),
                    priority: 200,
                    enabled: true,
                    condition: Expr::Contains {
                        field: RuleField::Target,
                        pattern: "/healthz".into(),
                    },
                    action: RuleAction::Allow,
                },
                RuleDef {
                    id: "ja4-bot-score".into(),
                    priority: 100,
                    enabled: true,
                    condition: Expr::And {
                        items: vec![
                            Expr::EqStr {
                                field: RuleField::Ja4Hex,
                                value: "deadbeef00112233".into(),
                            },
                            Expr::NumericGt {
                                field: RuleField::Rps,
                                threshold: 100.0,
                            },
                        ],
                    },
                    action: RuleAction::Score {
                        points: 60,
                        category: RuleCategory::Custom,
                        tag: "ja4-burst".into(),
                    },
                },
                RuleDef {
                    id: "syn-spike-score".into(),
                    priority: 90,
                    enabled: true,
                    condition: Expr::NumericGt {
                        field: RuleField::SynRatio,
                        threshold: 0.8,
                    },
                    action: RuleAction::Score {
                        points: 40,
                        category: RuleCategory::Custom,
                        tag: "syn-spike".into(),
                    },
                },
            ],
        };
        let json = serde_json::to_string(&custom).unwrap();
        let summary = handle.swap_json(&json).unwrap();
        assert_eq!(summary.version, 2);

        let allow = handle.evaluate(&EvalContext {
            target: b"/healthz",
            headers: b"",
            body: b"",
            ssrf_surface: b"",
            full_lower: b"",
            rps: 500.0,
            syn_ratio: 0.95,
            ja4_hex: "deadbeef00112233",
            cgnat_shared: false,
        });
        assert!(allow.allowed_explicitly);
        assert!(!allow.blocked);

        let scored = handle.evaluate(&EvalContext {
            target: b"/checkout",
            headers: b"",
            body: b"",
            ssrf_surface: b"",
            full_lower: b"",
            rps: 250.0,
            syn_ratio: 0.9,
            ja4_hex: "deadbeef00112233",
            cgnat_shared: false,
        });
        assert!(scored.blocked);
        assert_eq!(scored.total_score, 100);
        assert_eq!(scored.matched_rules.len(), 2);
    }
}
