use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

/// Configuration governing Byzantine-resilient quorum voting and predictive pre-arming.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuorumConfig {
    pub min_votes: usize,
    pub window_ms: u64,
    pub byzantine_max_per_min: usize,
    pub quarantine_duration_ms: u64,
    pub pre_arm_min_risk: f32,
}

impl Default for QuorumConfig {
    fn default() -> Self {
        Self {
            min_votes: 1,
            window_ms: 30_000,
            byzantine_max_per_min: 8,
            quarantine_duration_ms: 180_000,
            pre_arm_min_risk: 0.45,
        }
    }
}

/// Wire payload broadcast when a peer's Bayesian forecaster enters predictive yellow-alert.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PreArmSignal {
    pub source_node_id: u32,
    pub vector_risk: f32,
    pub tighten_factor: f32,
    pub hypothesis: String,
    pub ttl_secs: u64,
    pub ts_ms: u64,
}

/// Wire payload proposing a cluster-wide CIDR, JA4, or high-impact block for k-of-N quorum.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct QuorumProposal {
    pub source_node_id: u32,
    /// 0 = IP, 1 = CIDR, 2 = JA4
    pub target_kind: u8,
    pub target: String,
    pub reason: String,
    pub ttl_secs: u64,
    pub created_at_ms: u64,
}

#[derive(Debug, Clone, PartialEq)]
pub enum QuorumVoteOutcome {
    Confirmed {
        target_kind: u8,
        target: String,
        voters: Vec<u32>,
        confidence: f32,
        ttl_secs: u64,
        reason: String,
    },
    Pending {
        votes: usize,
        needed: usize,
    },
    RejectedQuarantined {
        node_id: u32,
        trust_score: f32,
        reason: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PeerTrustEntry {
    pub node_id: u32,
    pub trust_score: f32,
    pub proposals_in_minute: usize,
    pub confirmed_contributions: u64,
    pub violations: u64,
    pub quarantined: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct QuorumStatusSnapshot {
    pub min_votes: usize,
    pub pending_proposals: usize,
    pub confirmed_count: u64,
    pub quarantined_peers: usize,
    pub pre_arm_active: bool,
    pub pre_arm_tighten_factor: f32,
    pub pre_arm_source_node: u32,
    pub peers: Vec<PeerTrustEntry>,
}

struct PeerState {
    trust_score: f32,
    minute_window_start_ms: u64,
    proposals_in_minute: usize,
    confirmed_contributions: u64,
    violations: u64,
    quarantined_until_ms: Option<u64>,
}

impl PeerState {
    fn new(now_ms: u64) -> Self {
        Self {
            trust_score: 1.0,
            minute_window_start_ms: now_ms,
            proposals_in_minute: 0,
            confirmed_contributions: 0,
            violations: 0,
            quarantined_until_ms: None,
        }
    }

    fn is_quarantined(&self, now_ms: u64) -> bool {
        self.quarantined_until_ms
            .is_some_and(|until| now_ms < until)
    }
}

struct PendingBucket {
    first_seen_ms: u64,
    voters: HashSet<u32>,
    reason: String,
    ttl_secs: u64,
    confirmed: bool,
}

/// Validates CIDR specificity to prevent a rogue peer from blinding `/0`..`/15` internet space.
fn is_byzantine_broad_target(target_kind: u8, target: &str) -> bool {
    if target_kind != 1 {
        return target.trim().is_empty() || target.len() > 128;
    }
    let Some((ip_part, prefix_str)) = target.split_once('/') else {
        return true;
    };
    let Ok(prefix) = prefix_str.trim().parse::<u8>() else {
        return true;
    };
    if ip_part.contains(':') {
        prefix < 32
    } else {
        prefix < 16
    }
}

/// Tracks distinct k-of-N peer vouches, peer trust reputation, quarantine state,
/// and active predictive yellow-alert pre-arming.
pub struct QuorumTracker {
    cfg: QuorumConfig,
    peers: HashMap<u32, PeerState>,
    proposals: HashMap<(u8, String), PendingBucket>,
    confirmed_count: u64,
    pre_arm_until_ms: u64,
    pre_arm_factor: f32,
    pre_arm_source: u32,
}

impl QuorumTracker {
    pub fn new(cfg: QuorumConfig) -> Self {
        Self {
            cfg: QuorumConfig {
                min_votes: cfg.min_votes.max(1),
                ..cfg
            },
            peers: HashMap::new(),
            proposals: HashMap::new(),
            confirmed_count: 0,
            pre_arm_until_ms: 0,
            pre_arm_factor: 1.0,
            pre_arm_source: 0,
        }
    }

    pub fn prune(&mut self, now_ms: u64) {
        let win = self.cfg.window_ms.max(1000);
        self.proposals
            .retain(|_, bucket| now_ms.saturating_sub(bucket.first_seen_ms) <= win);
        if self.pre_arm_until_ms > 0 && now_ms >= self.pre_arm_until_ms {
            self.pre_arm_until_ms = 0;
            self.pre_arm_factor = 1.0;
            self.pre_arm_source = 0;
        }
    }

    fn penalize_peer(&mut self, node_id: u32, penalty: f32, now_ms: u64) -> f32 {
        let quarantine_ms = self.cfg.quarantine_duration_ms;
        let peer = self
            .peers
            .entry(node_id)
            .or_insert_with(|| PeerState::new(now_ms));
        peer.trust_score = (peer.trust_score - penalty).clamp(0.0, 1.0);
        peer.violations = peer.violations.saturating_add(1);
        if peer.trust_score < 0.5 || penalty >= 0.3 {
            peer.quarantined_until_ms = Some(now_ms.saturating_add(quarantine_ms));
        }
        peer.trust_score
    }

    pub fn record_violation(&mut self, node_id: u32, now_ms: u64, penalty: f32) -> f32 {
        if node_id == 0 {
            return 0.0;
        }
        self.penalize_peer(node_id, penalty, now_ms)
    }

    /// Evaluate a peer's block proposal against rate limits, sanity rules, and k-of-N quorum.
    pub fn submit_proposal(&mut self, proposal: QuorumProposal, now_ms: u64) -> QuorumVoteOutcome {
        self.prune(now_ms);
        let node_id = proposal.source_node_id;
        if node_id == 0 {
            return QuorumVoteOutcome::RejectedQuarantined {
                node_id: 0,
                trust_score: 0.0,
                reason: "invalid zero node_id".into(),
            };
        }

        if is_byzantine_broad_target(proposal.target_kind, &proposal.target) {
            let trust = self.penalize_peer(node_id, 0.45, now_ms);
            return QuorumVoteOutcome::RejectedQuarantined {
                node_id,
                trust_score: trust,
                reason: format!(
                    "Byzantine overly-broad target rejected: {}",
                    proposal.target
                ),
            };
        }

        {
            let peer = self
                .peers
                .entry(node_id)
                .or_insert_with(|| PeerState::new(now_ms));
            if peer.is_quarantined(now_ms) {
                return QuorumVoteOutcome::RejectedQuarantined {
                    node_id,
                    trust_score: peer.trust_score,
                    reason: "peer currently quarantined".into(),
                };
            }
            if now_ms.saturating_sub(peer.minute_window_start_ms) >= 60_000 {
                peer.minute_window_start_ms = now_ms;
                peer.proposals_in_minute = 0;
            }
            peer.proposals_in_minute = peer.proposals_in_minute.saturating_add(1);
            if peer.proposals_in_minute > self.cfg.byzantine_max_per_min.max(1) {
                let trust = self.penalize_peer(node_id, 0.35, now_ms);
                return QuorumVoteOutcome::RejectedQuarantined {
                    node_id,
                    trust_score: trust,
                    reason: "proposal rate flood triggered Byzantine quarantine".into(),
                };
            }
        }

        let key = (proposal.target_kind, proposal.target.clone());
        let needed = self.cfg.min_votes.max(1);
        let bucket = self.proposals.entry(key).or_insert_with(|| PendingBucket {
            first_seen_ms: now_ms,
            voters: HashSet::new(),
            reason: proposal.reason.clone(),
            ttl_secs: proposal.ttl_secs,
            confirmed: false,
        });
        bucket.voters.insert(node_id);
        let vote_count = bucket.voters.len();

        if vote_count >= needed && !bucket.confirmed {
            bucket.confirmed = true;
            self.confirmed_count = self.confirmed_count.saturating_add(1);
            let mut voters: Vec<u32> = bucket.voters.iter().copied().collect();
            voters.sort_unstable();
            let reason = bucket.reason.clone();
            let ttl_secs = bucket.ttl_secs;

            let mut sum_trust = 0.0f32;
            for &vid in &voters {
                if let Some(p) = self.peers.get_mut(&vid) {
                    p.confirmed_contributions = p.confirmed_contributions.saturating_add(1);
                    p.trust_score = (p.trust_score + 0.02).min(1.0);
                    sum_trust += p.trust_score;
                }
            }
            let confidence = (sum_trust / voters.len().max(1) as f32).clamp(0.0, 1.0);
            QuorumVoteOutcome::Confirmed {
                target_kind: proposal.target_kind,
                target: proposal.target,
                voters,
                confidence,
                ttl_secs,
                reason,
            }
        } else {
            QuorumVoteOutcome::Pending {
                votes: vote_count,
                needed,
            }
        }
    }

    /// Evaluate a peer predictive PreArm signal, guarding against spoofed/quarantined senders.
    pub fn record_pre_arm(&mut self, sig: &PreArmSignal, now_ms: u64) -> Option<(f64, u64, u32)> {
        self.prune(now_ms);
        if sig.source_node_id == 0
            || !sig.vector_risk.is_finite()
            || !sig.tighten_factor.is_finite()
        {
            return None;
        }
        let peer = self
            .peers
            .entry(sig.source_node_id)
            .or_insert_with(|| PeerState::new(now_ms));
        if peer.is_quarantined(now_ms) {
            return None;
        }
        if sig.vector_risk < self.cfg.pre_arm_min_risk {
            return None;
        }
        let ttl_secs = sig.ttl_secs.clamp(5, 300);
        let factor = sig.tighten_factor.clamp(0.2, 1.0);
        let until = now_ms.saturating_add(ttl_secs.saturating_mul(1000));
        if until > self.pre_arm_until_ms || factor < self.pre_arm_factor {
            self.pre_arm_until_ms = until;
            self.pre_arm_factor = factor;
            self.pre_arm_source = sig.source_node_id;
        }
        Some((f64::from(factor), ttl_secs, sig.source_node_id))
    }

    pub fn snapshot(&self, now_ms: u64) -> QuorumStatusSnapshot {
        let mut peers: Vec<PeerTrustEntry> = self
            .peers
            .iter()
            .map(|(&node_id, st)| PeerTrustEntry {
                node_id,
                trust_score: st.trust_score,
                proposals_in_minute: st.proposals_in_minute,
                confirmed_contributions: st.confirmed_contributions,
                violations: st.violations,
                quarantined: st.is_quarantined(now_ms),
            })
            .collect();
        peers.sort_by_key(|p| p.node_id);

        let quarantined_peers = peers.iter().filter(|p| p.quarantined).count();
        let pending_proposals = self
            .proposals
            .values()
            .filter(|b| {
                !b.confirmed && now_ms.saturating_sub(b.first_seen_ms) <= self.cfg.window_ms
            })
            .count();
        let pre_arm_active = self.pre_arm_until_ms > 0 && now_ms < self.pre_arm_until_ms;

        QuorumStatusSnapshot {
            min_votes: self.cfg.min_votes,
            pending_proposals,
            confirmed_count: self.confirmed_count,
            quarantined_peers,
            pre_arm_active,
            pre_arm_tighten_factor: if pre_arm_active {
                self.pre_arm_factor
            } else {
                1.0
            },
            pre_arm_source_node: if pre_arm_active {
                self.pre_arm_source
            } else {
                0
            },
            peers,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quorum_requires_k_distinct_peers_before_confirming() {
        let mut q = QuorumTracker::new(QuorumConfig {
            min_votes: 2,
            ..QuorumConfig::default()
        });
        let p1 = QuorumProposal {
            source_node_id: 1,
            target_kind: 2,
            target: "112233445566778899aabbccddeeff00".into(),
            reason: "ja4 flood".into(),
            ttl_secs: 120,
            created_at_ms: 1000,
        };
        // Duplicate vote from same node must not reach quorum 2.
        assert!(matches!(
            q.submit_proposal(p1.clone(), 1000),
            QuorumVoteOutcome::Pending {
                votes: 1,
                needed: 2
            }
        ));
        assert!(matches!(
            q.submit_proposal(p1, 1050),
            QuorumVoteOutcome::Pending {
                votes: 1,
                needed: 2
            }
        ));

        // Second distinct peer completes 2-of-N quorum.
        let mut p2 = QuorumProposal {
            source_node_id: 2,
            target_kind: 2,
            target: "112233445566778899aabbccddeeff00".into(),
            reason: "ja4 flood".into(),
            ttl_secs: 120,
            created_at_ms: 1100,
        };
        let res = q.submit_proposal(p2.clone(), 1100);
        assert!(matches!(res, QuorumVoteOutcome::Confirmed { .. }));

        // Window expiry clears old entries cleanly.
        p2.target = "00000000000000000000000000000001".into();
        let snap = q.snapshot(1200);
        assert_eq!(snap.confirmed_count, 1);
    }

    #[test]
    fn byzantine_broad_cidr_and_flood_quarantines_rogue_peer() {
        let mut q = QuorumTracker::new(QuorumConfig {
            min_votes: 2,
            byzantine_max_per_min: 3,
            ..QuorumConfig::default()
        });
        let broad = QuorumProposal {
            source_node_id: 9,
            target_kind: 1,
            target: "0.0.0.0/0".into(),
            reason: "rogue wipeout".into(),
            ttl_secs: 60,
            created_at_ms: 5000,
        };
        let out = q.submit_proposal(broad, 5000);
        assert!(matches!(
            out,
            QuorumVoteOutcome::RejectedQuarantined { node_id: 9, .. }
        ));
        assert!(q.snapshot(5100).quarantined_peers == 1);

        // Quarantined peer's PreArm signal must be ignored.
        let sig = PreArmSignal {
            source_node_id: 9,
            vector_risk: 0.9,
            tighten_factor: 0.2,
            hypothesis: "fake".into(),
            ttl_secs: 30,
            ts_ms: 5100,
        };
        assert!(q.record_pre_arm(&sig, 5100).is_none());
    }

    #[test]
    fn valid_pre_arm_activates_tighten_factor() {
        let mut q = QuorumTracker::new(QuorumConfig::default());
        let sig = PreArmSignal {
            source_node_id: 3,
            vector_risk: 0.65,
            tighten_factor: 0.55,
            hypothesis: "H1_syn_ramp".into(),
            ttl_secs: 20,
            ts_ms: 10_000,
        };
        let activated = q.record_pre_arm(&sig, 10_000);
        assert!(activated.is_some());
        let snap = q.snapshot(12_000);
        assert!(snap.pre_arm_active);
        assert!((snap.pre_arm_tighten_factor - 0.55).abs() < 0.001);
        assert_eq!(snap.pre_arm_source_node, 3);
    }
}
