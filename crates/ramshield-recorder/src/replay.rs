use std::collections::{HashMap, HashSet};

use serde::{Deserialize, Serialize};

use crate::format::{FlightEvent, FlightFrame, TargetKind};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct CandidatePolicy {
    pub name: String,
    pub ip_rps_threshold: f64,
    pub cusum_sensitivity: f64,
    pub pre_arm_tighten_factor: f64,
    pub block_ja4_on_flood: bool,
    pub ja4_burst_min_ips: usize,
    pub cgnat_strict_protection: bool,
    pub cgnat_multiplier: f64,
    pub waf_block_score: u32,
}

impl Default for CandidatePolicy {
    fn default() -> Self {
        Self {
            name: "candidate".to_string(),
            ip_rps_threshold: 500.0,
            cusum_sensitivity: 1.0,
            pre_arm_tighten_factor: 0.55,
            block_ja4_on_flood: true,
            ja4_burst_min_ips: 3,
            cgnat_strict_protection: true,
            cgnat_multiplier: 2.5,
            waf_block_score: 100,
        }
    }
}

impl CandidatePolicy {
    /// Conservative legacy baseline without JA4 clustering, pre-arm tightening, or CGNAT protection.
    pub fn legacy_baseline() -> Self {
        Self {
            name: "baseline".to_string(),
            ip_rps_threshold: 500.0,
            cusum_sensitivity: 0.75,
            pre_arm_tighten_factor: 1.0,
            block_ja4_on_flood: false,
            ja4_burst_min_ips: usize::MAX,
            cgnat_strict_protection: false,
            cgnat_multiplier: 1.0,
            waf_block_score: 150,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ReplayDiff {
    pub target: String,
    pub kind: TargetKind,
    pub baseline_blocked_at_ms: Option<u64>,
    pub candidate_blocked_at_ms: Option<u64>,
    pub delta_ms: Option<i64>,
    pub note: String,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct TimelineBucket {
    pub bucket_start_ms: u64,
    pub bucket_end_ms: u64,
    pub samples: usize,
    pub peak_rps: f64,
    pub baseline_blocks: usize,
    pub candidate_blocks: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct WhatIfReport {
    pub baseline_name: String,
    pub candidate_name: String,
    pub total_frames: usize,
    pub duration_ms: u64,
    pub baseline_blocks: usize,
    pub candidate_blocks: usize,
    pub baseline_ja4_blocks: usize,
    pub candidate_ja4_blocks: usize,
    pub baseline_cgnat_ip_bans: usize,
    pub candidate_cgnat_ip_bans: usize,
    pub prevented_cgnat_collateral: usize,
    pub new_ja4_catches: usize,
    pub baseline_first_detect_ms: Option<u64>,
    pub candidate_first_detect_ms: Option<u64>,
    pub ttd_delta_ms: Option<i64>,
    pub waf_blocks: usize,
    pub diffs: Vec<ReplayDiff>,
    pub timeline: Vec<TimelineBucket>,
}

struct SimIpState {
    ewma_rps: f64,
    cusum: f64,
}

struct SimRun {
    blocked_targets: HashMap<String, (TargetKind, u64)>,
    ja4_ips: HashMap<[u64; 2], HashSet<String>>,
    ip_state: HashMap<String, SimIpState>,
    pre_arm_factor: f64,
    first_detect_ms: Option<u64>,
    cgnat_ip_bans: usize,
    ja4_blocks: usize,
    waf_blocks: usize,
    block_events_ts: Vec<u64>,
}

impl SimRun {
    fn new() -> Self {
        Self {
            blocked_targets: HashMap::new(),
            ja4_ips: HashMap::new(),
            ip_state: HashMap::new(),
            pre_arm_factor: 1.0,
            first_detect_ms: None,
            cgnat_ip_bans: 0,
            ja4_blocks: 0,
            waf_blocks: 0,
            block_events_ts: Vec::new(),
        }
    }

    fn record_block(&mut self, target: String, kind: TargetKind, ts_ms: u64, cgnat_shared: bool) {
        if self.blocked_targets.contains_key(&target) {
            return;
        }
        self.blocked_targets.insert(target, (kind, ts_ms));
        self.block_events_ts.push(ts_ms);
        if self.first_detect_ms.is_none() {
            self.first_detect_ms = Some(ts_ms);
        }
        match kind {
            TargetKind::Ja4 => self.ja4_blocks += 1,
            TargetKind::Ip | TargetKind::Cidr if cgnat_shared => self.cgnat_ip_bans += 1,
            TargetKind::Ip | TargetKind::Cidr => {}
        }
    }
}

fn evaluate_policy(frames: &[FlightFrame], policy: &CandidatePolicy) -> SimRun {
    let mut run = SimRun::new();
    let sensitivity = policy.cusum_sensitivity.clamp(0.1, 10.0);
    let base_thr = policy.ip_rps_threshold.max(1.0);

    for frame in frames {
        match &frame.event {
            FlightEvent::PeerPreArm {
                tighten_factor,
                risk_score,
                ..
            } => {
                if *risk_score >= 0.4 && policy.pre_arm_tighten_factor < 0.999 {
                    let configured = policy.pre_arm_tighten_factor.clamp(0.1, 0.999);
                    run.pre_arm_factor = configured.min(tighten_factor.clamp(0.1, 0.999));
                }
            }
            FlightEvent::WafMatch {
                src_ip, score, ..
            } => {
                if *score >= policy.waf_block_score {
                    run.waf_blocks += 1;
                    run.record_block(src_ip.clone(), TargetKind::Ip, frame.ts_ms, false);
                }
            }
            FlightEvent::TrafficSample {
                src_ip,
                rps,
                syn_ratio,
                ja4_key,
                cgnat_shared,
                ..
            } => {
                let cgnat_mult = if *cgnat_shared && policy.cgnat_strict_protection {
                    policy.cgnat_multiplier.max(1.0)
                } else {
                    1.0
                };
                let effective_thr = base_thr * run.pre_arm_factor * cgnat_mult;

                let state = run.ip_state.entry(src_ip.clone()).or_insert(SimIpState {
                    ewma_rps: *rps,
                    cusum: 0.0,
                });
                state.ewma_rps = state.ewma_rps * 0.7 + rps * 0.3;
                let excess = (*rps - effective_thr * 0.65).max(0.0);
                let syn_boost = if *syn_ratio > 0.75 { 1.4 } else { 1.0 };
                state.cusum = (state.cusum * 0.85 + excess * sensitivity * syn_boost).max(0.0);

                let over_threshold = *rps >= effective_thr || state.cusum >= effective_thr * 2.5;
                if over_threshold {
                    if policy.block_ja4_on_flood {
                        if let Some(key) = ja4_key {
                            let cluster = run.ja4_ips.entry(*key).or_default();
                            cluster.insert(src_ip.clone());
                            if cluster.len() >= policy.ja4_burst_min_ips.max(1) {
                                let label = format!("ja4:{:016x}{:016x}", key[0], key[1]);
                                run.record_block(label, TargetKind::Ja4, frame.ts_ms, false);
                                // Once blocked at JA4 layer under strict CGNAT protection, avoid banning CGNAT IP.
                                if *cgnat_shared && policy.cgnat_strict_protection {
                                    continue;
                                }
                            }
                        }
                    }
                    run.record_block(src_ip.clone(), TargetKind::Ip, frame.ts_ms, *cgnat_shared);
                }
            }
            FlightEvent::MitigationDecision { .. } | FlightEvent::ChaosMarker { .. } => {}
        }
    }
    run
}

/// Deterministic What-If Policy Replay Simulator comparing two policies on identical flight frames.
pub struct WhatIfSimulator;

impl WhatIfSimulator {
    pub fn compare(
        frames: &[FlightFrame],
        baseline: &CandidatePolicy,
        candidate: &CandidatePolicy,
    ) -> WhatIfReport {
        let base_run = evaluate_policy(frames, baseline);
        let cand_run = evaluate_policy(frames, candidate);

        let min_ts = frames.first().map(|f| f.ts_ms).unwrap_or(0);
        let max_ts = frames.last().map(|f| f.ts_ms).unwrap_or(min_ts);
        let duration_ms = max_ts.saturating_sub(min_ts);

        let ttd_delta_ms = match (base_run.first_detect_ms, cand_run.first_detect_ms) {
            (Some(b), Some(c)) => Some(c as i64 - b as i64),
            _ => None,
        };

        let mut all_targets: HashSet<String> = HashSet::new();
        for k in base_run.blocked_targets.keys() {
            all_targets.insert(k.clone());
        }
        for k in cand_run.blocked_targets.keys() {
            all_targets.insert(k.clone());
        }

        let mut diffs = Vec::new();
        let mut sorted_targets: Vec<String> = all_targets.into_iter().collect();
        sorted_targets.sort();

        for target in sorted_targets {
            let b = base_run.blocked_targets.get(&target);
            let c = cand_run.blocked_targets.get(&target);
            let kind = c
                .map(|v| v.0)
                .or_else(|| b.map(|v| v.0))
                .unwrap_or(TargetKind::Ip);
            let b_ts = b.map(|v| v.1);
            let c_ts = c.map(|v| v.1);
            if b_ts != c_ts {
                let delta_ms = match (b_ts, c_ts) {
                    (Some(bt), Some(ct)) => Some(ct as i64 - bt as i64),
                    _ => None,
                };
                let note = match (b_ts, c_ts) {
                    (None, Some(_)) => "Newly blocked by candidate".to_string(),
                    (Some(_), None) => "Spared by candidate (e.g. CGNAT protection)".to_string(),
                    (Some(bt), Some(ct)) if ct < bt => format!("Detected {}ms earlier", bt - ct),
                    (Some(bt), Some(ct)) => format!("Detected {}ms later", ct - bt),
                    (None, None) => String::new(),
                };
                diffs.push(ReplayDiff {
                    target,
                    kind,
                    baseline_blocked_at_ms: b_ts,
                    candidate_blocked_at_ms: c_ts,
                    delta_ms,
                    note,
                });
            }
        }

        let bucket_count = 20usize;
        let span = duration_ms.max(bucket_count as u64);
        let step = (span / bucket_count as u64).max(1);
        let mut timeline = Vec::with_capacity(bucket_count);
        for idx in 0..bucket_count {
            let start = min_ts.saturating_add(idx as u64 * step);
            let end = if idx + 1 == bucket_count {
                max_ts.saturating_add(1)
            } else {
                start.saturating_add(step)
            };
            let mut samples = 0usize;
            let mut peak_rps = 0.0f64;
            for f in frames {
                if f.ts_ms >= start && f.ts_ms < end {
                    if let FlightEvent::TrafficSample { rps, .. } = &f.event {
                        samples += 1;
                        if *rps > peak_rps {
                            peak_rps = *rps;
                        }
                    }
                }
            }
            let baseline_blocks = base_run
                .block_events_ts
                .iter()
                .filter(|&&ts| ts >= start && ts < end)
                .count();
            let candidate_blocks = cand_run
                .block_events_ts
                .iter()
                .filter(|&&ts| ts >= start && ts < end)
                .count();
            timeline.push(TimelineBucket {
                bucket_start_ms: start,
                bucket_end_ms: end,
                samples,
                peak_rps,
                baseline_blocks,
                candidate_blocks,
            });
        }

        WhatIfReport {
            baseline_name: baseline.name.clone(),
            candidate_name: candidate.name.clone(),
            total_frames: frames.len(),
            duration_ms,
            baseline_blocks: base_run.blocked_targets.len(),
            candidate_blocks: cand_run.blocked_targets.len(),
            baseline_ja4_blocks: base_run.ja4_blocks,
            candidate_ja4_blocks: cand_run.ja4_blocks,
            baseline_cgnat_ip_bans: base_run.cgnat_ip_bans,
            candidate_cgnat_ip_bans: cand_run.cgnat_ip_bans,
            prevented_cgnat_collateral: base_run
                .cgnat_ip_bans
                .saturating_sub(cand_run.cgnat_ip_bans),
            new_ja4_catches: cand_run
                .ja4_blocks
                .saturating_sub(base_run.ja4_blocks),
            baseline_first_detect_ms: base_run.first_detect_ms,
            candidate_first_detect_ms: cand_run.first_detect_ms,
            ttd_delta_ms,
            waf_blocks: cand_run.waf_blocks,
            diffs,
            timeline,
        }
    }
}
