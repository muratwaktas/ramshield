use super::*;

/// Incremental traffic counters — updated on batch flush, read by forecasting
/// without scanning the full store (Kafka-style consumer lag / Prometheus counters).
#[derive(Debug)]
pub struct TrafficCounters {
    pub events_last_second: AtomicU64,
    pub unique_ips_window: AtomicU64,
    pub promoted_ips: AtomicU64,
    /// Subnet event counts from the latest flush window (for entropy at scale).
    /// Lock-free atomic array for concurrent reads/writes from detection and forecasting.
    pub subnet_window: [AtomicU64; 256],
    /// High-threat IPs from latest flush (bounded sample for preemptive block).
    /// Lock-free unbounded MPMC queue.
    pub threat_sample: SegQueue<(IpAddr, f32)>,
    /// RAM limit in MB from config.
    pub ram_limit_mb: AtomicUsize,
    /// Byte-precise usage tracking (crate port — complements ram_bytes estimate).
    pub used_bytes: AtomicU64,
    /// Process uptime in seconds.
    pub uptime_secs: AtomicU64,
    /// Predictive yellow-alert threshold tightening factor in milli-units (1000 = 1.0x normal).
    pub pre_arm_factor_milli: std::sync::atomic::AtomicU32,
    /// Monotonic/epoch deadline (ns) after which predictive pre-arm expires.
    pub pre_arm_until_ns: AtomicU64,
    /// Originating node ID that triggered current pre-arm state (0 = local/none).
    pub pre_arm_source_node: std::sync::atomic::AtomicU32,
    /// Local mesh node identity used when emitting predictive pre-arms.
    pub local_node_id: std::sync::atomic::AtomicU32,
    /// Whether predictive yellow-alert pre-arming is enabled.
    pub pre_arm_enabled: std::sync::atomic::AtomicBool,
    /// Bayesian attack-risk threshold in milli-units (e.g. 450 = 0.45).
    pub pre_arm_threshold_milli: std::sync::atomic::AtomicU32,
    /// Configured threshold tighten factor in milli-units (e.g. 550 = 0.55).
    pub pre_arm_tighten_milli: std::sync::atomic::AtomicU32,
}

impl TrafficCounters {
    pub fn new() -> Self {
        Self {
            events_last_second: AtomicU64::new(0),
            unique_ips_window: AtomicU64::new(0),
            promoted_ips: AtomicU64::new(0),
            subnet_window: std::array::from_fn(|_| AtomicU64::new(0)),
            threat_sample: SegQueue::new(),
            ram_limit_mb: AtomicUsize::new(0),
            used_bytes: AtomicU64::new(0),
            uptime_secs: AtomicU64::new(0),
            pre_arm_factor_milli: std::sync::atomic::AtomicU32::new(1000),
            pre_arm_until_ns: AtomicU64::new(0),
            pre_arm_source_node: std::sync::atomic::AtomicU32::new(0),
            local_node_id: std::sync::atomic::AtomicU32::new(1),
            pre_arm_enabled: std::sync::atomic::AtomicBool::new(true),
            pre_arm_threshold_milli: std::sync::atomic::AtomicU32::new(450),
            pre_arm_tighten_milli: std::sync::atomic::AtomicU32::new(550),
        }
    }

    pub fn configure_pre_arm(
        &self,
        enabled: bool,
        node_id: u32,
        threshold: f64,
        tighten_factor: f64,
    ) {
        self.pre_arm_enabled.store(enabled, Ordering::Relaxed);
        self.local_node_id.store(node_id, Ordering::Relaxed);
        self.pre_arm_threshold_milli.store(
            (threshold.clamp(0.1, 0.99) * 1000.0).round() as u32,
            Ordering::Relaxed,
        );
        self.pre_arm_tighten_milli.store(
            (tighten_factor.clamp(0.1, 1.0) * 1000.0).round() as u32,
            Ordering::Relaxed,
        );
    }

    /// Arm predictive yellow-alert threshold tightening for `ttl_secs`.
    pub fn activate_pre_arm(&self, tighten_factor: f64, ttl_secs: u64, source_node: u32) {
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let milli = (tighten_factor.clamp(0.1, 1.0) * 1000.0).round() as u32;
        self.pre_arm_factor_milli.store(milli, Ordering::Relaxed);
        self.pre_arm_until_ns.store(
            now_ns.saturating_add(ttl_secs.max(1).saturating_mul(1_000_000_000)),
            Ordering::Relaxed,
        );
        self.pre_arm_source_node
            .store(source_node, Ordering::Relaxed);
    }

    /// Return `(active, factor, source_node)` for predictive pre-arming.
    pub fn pre_arm_state(&self) -> (bool, f64, u32) {
        let until = self.pre_arm_until_ns.load(Ordering::Relaxed);
        if until == 0 {
            return (false, 1.0, 0);
        }
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        if now_ns >= until {
            self.pre_arm_factor_milli.store(1000, Ordering::Relaxed);
            self.pre_arm_until_ns.store(0, Ordering::Relaxed);
            return (false, 1.0, 0);
        }
        let milli = self
            .pre_arm_factor_milli
            .load(Ordering::Relaxed)
            .clamp(100, 1000);
        let src = self.pre_arm_source_node.load(Ordering::Relaxed);
        (true, f64::from(milli) / 1000.0, src)
    }

    /// Effective RPS threshold adjusted by active yellow-alert pre-arming.
    pub fn effective_threshold(&self, base_rps: f64) -> f64 {
        let (active, factor, _) = self.pre_arm_state();
        if active {
            (base_rps * factor).max(1.0)
        } else {
            base_rps
        }
    }

    pub fn record_flush(&self, total_events: u64, unique_ips: u64, subnet_counts: &[u64]) {
        self.events_last_second
            .store(total_events, Ordering::Relaxed);
        self.unique_ips_window.store(unique_ips, Ordering::Relaxed);
        // Snapshot semantics: this flush's counts fully replace the previous
        // window. Only zero the slots BEYOND the incoming range — slots
        // inside the range are about to be overwritten with the new value
        // anyway. Saves ~256 atomic stores on every flush when the
        // subnet count is well under 256.
        let n = subnet_counts.len().min(256);
        for slot in &self.subnet_window[n..] {
            slot.store(0, Ordering::Relaxed);
        }
        for (i, count) in subnet_counts.iter().take(256).enumerate() {
            self.subnet_window[i].store(*count, Ordering::Relaxed);
        }
    }

    /// Push multiple threat samples into the queue.
    pub fn push_threat_samples(&self, samples: Vec<(IpAddr, f32)>) {
        for item in samples {
            // P1-9: bound the queue. The only drainer is the forecaster (may
            // be disabled/stalled); without a cap a sustained feed grows
            // ~180MB/hr. 1024 samples ≈ 8 flushes of slack — the newest
            // threat signals win, stale ones are dropped.
            if self.threat_sample.len() >= 1024 {
                break;
            }
            self.threat_sample.push(item);
        }
    }

    /// Atomically drain the threat sample queue.
    pub fn drain_threat_sample(&self) -> Vec<(IpAddr, f32)> {
        let mut sample = Vec::with_capacity(self.threat_sample.len());
        while let Some(item) = self.threat_sample.pop() {
            sample.push(item);
        }
        sample
    }
}

impl Default for TrafficCounters {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum Value {
    Counter(u64),
    /// Small payloads stored as Vec<u8>.
    /// Note: we intentionally avoid [u8; 64] because serde only auto-derives
    /// fixed arrays up to [T; 32]. Vec<u8> is serde-compatible at any size.
    Inline(Vec<u8>),
    Blob(Vec<u8>),
    IpRecord(IpRecord),
    SubnetRecord(SubnetRecord),
}

impl Value {
    pub fn from_bytes(bytes: &[u8]) -> Self {
        if bytes.len() <= INLINE_MAX {
            Value::Inline(bytes.to_vec())
        } else {
            Value::Blob(bytes.to_vec())
        }
    }

    pub fn heap_bytes(&self) -> usize {
        match self {
            Value::Inline(v) => v.len(),
            Value::Blob(v) => v.len(),
            // P1 fix: IpRecord/SubnetRecord live INSIDE the enum variant —
            // size_of::<Entry>() already accounts for them. Returning
            // size_of::<IpRecord>() here double-counted ~136 B per blocked
            // IP, starving the RAM budget to roughly half its real size.
            // Both structs are pure-value ([u32; 5], [u64; 4], fieldless
            // enums) — zero heap side-allocation, so 0 is exact.
            Value::IpRecord(_) => 0,
            Value::SubnetRecord(_) => 0,
            _ => 0,
        }
    }

    pub fn is_blocked(&self) -> bool {
        matches!(self, Value::IpRecord(rec) if rec.block_state != BlockState::Clean)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IpRecord {
    pub ip: IpAddr,
    pub request_count: u64,
    pub ewma_rps: f64,
    /// P1 CUSUM accumulator (Page 1954) — sustained sub-threshold drift.
    #[serde(default)]
    pub cusum_s: f64,
    /// Slow-EWMA baseline the CUSUM measures deviation from.
    #[serde(default)]
    pub baseline_rps: f64,
    /// Debounce latch: previous sample was over threshold.
    #[serde(default)]
    pub prev_sample_hot: bool,
    /// Flush samples observed (saturating) — gates CUSUM warm-up. u8 is plenty:
    /// 6 samples to arm, saturates long before overflow matters.
    #[serde(default)]
    pub sample_count: u8,
    /// Consecutive samples breaching the opt-in relative detector.
    /// Persisted with the record so detector state does not live in a side map.
    #[serde(default)]
    pub relative_breach_streak: u8,
    /// Sliding-window count of distinct over-threshold batch samples.
    /// Resets on window expiry or block. ponytail: u8 caps at 255.
    #[serde(default)]
    pub pulse_samples_in_window: u8,
    /// Earliest pulse-sample timestamp in the current sliding window (ns).
    /// 0 = window not yet opened. Resets on expiry or block.
    #[serde(default)]
    pub pulse_window_start_ns: u64,
    pub first_seen_ns: u64,
    pub last_seen_ns: u64,
    pub bytes_in: u64,
    pub status_dist: [u32; 5],
    pub proto_fingerprint: u32,
    pub threat_score: f32,
    pub block_state: BlockState,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum BlockState {
    Clean,
    Suspicious,
    Blocked { reason: BlockReason, since_ns: u64 },
}

/// Subnet aggregate. `network` carries family-complete CIDR metadata
/// (v4 /24, v6 /64) — the single source for display (Task 1: replaces the
/// old v4-shaped `prefix: [u8;3]` that rendered v6 as garbage).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SubnetRecord {
    pub network: IpNetwork,
    pub total_rps: u64,
    /// Distinct-source signal for the current window (v4 only): 256-bit map of
    /// seen host octets, 32 B flat. The real swarm signal — one abuser at 500
    /// events is a single offender; 40 distinct IPs × 12 events is an attack.
    /// v6 /64s are too large to bitmap; the batch gate reads exact
    /// `subnet_index` cardinality for them instead (IPv6 plan D1), so
    /// `unique_ips()` returning 0 only means "not the v4 fast path".
    pub host_bitmap: [u64; 4],
    pub last_updated_ns: u64,
}

impl SubnetRecord {
    #[inline]
    pub fn unique_ips(&self) -> u64 {
        self.host_bitmap.iter().map(|w| w.count_ones() as u64).sum()
    }

    #[inline]
    pub(crate) fn mark_host_v4(&mut self, ip: std::net::IpAddr) {
        if let std::net::IpAddr::V4(v4) = ip {
            let o = v4.octets()[3] as usize;
            self.host_bitmap[o / 64] |= 1 << (o % 64);
        }
    }
}

#[derive(Debug, Clone)]
pub struct Entry {
    pub value: Value,
    pub expires_at: Option<Instant>,
}

impl Entry {
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|e| Instant::now() > e)
    }
}
