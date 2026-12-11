use crate::*;

#[cfg(feature = "mesh")]
#[derive(Clone, Debug)]
pub(crate) enum PendingMeshMutation {
    Block {
        ip: IpAddr,
        node_id: u32,
        incarnation: Uuid,
        counter: u64,
        created_at_ms: u64,
        expires_at_ms: Option<u64>,
        tier: u8,
    },
    Unblock {
        ip: IpAddr,
        node_id: u32,
        incarnation: Uuid,
        counter: u64,
    },
}

#[cfg(feature = "mesh")]
impl PendingMeshMutation {
    pub(crate) fn to_wal_entry(&self, ts_ns: u64) -> WalEntry {
        match self {
            Self::Block {
                ip,
                node_id,
                incarnation,
                counter,
                created_at_ms,
                expires_at_ms,
                tier,
            } => WalEntry::MeshMutation {
                schema_version: 1,
                origin_node_id: *node_id,
                origin_incarnation: incarnation.to_string(),
                origin_counter: *counter,
                ip: ip.to_string(),
                action: ramshield_storage::wal::MeshMutationAction::Block,
                created_at_ms: *created_at_ms,
                expires_at_ms: *expires_at_ms,
                tier: *tier,
                signature: None,
                ts_ns,
            },
            Self::Unblock {
                ip,
                node_id,
                incarnation,
                counter,
            } => WalEntry::MeshMutation {
                schema_version: 1,
                origin_node_id: *node_id,
                origin_incarnation: incarnation.to_string(),
                origin_counter: *counter,
                ip: ip.to_string(),
                action: ramshield_storage::wal::MeshMutationAction::Unblock,
                created_at_ms: ts_ns / 1_000_000,
                expires_at_ms: None,
                tier: 0,
                signature: None,
                ts_ns,
            },
        }
    }
}

#[cfg(not(feature = "mesh"))]
pub(crate) enum PendingMeshMutation {}

impl EnforcementService {
    pub(crate) fn remember_result(&mut self, result: &EnforceResult) {
        if self
            .processed_results
            .insert(result.decision_id, result.clone())
            .is_none()
        {
            self.processed_order.push_back(result.decision_id);
            while self.processed_order.len() > 65_536 {
                if let Some(old) = self.processed_order.pop_front() {
                    self.processed_results.remove(&old);
                }
            }
        }
    }

    fn append_standard_wal(
        &mut self,
        cmd: &EnforceCommand,
        now_ns: u64,
    ) -> Result<Option<u64>, EnforcementError> {
        let Some(ref wal) = self.wal else {
            return Ok(None);
        };
        let entry = match cmd.action {
            EnforceAction::Block => match (cmd.ja4, cmd.cidr) {
                (Some(ja4), _) => WalEntry::BlockJa4 {
                    ja4: ja4.0,
                    reason: cmd.reason.clone(),
                    ttl_secs: (cmd.ttl_seconds > 0).then_some(cmd.ttl_seconds),
                    ts_ns: now_ns,
                },
                (None, Some(cidr)) => WalEntry::BlockCidr {
                    cidr,
                    reason: cmd.reason.clone(),
                    ttl_secs: (cmd.ttl_seconds > 0).then_some(cmd.ttl_seconds),
                    ts_ns: now_ns,
                },
                (None, None) => WalEntry::BlockIp {
                    ip: cmd.ip.to_string(),
                    reason: cmd.reason.clone(),
                    ttl_secs: (cmd.ttl_seconds > 0).then_some(cmd.ttl_seconds),
                    ts_ns: now_ns,
                },
            },
            EnforceAction::Unblock => match (cmd.ja4, cmd.cidr) {
                (Some(ja4), _) => WalEntry::UnblockJa4 {
                    ja4: ja4.0,
                    ts_ns: now_ns,
                },
                (None, Some(cidr)) => WalEntry::UnblockCidr {
                    cidr,
                    ts_ns: now_ns,
                },
                (None, None) => WalEntry::UnblockIp {
                    ip: cmd.ip.to_string(),
                    ts_ns: now_ns,
                },
            },
        };
        let lsn = wal
            .append(&entry)
            .map_err(|e| EnforcementError::Wal(e.to_string()))?;
        self.last_wal_lsn = Some(lsn);
        Ok(Some(lsn))
    }

    fn commit_block_state(
        &mut self,
        cmd: &EnforceCommand,
        now_ns: u64,
    ) -> Result<(), EnforcementError> {
        let reason = reason_to_block_reason(&cmd.reason);

        // Domain split: JA4, CIDR, and IP detention domains are independent.
        if let Some(ja4) = cmd.ja4 {
            self.store.active_ja4.insert(ja4, cmd.reason.clone());
            if cmd.ttl_seconds > 0 {
                let at = Instant::now()
                    .checked_add(Duration::from_secs(cmd.ttl_seconds))
                    .unwrap_or_else(|| {
                        Instant::now() + Duration::from_secs(MAX_EXPIRY_FALLBACK_SECS)
                    });
                self.ja4_expirations.insert(ja4, at);
            } else {
                self.ja4_expirations.remove(&ja4);
            }
        } else if let Some(network) = cmd.cidr {
            self.store.active_cidrs.insert(network, ());

            if cmd.ttl_seconds > 0 {
                let at = Instant::now()
                    .checked_add(Duration::from_secs(cmd.ttl_seconds))
                    .unwrap_or_else(|| {
                        Instant::now() + Duration::from_secs(MAX_EXPIRY_FALLBACK_SECS)
                    });
                let now_unix_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                self.cidr_expirations.insert(network, at);
                if let Some(shared) = &self.checkpoint_shared {
                    shared.set_cidr_expiration(network, unix_ns_from_instant(at, now_unix_ns));
                }
            } else {
                self.cidr_expirations.remove(&network);
                if let Some(shared) = &self.checkpoint_shared {
                    shared.remove_cidr_expiration(&network);
                }
            }
        } else {
            let rec = self
                .store
                .get(&cmd.ip)
                .and_then(|v| match v {
                    Value::IpRecord(r) => Some(r),
                    _ => None,
                })
                .unwrap_or(IpRecord {
                    ip: cmd.ip,
                    request_count: 0,
                    ewma_rps: 0.0,
                    cusum_s: 0.0,
                    baseline_rps: 0.0,
                    prev_sample_hot: false,
                    sample_count: 0,
                    relative_breach_streak: 0,
                    pulse_samples_in_window: 0,
                    pulse_window_start_ns: 0,
                    first_seen_ns: now_ns,
                    last_seen_ns: now_ns,
                    bytes_in: 0,
                    status_dist: [0; 5],
                    proto_fingerprint: 0,
                    threat_score: 0.0,
                    block_state: BlockState::Clean,
                });
            let mut updated = rec;
            updated.block_state = BlockState::Blocked {
                reason,
                since_ns: now_ns,
            };

            self.store
                .insert(
                    cmd.ip,
                    Value::IpRecord(updated),
                    None,
                    self.store.traffic.ram_limit_mb.load(Ordering::Relaxed) * 1024 * 1024,
                )
                .map_err(|e| EnforcementError::Storage(e.to_string()))?;

            self.blocked_ips.insert(cmd.ip);
            self.drops_by_blocked.remove(&cmd.ip);
            if cmd.ttl_seconds > 0 {
                let at = Instant::now()
                    .checked_add(Duration::from_secs(cmd.ttl_seconds))
                    .unwrap_or_else(|| {
                        Instant::now() + Duration::from_secs(MAX_EXPIRY_FALLBACK_SECS)
                    });
                let now_unix_ns = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .map(|d| d.as_nanos() as u64)
                    .unwrap_or(0);
                self.schedule_expiration(cmd.ip, at);
                if let Some(shared) = &self.checkpoint_shared {
                    shared.set_ip_expiration(cmd.ip, unix_ns_from_instant(at, now_unix_ns));
                }
            } else {
                self.detach_expiration(cmd.ip);
                if let Some(shared) = &self.checkpoint_shared {
                    shared.remove_ip_expiration(&cmd.ip);
                }
            }
        }
        Ok(())
    }

    async fn apply_block_projection(
        &mut self,
        cmd: &EnforceCommand,
        #[cfg(feature = "mesh")] prepared_mesh_block: Option<
            ramshield_mesh::aworset::ClusterBlockDelta,
        >,
    ) -> bool {
        let is_cidr = cmd.cidr.is_some();
        let xdp_applied = match (cmd.ja4, cmd.cidr) {
            (Some(ja4), _) => self
                .xdp
                .apply_ja4_block(ja4, cmd.decision_id, cmd.ttl_seconds),
            (None, Some(network)) => {
                self.xdp
                    .apply_cidr_block(network, cmd.decision_id, cmd.ttl_seconds)
            }
            (None, None) => self
                .xdp
                .apply_block(cmd.ip, cmd.decision_id, cmd.ttl_seconds),
        }
        .map(|()| true)
        .unwrap_or_else(|e| {
            self.metrics.mark_xdp_projection_stale();
            self.metrics.inc_xdp_apply_failures();
            if is_cidr {
                error!(
                    ip=%cmd.ip, cidr=?cmd.cidr,
                    "XDP subnet block did NOT reach the kernel (CIDR LPM trie full?): {} \
                     — wire mitigation is OFF for this prefix while the engine reports it blocked",
                    e
                );
            } else {
                warn!(ip=%cmd.ip, "XDP block failed: {}", e);
            }
            false
        });
        self.metrics.inc_blocks();
        #[cfg(feature = "mesh")]
        if cmd.ja4.is_none() && cmd.cidr.is_none() && cmd.source != "mesh" {
            self.mesh_operator_suppressions.remove(&cmd.ip);
            if let Some(mesh) = &self.mesh_blocklist {
                let delta = prepared_mesh_block.unwrap_or_else(|| {
                    mesh.record_ban(cmd.ip, cmd.ttl_seconds.saturating_mul(1000), 2)
                });
                self.metrics.inc_mesh_record_ban();
                if let Some(handle) = &self.mesh_handle {
                    let report = handle
                        .broadcast(ramshield_mesh::MeshMessage::Block(delta))
                        .await;
                    for peer in report.peers.iter().filter(|peer| {
                        peer.outcome != ramshield_mesh::transport::PeerSendOutcome::Written
                    }) {
                        warn!(
                            peer = %peer.peer,
                            outcome = ?peer.outcome,
                            "mesh block was committed locally but broadcast was not delivered"
                        );
                    }
                    if report.task_failures > 0 {
                        warn!(
                            task_failures = report.task_failures,
                            "mesh block broadcast tasks failed before reporting outcomes"
                        );
                    }
                }
            }
        }
        xdp_applied
    }

    /// Execute one command. Order: WAL append → storage mutation → local/XDP
    /// indexes. A failed storage mutation must not leave a phantom block; a
    /// failed WAL append aborts before any state change (durable-first).
    pub async fn enforce(
        &mut self,
        cmd: EnforceCommand,
    ) -> Result<EnforceResult, EnforcementError> {
        self.enforce_inner(cmd, None).await
    }

    #[cfg(feature = "mesh")]
    pub(crate) async fn enforce_mesh_mutation(
        &mut self,
        cmd: EnforceCommand,
        mutation: PendingMeshMutation,
    ) -> Result<EnforceResult, EnforcementError> {
        self.enforce_inner(cmd, Some(mutation)).await
    }

    pub(super) async fn enforce_inner(
        &mut self,
        cmd: EnforceCommand,
        incoming_mesh_mutation: Option<PendingMeshMutation>,
    ) -> Result<EnforceResult, EnforcementError> {
        #[cfg(not(feature = "mesh"))]
        let _ = &incoming_mesh_mutation;
        if let Some(cached) = self.processed_results.get(&cmd.decision_id) {
            trace!(decision_id = %cmd.decision_id, "duplicate decision — returning cached original result");
            return Ok(cached.clone());
        }
        if cmd.ip.is_unspecified() {
            trace!(
                ip = %cmd.ip,
                reason = %cmd.reason,
                "enforce rejected: unspecified IP"
            );
            return Err(EnforcementError::InvalidCommand(
                "unspecified IP is not blockable".into(),
            ));
        }

        let _ckpt_arc = self.checkpoint_shared.clone();
        let _ckpt_guard = _ckpt_arc
            .as_ref()
            .map(|s| s.barrier.lock().unwrap_or_else(|e| e.into_inner()));

        #[cfg(feature = "mesh")]
        let prepared_mesh_block = if matches!(&cmd.action, EnforceAction::Block)
            && cmd.ja4.is_none()
            && cmd.cidr.is_none()
            && cmd.source != "mesh"
        {
            self.mesh_blocklist
                .as_ref()
                .map(|mesh| mesh.prepare_ban(cmd.ip, cmd.ttl_seconds.saturating_mul(1000), 2))
        } else {
            None
        };
        #[cfg(feature = "mesh")]
        let prepared_mesh_unblocks = if matches!(&cmd.action, EnforceAction::Unblock)
            && cmd.ja4.is_none()
            && cmd.cidr.is_none()
            && cmd.source != "mesh"
        {
            self.mesh_blocklist
                .as_ref()
                .map(|mesh| mesh.prepare_unban(cmd.ip))
                .unwrap_or_default()
        } else {
            Vec::new()
        };

        let now_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);

        #[cfg(feature = "mesh")]
        let mesh_wal_entries: Vec<WalEntry> = if let Some(mutation) =
            incoming_mesh_mutation.as_ref()
        {
            vec![mutation.to_wal_entry(now_ns)]
        } else if cmd.source != "mesh" && cmd.ja4.is_none() && cmd.cidr.is_none() {
            if let Some(delta) = prepared_mesh_block.as_ref() {
                vec![WalEntry::MeshMutation {
                    schema_version: 1,
                    origin_node_id: delta.dot.node_id,
                    origin_incarnation: delta.dot.incarnation.to_string(),
                    origin_counter: delta.dot.counter,
                    ip: delta.ip.to_string(),
                    action: ramshield_storage::wal::MeshMutationAction::Block,
                    created_at_ms: delta.created_at_ms,
                    expires_at_ms: (delta.expires_at_ms != u64::MAX).then_some(delta.expires_at_ms),
                    tier: delta.tier,
                    signature: None,
                    ts_ns: now_ns,
                }]
            } else if !prepared_mesh_unblocks.is_empty() {
                prepared_mesh_unblocks
                    .iter()
                    .map(|delta| WalEntry::MeshMutation {
                        schema_version: 1,
                        origin_node_id: delta.dot.node_id,
                        origin_incarnation: delta.dot.incarnation.to_string(),
                        origin_counter: delta.dot.counter,
                        ip: delta.ip.to_string(),
                        action: ramshield_storage::wal::MeshMutationAction::Unblock,
                        created_at_ms: now_ns / 1_000_000,
                        expires_at_ms: None,
                        tier: 0,
                        signature: None,
                        ts_ns: now_ns,
                    })
                    .collect()
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };
        #[cfg(not(feature = "mesh"))]
        let mesh_wal_entries: Vec<WalEntry> = Vec::new();

        // Step 1: commit intent to WAL (durable) — before any state change.
        let wal_lsn = if !mesh_wal_entries.is_empty() {
            if let Some(ref wal) = self.wal {
                let mut last_lsn = None;
                for entry in &mesh_wal_entries {
                    let lsn = wal
                        .append(entry)
                        .map_err(|e| EnforcementError::Wal(e.to_string()))?;
                    last_lsn = Some(lsn);
                }
                wal.sync()
                    .map_err(|e| EnforcementError::Wal(e.to_string()))?;
                let Some(lsn) = last_lsn else {
                    return Err(EnforcementError::Wal("mesh WAL batch missing LSN".into()));
                };
                self.last_wal_lsn = Some(lsn);
                Some(lsn)
            } else {
                None
            }
        } else if cmd.source == "mesh" {
            None
        } else {
            self.append_standard_wal(&cmd, now_ns)?
        };

        // Once the event is durable, publish the exact same operation into
        // the CRDT before touching projections.
        #[cfg(feature = "mesh")]
        if let Some(mesh) = &self.mesh_blocklist {
            if let Some(mutation) = incoming_mesh_mutation.as_ref() {
                match mutation {
                    PendingMeshMutation::Block {
                        ip,
                        node_id,
                        incarnation,
                        counter,
                        created_at_ms,
                        expires_at_ms,
                        tier,
                    } => {
                        mesh.merge_delta(&ramshield_mesh::aworset::ClusterBlockDelta {
                            ip: *ip,
                            dot: ramshield_mesh::aworset::ClusterDot {
                                node_id: *node_id,
                                incarnation: *incarnation,
                                counter: *counter,
                            },
                            created_at_ms: *created_at_ms,
                            expires_at_ms: expires_at_ms.unwrap_or(u64::MAX),
                            tier: *tier,
                        });
                    }
                    PendingMeshMutation::Unblock {
                        ip,
                        node_id,
                        incarnation,
                        counter,
                    } => {
                        mesh.merge_unblock_delta(&ramshield_mesh::aworset::ClusterUnblockDelta {
                            ip: *ip,
                            dot: ramshield_mesh::aworset::ClusterDot {
                                node_id: *node_id,
                                incarnation: *incarnation,
                                counter: *counter,
                            },
                        });
                    }
                }
            }
            if let Some(delta) = prepared_mesh_block.as_ref() {
                mesh.merge_delta(delta);
            }
            for delta in &prepared_mesh_unblocks {
                mesh.merge_unblock_delta(delta);
            }
        }

        #[cfg(feature = "mesh")]
        if !mesh_wal_entries.is_empty() {
            self.mesh_projection_pending.insert(cmd.ip);
        }

        // Step 2: storage mutation.
        match cmd.action {
            EnforceAction::Block => {
                self.commit_block_state(&cmd, now_ns)?;
                #[cfg(feature = "mesh")]
                if prepared_mesh_block.is_some() {
                    self.mesh_applied_ips.insert(cmd.ip);
                }
                #[cfg(feature = "mesh")]
                if !mesh_wal_entries.is_empty() {
                    self.mesh_projection_pending.remove(&cmd.ip);
                }
                drop(_ckpt_guard);
                // Step 3: dataplane (barrier released — XDP stays outside).
                let xdp_applied = self
                    .apply_block_projection(
                        &cmd,
                        #[cfg(feature = "mesh")]
                        prepared_mesh_block,
                    )
                    .await;
                let result = EnforceResult {
                    decision_id: cmd.decision_id,
                    committed: true,
                    applied: true,
                    wal_lsn,
                    xdp_applied,
                    error: None,
                };
                self.remember_result(&result);
                trace!(
                    ip = %cmd.ip,
                    action = "block",
                    reason = %cmd.reason,
                    ttl_seconds = cmd.ttl_seconds,
                    wal_lsn = ?wal_lsn,
                    xdp_applied,
                    decision_id = %cmd.decision_id,
                    "enforce applied: block committed"
                );
                Ok(result)
            }
            EnforceAction::Unblock => {
                #[cfg(feature = "mesh")]
                let mut pending_unban_deltas = Vec::new();
                if let Some(ja4) = cmd.ja4 {
                    self.ja4_expirations.remove(&ja4);
                    self.store.active_ja4.remove(&ja4);
                } else if let Some(network) = cmd.cidr {
                    self.cidr_expirations.remove(&network);
                    if let Some(shared) = &self.checkpoint_shared {
                        shared.remove_cidr_expiration(&network);
                    }
                    self.store.active_cidrs.remove(&network);
                } else {
                    if let Some(Value::IpRecord(mut rec)) = self.store.get(&cmd.ip) {
                        rec.block_state = BlockState::Clean;
                        self.store
                            .insert(
                                cmd.ip,
                                Value::IpRecord(rec),
                                None,
                                self.store.traffic.ram_limit_mb.load(Ordering::Relaxed)
                                    * 1024
                                    * 1024,
                            )
                            .map_err(|e| EnforcementError::Storage(e.to_string()))?;
                    }
                    self.blocked_ips.remove(&cmd.ip);
                    self.drops_by_blocked.remove(&cmd.ip);
                    #[cfg(feature = "mesh")]
                    {
                        if self.mesh_blocklist.is_some() {
                            if cmd.source != "mesh" {
                                pending_unban_deltas = prepared_mesh_unblocks.clone();
                            }
                            self.metrics.inc_mesh_record_unban();
                        }
                        if cmd.source != "mesh" {
                            self.mesh_operator_suppressions.insert(cmd.ip);
                        }
                        self.mesh_applied_ips.remove(&cmd.ip);
                    }
                    self.detach_expiration(cmd.ip);
                    if let Some(shared) = &self.checkpoint_shared {
                        shared.remove_ip_expiration(&cmd.ip);
                    }
                }
                #[cfg(feature = "mesh")]
                if !mesh_wal_entries.is_empty() {
                    self.mesh_projection_pending.remove(&cmd.ip);
                }
                drop(_ckpt_guard);
                #[cfg(feature = "mesh")]
                if !pending_unban_deltas.is_empty()
                    && let Some(handle) = &self.mesh_handle
                {
                    for delta in pending_unban_deltas {
                        let report = handle
                            .broadcast(ramshield_mesh::MeshMessage::Unblock(delta))
                            .await;
                        for peer in report.peers.iter().filter(|peer| {
                            peer.outcome != ramshield_mesh::transport::PeerSendOutcome::Written
                        }) {
                            warn!(
                                peer = %peer.peer,
                                outcome = ?peer.outcome,
                                "mesh unblock was committed locally but broadcast was not delivered"
                            );
                        }
                        if report.task_failures > 0 {
                            warn!(
                                task_failures = report.task_failures,
                                "mesh unblock broadcast tasks failed before reporting outcomes"
                            );
                        }
                    }
                }
                let xdp_applied = match (cmd.ja4, cmd.cidr) {
                    (Some(ja4), _) => self.xdp.apply_ja4_unblock(ja4, cmd.decision_id),
                    (None, Some(network)) => self.xdp.apply_cidr_unblock(network, cmd.decision_id),
                    (None, None) => self.xdp.apply_unblock(cmd.ip, cmd.decision_id),
                }
                .map(|()| true)
                .unwrap_or_else(|e| {
                    self.metrics.mark_xdp_projection_stale();
                    warn!(ip=%cmd.ip, cidr=?cmd.cidr, "XDP unblock failed: {}", e);
                    false
                });
                let result = EnforceResult {
                    decision_id: cmd.decision_id,
                    committed: true,
                    applied: true,
                    wal_lsn,
                    xdp_applied,
                    error: None,
                };
                self.remember_result(&result);
                trace!(
                    ip = %cmd.ip,
                    action = "unblock",
                    reason = %cmd.reason,
                    wal_lsn = ?wal_lsn,
                    xdp_applied,
                    decision_id = %cmd.decision_id,
                    "enforce applied: unblock committed"
                );
                Ok(result)
            }
        }
    }
}
