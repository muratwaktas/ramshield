//! Enforcement command vocabulary — single source of truth.
//! Wire format: field names/order must stay stable (IPC + WAL consumers).

use serde::{Deserialize, Serialize};
use std::net::IpAddr;

use crate::{IpNetwork, Ja4Key};

/// Provenance of an enforcement decision. Community reputation is deliberately
/// not representable here: RamShield decisions must originate from local
/// telemetry, trusted RamShield fleet evidence, or an explicit operator.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum EvidenceSource {
    #[default]
    LocalSignals,
    FleetSignals,
    Operator,
}

use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EnforceCommand {
    pub decision_id: Uuid,
    pub policy_version: u64,
    pub source: String,
    pub actor: String,
    pub timestamp_utc: i64,
    pub ttl_seconds: u64,
    pub reason: String,
    pub ip: IpAddr,
    #[serde(default)]
    pub cidr: Option<IpNetwork>,
    #[serde(default)]
    pub ja4: Option<Ja4Key>,
    pub action: EnforceAction,
    /// First-party provenance. External/community reputation is intentionally
    /// excluded from the enforcement vocabulary.
    #[serde(default)]
    pub evidence_source: EvidenceSource,
}

impl EnforceCommand {
    /// Construct a JA4 TLS/QUIC fingerprint enforcement command.
    pub fn for_ja4(
        ja4: Ja4Key,
        action: EnforceAction,
        ttl_seconds: u64,
        reason: impl Into<String>,
        source: impl Into<String>,
        actor: impl Into<String>,
    ) -> Self {
        Self {
            decision_id: Uuid::new_v4(),
            policy_version: 1,
            source: source.into(),
            actor: actor.into(),
            timestamp_utc: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as i64)
                .unwrap_or(0),
            ttl_seconds,
            reason: reason.into(),
            ip: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            cidr: None,
            ja4: Some(ja4),
            action,
            evidence_source: EvidenceSource::LocalSignals,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum EnforceAction {
    Block,
    Unblock,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EnforceResult {
    pub decision_id: Uuid,
    pub committed: bool,
    pub applied: bool,
    pub wal_lsn: Option<u64>,
    pub xdp_applied: bool,
    pub error: Option<String>,
}

#[derive(Debug, thiserror::Error)]
pub enum EnforcementError {
    #[error("WAL error: {0}")]
    Wal(String),
    #[error("Storage error: {0}")]
    Storage(String),
    #[error("XDP error: {0}")]
    Xdp(String),
    #[error("Duplicate decision_id: {0}")]
    Duplicate(Uuid),
    #[error("Invalid command: {0}")]
    InvalidCommand(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforcement_provenance_excludes_external_reputation() {
        let local = EvidenceSource::LocalSignals;
        let fleet = EvidenceSource::FleetSignals;
        let operator = EvidenceSource::Operator;
        assert_ne!(local, fleet);
        assert_ne!(local, operator);
        assert_ne!(fleet, operator);
        let encoded = serde_json::to_string(&fleet).unwrap();
        assert_eq!(encoded, "\"FleetSignals\"");
    }

    #[test]
    fn cidr_target_preserves_normalized_network() {
        let cidr = IpNetwork::new("192.0.2.17".parse().unwrap(), 24).unwrap();
        assert_eq!(cidr.addr.to_string(), "192.0.2.0");
    }
}
