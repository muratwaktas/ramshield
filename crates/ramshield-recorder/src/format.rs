use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Magic header for RamShield Flight Recorder capture files (`.rscap`).
pub const RSCAP_MAGIC: [u8; 4] = *b"RFLR";
/// Current `.rscap` container format version.
pub const RSCAP_VERSION: u16 = 1;
/// Size in bytes of the fixed file header.
pub const RSCAP_HEADER_LEN: usize = 16;
/// Maximum allowed serialized frame payload (1 MiB) to bound allocations on corrupt input.
pub const MAX_FRAME_LEN: usize = 1_048_576;

#[derive(Debug, Error)]
pub enum RecorderError {
    #[error("invalid .rscap magic header")]
    InvalidMagic,
    #[error("unsupported .rscap version: {0}")]
    UnsupportedVersion(u16),
    #[error("truncated .rscap header")]
    TruncatedHeader,
    #[error("frame length {0} exceeds maximum {MAX_FRAME_LEN}")]
    FrameTooLarge(usize),
    #[error("frame serialization error: {0}")]
    Serialize(#[from] serde_json::Error),
    #[error("recorder I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TargetKind {
    Ip,
    Cidr,
    Ja4,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FlightEvent {
    TrafficSample {
        src_ip: String,
        rps: f64,
        pps: f64,
        bytes_in: u64,
        syn_ratio: f32,
        ja4_key: Option<[u64; 2]>,
        ja4_human: Option<String>,
        cgnat_shared: bool,
        path: Option<String>,
    },
    MitigationDecision {
        target: String,
        target_kind: TargetKind,
        action: String,
        reason: String,
        baseline_threshold_rps: f64,
    },
    PeerPreArm {
        peer_node_id: u32,
        risk_score: f64,
        tighten_factor: f64,
    },
    WafMatch {
        src_ip: String,
        rule_id: String,
        score: u32,
        matched_pattern: String,
    },
    ChaosMarker {
        scenario: String,
        phase: String,
    },
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FlightFrame {
    pub seq: u64,
    pub ts_ms: u64,
    pub event: FlightEvent,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadSummary {
    pub frames_read: usize,
    pub corrupt_tail_bytes: usize,
    pub created_ts_ns: u64,
}

/// Encode the 16-byte `.rscap` file header.
pub fn encode_header(created_ts_ns: u64) -> [u8; RSCAP_HEADER_LEN] {
    let mut buf = [0u8; RSCAP_HEADER_LEN];
    buf[0..4].copy_from_slice(&RSCAP_MAGIC);
    buf[4..6].copy_from_slice(&RSCAP_VERSION.to_le_bytes());
    buf[6..8].copy_from_slice(&0u16.to_le_bytes());
    buf[8..16].copy_from_slice(&created_ts_ns.to_le_bytes());
    buf
}

/// Validate and decode a 16-byte `.rscap` file header, returning `created_ts_ns`.
pub fn decode_header(header: &[u8]) -> Result<u64, RecorderError> {
    if header.len() < RSCAP_HEADER_LEN {
        return Err(RecorderError::TruncatedHeader);
    }
    if header[0..4] != RSCAP_MAGIC {
        return Err(RecorderError::InvalidMagic);
    }
    let ver = u16::from_le_bytes([header[4], header[5]]);
    if ver != RSCAP_VERSION {
        return Err(RecorderError::UnsupportedVersion(ver));
    }
    let ts_bytes: [u8; 8] = header[8..16]
        .try_into()
        .map_err(|_| RecorderError::TruncatedHeader)?;
    Ok(u64::from_le_bytes(ts_bytes))
}

/// Encode a single frame as `[payload_len: u32 LE][crc32: u32 LE][json payload]`.
pub fn encode_frame(frame: &FlightFrame) -> Result<Vec<u8>, RecorderError> {
    let payload = serde_json::to_vec(frame)?;
    if payload.len() > MAX_FRAME_LEN {
        return Err(RecorderError::FrameTooLarge(payload.len()));
    }
    let len_u32 = payload.len() as u32;
    let crc = crc32fast::hash(&payload);
    let mut out = Vec::with_capacity(8 + payload.len());
    out.extend_from_slice(&len_u32.to_le_bytes());
    out.extend_from_slice(&crc.to_le_bytes());
    out.extend_from_slice(&payload);
    Ok(out)
}

/// Decode all valid frames from a complete `.rscap` byte buffer.
/// Torn or CRC-mismatched tails stop scanning gracefully and report `corrupt_tail_bytes`.
pub fn decode_capture(bytes: &[u8]) -> Result<(Vec<FlightFrame>, ReadSummary), RecorderError> {
    let created_ts_ns = decode_header(bytes)?;
    let mut offset = RSCAP_HEADER_LEN;
    let mut frames = Vec::new();
    let mut corrupt_tail_bytes = 0usize;

    while offset < bytes.len() {
        if bytes.len().saturating_sub(offset) < 8 {
            corrupt_tail_bytes = bytes.len() - offset;
            break;
        }
        let len = u32::from_le_bytes([
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ]) as usize;
        let expected_crc = u32::from_le_bytes([
            bytes[offset + 4],
            bytes[offset + 5],
            bytes[offset + 6],
            bytes[offset + 7],
        ]);
        if len == 0 || len > MAX_FRAME_LEN {
            corrupt_tail_bytes = bytes.len() - offset;
            break;
        }
        let payload_start = offset + 8;
        let payload_end = payload_start.saturating_add(len);
        if payload_end > bytes.len() {
            corrupt_tail_bytes = bytes.len() - offset;
            break;
        }
        let payload = &bytes[payload_start..payload_end];
        if crc32fast::hash(payload) != expected_crc {
            corrupt_tail_bytes = bytes.len() - offset;
            break;
        }
        match serde_json::from_slice::<FlightFrame>(payload) {
            Ok(frame) => {
                frames.push(frame);
                offset = payload_end;
            }
            Err(_) => {
                corrupt_tail_bytes = bytes.len() - offset;
                break;
            }
        }
    }

    let summary = ReadSummary {
        frames_read: frames.len(),
        corrupt_tail_bytes,
        created_ts_ns,
    };
    Ok((frames, summary))
}
