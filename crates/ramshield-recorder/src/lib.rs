pub mod format;
pub mod recorder;
pub mod replay;

pub use format::{
    FlightEvent, FlightFrame, ReadSummary, RecorderError, RSCAP_HEADER_LEN, RSCAP_MAGIC,
    RSCAP_VERSION, TargetKind, decode_capture, decode_header, encode_frame, encode_header,
};
pub use recorder::{FlightRecorder, RecorderConfig, SegmentInfo};
pub use replay::{CandidatePolicy, ReplayDiff, TimelineBucket, WhatIfReport, WhatIfSimulator};

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs::OpenOptions;
    use std::io::Write;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

    fn temp_dir(tag: &str) -> std::path::PathBuf {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "ramshield_recorder_{tag}_{}_{}",
            std::process::id(),
            seq
        ))
    }

    #[test]
    fn rscap_round_trip_and_torn_tail_recovery() {
        let dir = temp_dir("torn");
        let cfg = RecorderConfig {
            enabled: true,
            dir: dir.clone(),
            max_file_bytes: 1024 * 1024,
            max_retained_files: 4,
            ring_capacity: 64,
        };
        let rec = FlightRecorder::new(cfg);
        rec.record(
            1000,
            FlightEvent::TrafficSample {
                src_ip: "198.51.100.10".into(),
                rps: 900.0,
                pps: 1800.0,
                bytes_in: 64_000,
                syn_ratio: 0.9,
                ja4_key: Some([0x11, 0x22]),
                ja4_human: Some("t13d1516h2_8daaf6152771_e5627efa2ab1".into()),
                cgnat_shared: false,
                path: Some("/login".into()),
            },
        );
        rec.record(
            1200,
            FlightEvent::MitigationDecision {
                target: "198.51.100.10".into(),
                target_kind: TargetKind::Ip,
                action: "block".into(),
                reason: "syn flood".into(),
                baseline_threshold_rps: 500.0,
            },
        );
        rec.flush().unwrap();

        let segs = rec.list_segments().unwrap();
        assert_eq!(segs.len(), 1);
        let seg_path = std::path::PathBuf::from(&segs[0].path);

        // Append torn garbage bytes simulating abrupt power loss.
        {
            let mut f = OpenOptions::new().append(true).open(&seg_path).unwrap();
            f.write_all(&[0xDE, 0xAD, 0xBE, 0xEF, 0x05, 0x00]).unwrap();
        }

        let (frames, summary) = FlightRecorder::read_segment(&seg_path).unwrap();
        assert_eq!(frames.len(), 2);
        assert_eq!(summary.frames_read, 2);
        assert_eq!(summary.corrupt_tail_bytes, 6);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn rotation_and_retention_prune_old_segments() {
        let dir = temp_dir("rotate");
        let cfg = RecorderConfig {
            enabled: true,
            dir: dir.clone(),
            max_file_bytes: 1024,
            max_retained_files: 2,
            ring_capacity: 64,
        };
        let rec = FlightRecorder::new(cfg);
        for i in 0..30u64 {
            rec.record(
                1000 + i * 50,
                FlightEvent::TrafficSample {
                    src_ip: format!("203.0.113.{}", (i % 20) + 1),
                    rps: 300.0 + i as f64,
                    pps: 600.0,
                    bytes_in: 8192,
                    syn_ratio: 0.2,
                    ja4_key: None,
                    ja4_human: None,
                    cgnat_shared: false,
                    path: Some("/api/status".into()),
                },
            );
        }
        rec.flush().unwrap();

        let segs = rec.list_segments().unwrap();
        assert!(segs.len() <= 2);
        assert_eq!(rec.snapshot_timeline(100).len(), 30);

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn what_if_replay_improves_ttd_ja4_catches_and_spares_cgnat() {
        let bot_ja4 = [0xCAFE_BABE_1234_5678, 0x9988_7766_5544_3322];
        let mut frames = Vec::new();
        // Peer pre-arm warning precedes botnet ramp.
        frames.push(FlightFrame {
            seq: 1,
            ts_ms: 100,
            event: FlightEvent::PeerPreArm {
                peer_node_id: 2,
                risk_score: 0.82,
                tighten_factor: 0.55,
            },
        });
        // Botnet wave using same JA4 across 4 IPs (including 1 behind CGNAT).
        for (idx, (ip, cgnat)) in [
            ("198.51.100.1", false),
            ("198.51.100.2", false),
            ("198.51.100.3", false),
            ("100.64.10.99", true),
        ]
        .iter()
        .enumerate()
        {
            frames.push(FlightFrame {
                seq: 2 + idx as u64,
                ts_ms: 200 + idx as u64 * 100,
                event: FlightEvent::TrafficSample {
                    src_ip: (*ip).into(),
                    rps: if *ip == "100.64.10.99" { 720.0 } else { 320.0 },
                    pps: 1400.0,
                    bytes_in: 32_000,
                    syn_ratio: 0.85,
                    ja4_key: Some(bot_ja4),
                    ja4_human: Some("t13d1208h2_bot".into()),
                    cgnat_shared: *cgnat,
                    path: Some("/checkout".into()),
                },
            });
        }

        let baseline = CandidatePolicy::legacy_baseline();
        let candidate = CandidatePolicy::default();
        let report = WhatIfSimulator::compare(&frames, &baseline, &candidate);

        assert!(report.new_ja4_catches >= 1);
        assert!(report.prevented_cgnat_collateral >= 1);
        assert!(report.ttd_delta_ms.unwrap_or(0) < 0);
        assert_eq!(report.timeline.len(), 20);
    }
}
