use std::collections::VecDeque;
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use tracing::warn;

use crate::format::{
    FlightEvent, FlightFrame, RSCAP_HEADER_LEN, ReadSummary, RecorderError, decode_capture,
    encode_frame, encode_header,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RecorderConfig {
    pub enabled: bool,
    pub dir: PathBuf,
    pub max_file_bytes: u64,
    pub max_retained_files: usize,
    pub ring_capacity: usize,
}

impl Default for RecorderConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            dir: PathBuf::from("./captures"),
            max_file_bytes: 32 * 1024 * 1024,
            max_retained_files: 8,
            ring_capacity: 2048,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SegmentInfo {
    pub name: String,
    pub path: String,
    pub size_bytes: u64,
}

struct ActiveWriter {
    file: File,
    bytes_written: u64,
    segment_index: u64,
}

struct RecorderInner {
    cfg: RecorderConfig,
    next_seq: u64,
    ring: VecDeque<FlightFrame>,
    writer: Option<ActiveWriter>,
    total_recorded: u64,
    total_disk_errors: u64,
}

/// Thread-safe bounded Attack Flight Recorder storing recent frames in memory
/// and optionally streaming CRC32-framed `.rscap` files with size rotation.
pub struct FlightRecorder {
    inner: Mutex<RecorderInner>,
}

impl FlightRecorder {
    pub fn new(cfg: RecorderConfig) -> Self {
        let cap = cfg.ring_capacity.max(16);
        Self {
            inner: Mutex::new(RecorderInner {
                cfg,
                next_seq: 1,
                ring: VecDeque::with_capacity(cap),
                writer: None,
                total_recorded: 0,
                total_disk_errors: 0,
            }),
        }
    }

    pub fn in_memory(ring_capacity: usize) -> Self {
        Self::new(RecorderConfig {
            enabled: false,
            ring_capacity: ring_capacity.max(16),
            ..RecorderConfig::default()
        })
    }

    /// Append an event to the flight recorder ring and `.rscap` disk stream (if enabled).
    pub fn record(&self, ts_ms: u64, event: FlightEvent) -> u64 {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let seq = guard.next_seq;
        guard.next_seq = guard.next_seq.saturating_add(1);
        guard.total_recorded = guard.total_recorded.saturating_add(1);

        let frame = FlightFrame { seq, ts_ms, event };
        let cap = guard.cfg.ring_capacity.max(16);
        if guard.ring.len() >= cap {
            guard.ring.pop_front();
        }
        guard.ring.push_back(frame.clone());

        if guard.cfg.enabled
            && let Err(err) = write_frame_disk(&mut guard, &frame)
        {
            guard.total_disk_errors = guard.total_disk_errors.saturating_add(1);
            warn!("flight recorder disk append failed: {err}");
        }
        seq
    }

    /// Return the most recent `limit` frames from the in-memory ring in chronological order.
    pub fn snapshot_timeline(&self, limit: usize) -> Vec<FlightFrame> {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        let len = guard.ring.len();
        let take_n = limit.min(len);
        guard.ring.iter().skip(len - take_n).cloned().collect()
    }

    pub fn stats(&self) -> (u64, u64, usize, bool) {
        let guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        (
            guard.total_recorded,
            guard.total_disk_errors,
            guard.ring.len(),
            guard.cfg.enabled,
        )
    }

    /// Flush active disk segment if open.
    pub fn flush(&self) -> Result<(), RecorderError> {
        let mut guard = match self.inner.lock() {
            Ok(g) => g,
            Err(poisoned) => poisoned.into_inner(),
        };
        if let Some(w) = guard.writer.as_mut() {
            w.file.flush()?;
        }
        Ok(())
    }

    /// List `.rscap` segments in the configured capture directory, sorted oldest to newest.
    pub fn list_segments(&self) -> Result<Vec<SegmentInfo>, RecorderError> {
        let dir = {
            let guard = match self.inner.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            guard.cfg.dir.clone()
        };
        list_segments_in_dir(&dir)
    }

    /// Read and validate a `.rscap` capture file from disk.
    pub fn read_segment(path: &Path) -> Result<(Vec<FlightFrame>, ReadSummary), RecorderError> {
        let bytes = fs::read(path)?;
        decode_capture(&bytes)
    }
}

fn list_segments_in_dir(dir: &Path) -> Result<Vec<SegmentInfo>, RecorderError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) == Some("rscap") {
            let meta = entry.metadata()?;
            out.push(SegmentInfo {
                name: entry.file_name().to_string_lossy().into_owned(),
                path: path.to_string_lossy().into_owned(),
                size_bytes: meta.len(),
            });
        }
    }
    out.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(out)
}

fn now_ns() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0)
}

fn open_next_segment(
    cfg: &RecorderConfig,
    segment_index: u64,
) -> Result<ActiveWriter, RecorderError> {
    fs::create_dir_all(&cfg.dir)?;
    let ts_ns = now_ns();
    let filename = format!("capture-{ts_ns:020}-{segment_index:04}.rscap");
    let path = cfg.dir.join(filename);
    let mut file = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)?;
    let header = encode_header(ts_ns);
    file.write_all(&header)?;
    file.flush()?;

    // Prune oldest segments beyond max_retained_files.
    let retention = cfg.max_retained_files.max(1);
    if let Ok(segments) = list_segments_in_dir(&cfg.dir)
        && segments.len() > retention
    {
        let excess = segments.len() - retention;
        for seg in segments.into_iter().take(excess) {
            let _ = fs::remove_file(seg.path);
        }
    }

    Ok(ActiveWriter {
        file,
        bytes_written: RSCAP_HEADER_LEN as u64,
        segment_index: segment_index.saturating_add(1),
    })
}

fn write_frame_disk(inner: &mut RecorderInner, frame: &FlightFrame) -> Result<(), RecorderError> {
    let encoded = encode_frame(frame)?;
    let max_bytes = inner.cfg.max_file_bytes.max(1024);

    let need_rotate = match inner.writer.as_ref() {
        None => true,
        Some(w) => w.bytes_written.saturating_add(encoded.len() as u64) > max_bytes,
    };

    if need_rotate {
        let next_idx = inner.writer.as_ref().map(|w| w.segment_index).unwrap_or(1);
        if let Some(mut prev) = inner.writer.take() {
            let _ = prev.file.flush();
        }
        inner.writer = Some(open_next_segment(&inner.cfg, next_idx)?);
    }

    if let Some(writer) = inner.writer.as_mut() {
        writer.file.write_all(&encoded)?;
        writer.bytes_written = writer.bytes_written.saturating_add(encoded.len() as u64);
    }
    Ok(())
}
