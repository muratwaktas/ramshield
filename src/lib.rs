#![recursion_limit = "512"]
//! RamShield library facade — thin re-export shell over workspace crates.
//! Domain logic lives in crates/ramshield-*; this module exists so the
//! binaries (main.rs, cli.rs) and glue (engine/, ipc/, dashboard/) keep
//! short import paths.

pub mod config {
    pub use ramshield_config::*;
}
pub mod dashboard;
pub mod detection {
    pub use ramshield_detection::*;
}
pub mod engine;
pub mod enforcement {
    pub use ramshield_enforcement::*;
}
pub mod forecasting {
    pub use ramshield_forecasting::*;
}
pub mod ipc;
pub mod metrics {
    pub use ramshield_metrics::*;
}
pub mod storage {
    pub use ramshield_storage::*;
}

pub use engine::Engine;

pub use ramshield_config::{Config, ConfigHandle};
pub use ramshield_detection::DetectionEngine;
pub use ramshield_forecasting::Forecaster;
pub use ramshield_metrics::{
    BatchRecord, BlockRecord, DashboardSnapshot, Metrics, ModuleStats, SubnetRow,
};
pub use ramshield_storage::Store;
pub use ramshield_types::{
    BlockDecision, BlockReason, ConnectionEvent, EnforceAction, EnforceCommand, EnforceResult,
};

fn format_utc_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    // Howard Hinnant's civil-from-days algorithm in pure integer arithmetic.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{min:02}:{sec:02}Z")
}

/// Install panic hook that logs panics to stderr with ISO-8601 timestamp.
/// Call once near `main` entry point.
pub fn install_panic_hook() {
    std::panic::set_hook(Box::new(|info| {
        let timestamp = format_utc_rfc3339();
        let payload = info
            .payload()
            .downcast_ref::<&str>()
            .unwrap_or(&"<non-string payload>");
        let location = info
            .location()
            .map(|l| format!("{}:{}", l.file(), l.line()))
            .unwrap_or_else(|| "<unknown>".to_string());
        eprintln!("{timestamp} PANIC at {location}: {payload}");
    }));
}
