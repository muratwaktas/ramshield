//! Criterion microbenchmarks for `ramshield-protocol` wire encoding, HMAC auth, and replay protection.

use criterion::{Criterion, criterion_group, criterion_main};
use ramshield_protocol::Request;
use ramshield_protocol::auth::{ReplayStore, sign, verify};
use std::hint::black_box;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn bench_ipc_serialize(c: &mut Criterion) {
    let req = Request::BlockIp {
        ip: "10.0.0.1".into(),
        reason: "benchmark".into(),
        ttl_secs: Some(3600),
    };
    let mut group = c.benchmark_group("ipc_serialize");
    group.bench_function("block_ip_to_vec", |b| {
        b.iter(|| black_box(serde_json::to_vec(black_box(&req)).unwrap()));
    });
    group.finish();
}

fn bench_hmac_verify(c: &mut Criterion) {
    let key = b"benchmark-key-0123456789abcdef";
    let keys = vec![("k1".to_string(), key.to_vec())];
    let payload = br#"{"type":"get_stats"}"#;
    let ts_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let sig = sign(key, "k1", ts_ms, payload).unwrap();
    let replay = ReplayStore::new(1024, Duration::from_secs(30));

    let mut group = c.benchmark_group("hmac_auth");
    group.bench_function("sign", |b| {
        b.iter(|| black_box(sign(key, "k1", black_box(ts_ms), black_box(payload)).unwrap()));
    });
    group.bench_function("verify_invalid_sig_rejected", |b| {
        b.iter(|| {
            let res = verify(&keys, "k1", ts_ms, "00", payload, &replay);
            let _ = black_box(res);
        });
    });
    group.bench_function("replay_reject", |b| {
        let _ = verify(&keys, "k1", ts_ms, &sig, payload, &replay);
        b.iter(|| {
            let res = verify(&keys, "k1", ts_ms, &sig, payload, &replay);
            let _ = black_box(res);
        });
    });
    group.finish();
}

criterion_group!(protocol_benches, bench_ipc_serialize, bench_hmac_verify);
criterion_main!(protocol_benches);
