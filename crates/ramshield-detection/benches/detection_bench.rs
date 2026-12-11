//! Criterion microbenchmarks for `ramshield-detection` rate tracking helpers.

use criterion::{Criterion, criterion_group, criterion_main};
use ramshield_detection::rate_tracker::{
    cusum_fired, cusum_step_capped, ewma, is_exceeded, pulse_tracker_step,
};
use std::hint::black_box;

fn bench_rate_tracker_ewma_and_cusum(c: &mut Criterion) {
    let mut group = c.benchmark_group("rate_tracker");
    let mut prev = 100.0f64;
    group.bench_function("ewma", |b| {
        b.iter(|| {
            prev = ewma(black_box(prev), black_box(420.0));
            black_box(is_exceeded(prev, 1000))
        });
    });

    let mut s = 0.0f64;
    group.bench_function("cusum_step_capped", |b| {
        b.iter(|| {
            s = cusum_step_capped(black_box(s), black_box(550.0), black_box(100.0), 600.0);
            black_box(cusum_fired(s, 1000))
        });
    });

    group.bench_function("pulse_tracker_step", |b| {
        b.iter(|| {
            black_box(pulse_tracker_step(
                black_box(4),
                black_box(1_000_000_000),
                black_box(2_000_000_000),
                black_box(true),
                black_box(60),
                black_box(5),
            ))
        });
    });
    group.finish();
}

criterion_group!(detection_benches, bench_rate_tracker_ewma_and_cusum);
criterion_main!(detection_benches);
