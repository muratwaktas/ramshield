//! Criterion microbenchmarks for `ramshield-analytics` streaming primitives.

use criterion::{Criterion, criterion_group, criterion_main};
use ramshield_analytics::{cms::DecayingCountMinSketch, hll::SubnetHll, welford::Welford};
use std::hint::black_box;

fn bench_cms_increment_and_estimate(c: &mut Criterion) {
    let cms = DecayingCountMinSketch::new();
    let mut group = c.benchmark_group("cms");
    let mut key = 0u64;
    group.bench_function("increment", |b| {
        b.iter(|| {
            key = key.wrapping_add(1);
            cms.increment(black_box(key));
        });
    });
    group.bench_function("estimate", |b| {
        b.iter(|| black_box(cms.estimate(black_box(key))));
    });
    group.finish();
}

fn bench_hll_insert(c: &mut Criterion) {
    let mut hll = SubnetHll::new();
    let mut group = c.benchmark_group("hll");
    let mut hash = 0x9e37_79b9_7f4a_7c15u64;
    group.bench_function("insert", |b| {
        b.iter(|| {
            hash = hash.wrapping_mul(6364136223846793005).wrapping_add(1);
            hll.insert(black_box(hash));
        });
    });
    group.bench_function("estimate", |b| {
        b.iter(|| black_box(hll.estimate()));
    });
    group.finish();
}

fn bench_welford_update(c: &mut Criterion) {
    let welford = Welford::new(0.1);
    let mut group = c.benchmark_group("welford");
    let mut sample = 1.0f32;
    group.bench_function("update", |b| {
        b.iter(|| {
            sample = if sample > 1000.0 { 1.0 } else { sample + 1.5 };
            welford.update(black_box(sample));
        });
    });
    group.finish();
}

criterion_group!(
    analytics_benches,
    bench_cms_increment_and_estimate,
    bench_hll_insert,
    bench_welford_update
);
criterion_main!(analytics_benches);
