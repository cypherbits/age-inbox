use criterion::{criterion_group, criterion_main, Criterion};

fn derive_keys_benchmark(criterion: &mut Criterion) {
    criterion.bench_function("derive_keys", |bencher| {
        bencher.iter(|| age_inbox::crypto::derive_keys("benchmark-password", "benchmark-vault"));
    });
}

criterion_group!(benches, derive_keys_benchmark);
criterion_main!(benches);
