//! The public API, as an application calls it: `moduletto::kem`,
//! `moduletto::dsa` and `moduletto::slh`, with their input checks, DIT
//! (AArch64), wiping and stack scrub. The derandomised entry points are used
//! so that runs are repeatable; the OS-randomness variants (`getrandom`
//! feature) run the same code after one `getrandom` call.
//!
//!     cargo bench --bench api
//!
//! These are full-operation latencies of the hardened library. They are not
//! the figures of `examples/kyber_benchmark.rs`, a standalone prototype
//! without those checks, and no other library is measured here.

use criterion::{criterion_group, criterion_main, Criterion};
use moduletto::{dsa, kem, slh};
use std::hint::black_box;

macro_rules! kem_set {
    ($c:expr, $name:literal, $m:ident) => {{
        let mut g = $c.benchmark_group(concat!("api/", $name));
        let (d, z, m) = ([1u8; 32], [2u8; 32], [3u8; 32]);
        let (ek, dk) = kem::$m::keygen_derand(&d, &z);
        let (ct, _) = kem::$m::encaps_derand(&ek, &m).unwrap();
        g.bench_function("keygen_derand", |b| {
            b.iter(|| kem::$m::keygen_derand(black_box(&d), black_box(&z)))
        });
        g.bench_function("encaps_derand", |b| {
            b.iter(|| kem::$m::encaps_derand(black_box(&ek), black_box(&m)).unwrap())
        });
        g.bench_function("decaps", |b| {
            b.iter(|| kem::$m::decaps(black_box(&dk), black_box(&ct)).unwrap())
        });
        g.finish();
    }};
}

macro_rules! dsa_set {
    ($c:expr, $name:literal, $m:ident) => {{
        let mut g = $c.benchmark_group(concat!("api/", $name));
        let (xi, msg, ctx) = ([4u8; 32], [5u8; 64], b"bench");
        let (pk, sk) = dsa::$m::keygen_internal(&xi);
        let sig = dsa::$m::sign(&sk, &msg, ctx, &[0; 32]).unwrap();
        g.bench_function("keygen_internal", |b| {
            b.iter(|| dsa::$m::keygen_internal(black_box(&xi)))
        });
        // Signing time depends on the number of rejection-loop iterations,
        // which depends on the key and message; this is one fixed pair.
        g.bench_function("sign_deterministic", |b| {
            b.iter(|| dsa::$m::sign(black_box(&sk), black_box(&msg), ctx, &[0; 32]).unwrap())
        });
        g.bench_function("verify", |b| {
            b.iter(|| dsa::$m::verify(black_box(&pk), black_box(&msg), ctx, black_box(&sig)))
        });
        g.finish();
    }};
}

macro_rules! slh_set {
    ($c:expr, $name:literal, $m:ident, $sign:expr) => {{
        let mut g = $c.benchmark_group(concat!("api/", $name));
        g.sample_size(10);
        let (seed, msg, ctx) = ([6u8; 32], [7u8; 64], b"bench");
        let (pk, sk) = slh::$m::keygen_internal(&seed, &seed, &seed);
        let sig = slh::$m::sign(&sk, &msg, ctx, None).unwrap();
        g.bench_function("keygen_internal", |b| {
            b.iter(|| slh::$m::keygen_internal(black_box(&seed), &seed, &seed))
        });
        if $sign {
            g.bench_function("sign_deterministic", |b| {
                b.iter(|| slh::$m::sign(black_box(&sk), black_box(&msg), ctx, None).unwrap())
            });
        }
        g.bench_function("verify", |b| {
            b.iter(|| slh::$m::verify(black_box(&pk), black_box(&msg), ctx, black_box(&sig)))
        });
        g.finish();
    }};
}

fn bench_api(c: &mut Criterion) {
    kem_set!(c, "ml_kem_512", ml_kem_512);
    kem_set!(c, "ml_kem_768", ml_kem_768);
    kem_set!(c, "ml_kem_1024", ml_kem_1024);
    dsa_set!(c, "ml_dsa_65", ml_dsa_65);
    dsa_set!(c, "ml_dsa_87", ml_dsa_87);
    // SLH-DSA-SHAKE-256s signing takes about a second per signature.
    slh_set!(c, "slh_dsa_shake_256s", slh_dsa_shake_256s, false);
    slh_set!(c, "slh_dsa_shake_256f", slh_dsa_shake_256f, true);
}

criterion_group!(benches, bench_api);
criterion_main!(benches);
