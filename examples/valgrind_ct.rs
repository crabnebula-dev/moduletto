//! ctgrind-style check: secrets are marked undefined for Valgrind memcheck,
//! which then reports any conditional jump or memory address that depends on
//! them. Run on x86-64 Linux:
//!
//!   cargo build --release --features valgrind-ct --example valgrind_ct
//!   valgrind --tool=memcheck --error-exitcode=1 -q target/release/examples/valgrind_ct
//!
//! A clean run prints `ok` and valgrind exits 0. Any secret-dependent branch
//! or lookup appears as "Conditional jump or move depends on uninitialised
//! value(s)" / "Use of uninitialised value" with a stack trace.
//!
//! The library declassifies the values that are derived from secrets but
//! public by design (ρ, ek, H(ek), the ciphertext), so the variable-time code
//! that consumes them (rejection sampling, the ek and dk input checks) does
//! not report. Shared secrets are declassified *here*, only to compare them.
//!
//! For ML-DSA-65 and ML-DSA-87 the library declassifies ρ, the public key, tr and the
//! accepted signature. It also declassifies three decisions it branches on
//! (see the `dsa` module documentation). The first is whether a signing
//! iteration is rejected; FIPS 204 lets that loop count vary. The other two
//! are whether a candidate in RejBoundedPoly or SampleInBall is rejected.
//! This crate treats those rejections as public. Everything else in key
//! generation and signing stays undefined. Both signings here run several
//! iterations, so rejected iterations are checked as well as accepted ones.
//! `examples/ct_dudect.rs` times one-iteration signings only.
//!
//! Off x86-64 Linux, or outside valgrind, this runs as a plain smoke test.

use moduletto::dsa::{ml_dsa_65, ml_dsa_87};
use moduletto::kem::{ml_kem_1024, ml_kem_512, ml_kem_768, KemError};
use moduletto::modn_ct::ConstantTimeOps;
use moduletto::valgrind::{declassify, poison, running};
use moduletto::{ModN, NTTPoly, KYBER_N};
use std::hint::black_box;

type Keygen = fn(&[u8; 32], &[u8; 32]) -> (Vec<u8>, Vec<u8>);
type Encaps = fn(&[u8], &[u8; 32]) -> Result<(Vec<u8>, [u8; 32]), KemError>;
type Decaps = fn(&[u8], &[u8]) -> Result<[u8; 32], KemError>;

struct Set {
    name: &'static str,
    keygen: Keygen,
    encaps: Encaps,
    decaps: Decaps,
    k: usize,
}

const SETS: [Set; 3] = [
    Set {
        name: "ML-KEM-512",
        keygen: |d, z| {
            let (ek, dk) = ml_kem_512::keygen_derand(d, z);
            (ek.to_vec(), dk.to_vec())
        },
        encaps: |ek, m| ml_kem_512::encaps_derand(ek, m).map(|(c, k)| (c.to_vec(), k)),
        decaps: ml_kem_512::decaps,
        k: 2,
    },
    Set {
        name: "ML-KEM-768",
        keygen: |d, z| {
            let (ek, dk) = ml_kem_768::keygen_derand(d, z);
            (ek.to_vec(), dk.to_vec())
        },
        encaps: |ek, m| ml_kem_768::encaps_derand(ek, m).map(|(c, k)| (c.to_vec(), k)),
        decaps: ml_kem_768::decaps,
        k: 3,
    },
    Set {
        name: "ML-KEM-1024",
        keygen: |d, z| {
            let (ek, dk) = ml_kem_1024::keygen_derand(d, z);
            (ek.to_vec(), dk.to_vec())
        },
        encaps: |ek, m| ml_kem_1024::encaps_derand(ek, m).map(|(c, k)| (c.to_vec(), k)),
        decaps: ml_kem_1024::decaps,
        k: 4,
    },
];

fn kem(set: &Set) {
    // Key generation with secret seeds. Everything derived from them stays
    // undefined except what the library declassifies (ρ, ek, ek ‖ H(ek) in dk).
    let mut d = [0x11u8; 32];
    let mut z = [0x22u8; 32];
    poison(&mut d);
    poison(&mut z);
    let (ek, mut dk) = (set.keygen)(&d, &z);

    // Belt and braces: the secret parts of dk are undefined already, but a dk
    // loaded from storage would not be, so mark them explicitly as well.
    let k = set.k;
    poison(&mut dk[..384 * k]);
    poison(&mut dk[768 * k + 64..]);

    // Encapsulation with a secret message.
    let mut m = [0x33u8; 32];
    poison(&mut m);
    let (c, ss_sender) = (set.encaps)(&ek, &m).expect("encaps");

    // Decapsulation of the valid ciphertext and of a tampered one.
    let ss_receiver = (set.decaps)(&dk, &c).expect("decaps");
    let mut c2 = c.clone();
    c2[5] ^= 0x10;
    let ss_rejected = (set.decaps)(&dk, &c2).expect("decaps");

    // Only now, for the comparison, make the shared secrets public.
    declassify(&ss_sender);
    declassify(&ss_receiver);
    declassify(&ss_rejected);
    assert_eq!(
        ss_sender, ss_receiver,
        "{}: shared secrets differ",
        set.name
    );
    assert_ne!(
        ss_sender, ss_rejected,
        "{}: tampered ciphertext accepted",
        set.name
    );
}

/// ML-DSA key generation and signing for one parameter set. `$msg` is
/// chosen so that both signings reject at least once.
macro_rules! dsa_check {
    ($name:ident, $set:ident, $label:literal, $msg:expr) => {
        fn $name() {
            // Key generation from a secret seed. The library declassifies pk and the
            // copies of ρ and tr inside sk; K, s1, s2 and t0 stay undefined.
            let mut xi = [0x44u8; 32];
            poison(&mut xi);
            let (pk, mut sk) = $set::keygen_internal(&xi);

            // As for dk above: a key loaded from storage would be defined, so mark
            // its secret parts (K, then s1, s2 and t0) explicitly.
            poison(&mut sk[32..64]);
            poison(&mut sk[128..]);

            // Hedged signing with secret randomness, and deterministic signing. The
            // library declassifies the accepted signature. The loop count is
            // defined, since it counts declassified accept-or-reject decisions.
            let m: &[u8] = $msg;
            let mut rnd = [0x55u8; 32];
            poison(&mut rnd);
            let (hedged, n_hedged) = $set::sign_iterations(&sk, m, b"ctx", &rnd).expect("sign");
            let (det, n_det) = $set::sign_iterations(&sk, m, b"ctx", &[0; 32]).expect("sign");
            // dudect times one-iteration signings only. These inputs take several
            // iterations (4 and 3 for ML-DSA-65), so memcheck also sees rejected
            // iterations and the loop back. Keep it so if the inputs change.
            assert!(
                n_hedged > 1 && n_det > 1,
                concat!($label, ": no rejected iteration ({}, {})"),
                n_hedged,
                n_det
            );

            // Verification treats its inputs as public. None of them is poisoned
            // here, so valgrind checks nothing secret in it. FIPS 204 section 3.6.3
            // notes its intermediates can still be sensitive. The library wipes
            // them, but verification is not constant-time.
            assert!(
                $set::verify(&pk, m, b"ctx", &hedged),
                concat!($label, ": hedged signature rejected")
            );
            assert!(
                $set::verify(&pk, m, b"ctx", &det),
                concat!($label, ": deterministic signature rejected")
            );
            let mut bad = det;
            bad[0] ^= 1;
            assert!(
                !$set::verify(&pk, m, b"ctx", &bad),
                concat!($label, ": tampered signature accepted")
            );
        }
    };
}

dsa_check!(dsa_65, ml_dsa_65, "ML-DSA-65", b"valgrind ML-DSA-65");
dsa_check!(dsa_87, ml_dsa_87, "ML-DSA-87", b"valgrind ML-DSA-87 #4");

fn field_ops() {
    type F = ModN<3329>;
    let mut a: [F; 256] = core::array::from_fn(|i| F::new((i * 37 + 11) as i64));
    let mut b: [F; 256] = core::array::from_fn(|i| F::new((i * 91 + 5) as i64));
    poison(&mut a);
    poison(&mut b);
    let mut acc = F::zero();
    for i in 0..256 {
        let p = a[i].ct_mul(b[i]);
        let s = a[i].ct_add(b[i]).ct_sub(p).ct_neg();
        let sel = F::ct_select(p, s, a[i].ct_lt(b[i]));
        let (mut x, mut y) = (p, s);
        F::ct_swap(&mut x, &mut y, a[i].ct_eq(b[i]));
        acc = acc.ct_add(sel).ct_add(x);
    }
    black_box(acc);
}

fn ntt_ops() {
    // Secret coefficients enter as raw integers, outside [0, q) and of both
    // signs, so the reduction in `from_slice` (`ModN::ct_new`) is checked too.
    let mut raw_a: [i64; KYBER_N] = core::array::from_fn(|i| (i as i64 * 13) - 1_000_000_007);
    let mut raw_b: [i64; KYBER_N] = core::array::from_fn(|i| (i as i64 * 7 + 1) << 40);
    poison(&mut raw_a);
    poison(&mut raw_b);
    let a = NTTPoly::from_slice(&raw_a);
    let b = NTTPoly::from_slice(&raw_b);
    let p = a.ct_mul_ntt(&b);
    let q = a.ct_ntt().ct_add(&b.ct_ntt()).ct_intt().ct_sub(&p);
    black_box(q);
    let _ = KYBER_N;
}

fn main() {
    if !running() {
        eprintln!("valgrind_ct: not running under valgrind (or not x86-64 Linux); smoke test only");
    }
    for set in &SETS {
        kem(set);
    }
    dsa_65();
    dsa_87();
    field_ops();
    ntt_ops();
    println!("ok");
}
