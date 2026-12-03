//! The library `slh` module against the NIST ACVP SLH-DSA vectors (FIPS 205)
//! for SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f: for each, 10 keyGen cases,
//! 28 sigGen cases and 28 sigVer cases. The sigGen cases cover the external
//! (pure) and internal interfaces, each deterministic and hedged. The sigVer
//! cases cover the same two interfaces, with 24 negative cases (modified
//! message, R, FORS signature and hypertree signature; signatures one byte
//! too long or too short). HashSLH-DSA and the SHA2 parameter sets are out
//! of scope. `tests/kat/extract.mjs` regenerates the files from an
//! ACVP-Server checkout.
//!
//! Signing with the "s" set is slow without optimisation, so debug builds
//! run every keyGen and sigVer case but only the first sigGen case of each
//! interface and mode. Release builds run everything.
//!
//! The API tests after the vectors check what ACVP does not: the context
//! length limit, the input length checks, single-bit changes, determinism
//! and the layout of the keys.

use moduletto::slh::{SlhError, MAX_CONTEXT_BYTES, SEED_BYTES};

fn unhex(s: &str) -> Vec<u8> {
    if s == "-" {
        return Vec::new();
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn records(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(|l| l.split_whitespace().collect())
}

/// FIPS 205 Algorithm 22 line 8: M' = 0 ‖ |ctx| ‖ ctx ‖ M.
fn m_prime(m: &[u8], ctx: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8, ctx.len() as u8];
    out.extend_from_slice(ctx);
    out.extend_from_slice(m);
    out
}

fn arr<const N: usize>(v: &[u8]) -> [u8; N] {
    v.try_into().unwrap()
}

/// The whole suite for one parameter set. `$sig` is the signature size from
/// FIPS 205 Table 2.
macro_rules! suite {
    ($set:ident, $kats:expr, $sig:expr) => {
        mod $set {
            use super::*;
            use moduletto::slh::$set as set;
            use set::{PK_BYTES, SIG_BYTES, SK_BYTES};

            const SEEDS: [[u8; SEED_BYTES]; 3] = [[0x5a; 32], [0xa5; 32], [0x3c; 32]];

            /// ACVP keyGen, sigGen and sigVer.
            #[test]
            fn acvp() {
                let mut counts = std::collections::BTreeMap::new();
                for f in records($kats) {
                    let tc = f[1];
                    let key = match f[0] {
                        "keygen" => {
                            let (pk, sk) = set::keygen_internal(
                                &arr(&unhex(f[2])),
                                &arr(&unhex(f[3])),
                                &arr(&unhex(f[4])),
                            );
                            assert_eq!(pk.as_slice(), unhex(f[5]), "keygen tc{tc} pk");
                            assert_eq!(sk.as_slice(), unhex(f[6]), "keygen tc{tc} sk");
                            "keygen".to_string()
                        }
                        "sign" => {
                            let (iface, mode) = (f[2], f[3]);
                            let key = format!("sign/{iface}/{mode}");
                            // Debug builds sign once per interface and mode.
                            if cfg!(debug_assertions) && counts.contains_key(&key) {
                                *counts.get_mut(&key).unwrap() += 1;
                                continue;
                            }
                            let (ctx, msg) = (unhex(f[4]), unhex(f[5]));
                            let addrnd: Option<[u8; SEED_BYTES]> = match mode {
                                "det" => {
                                    assert_eq!(f[6], "-", "sign tc{tc}: det has no addrnd");
                                    None
                                }
                                _ => Some(arr(&unhex(f[6]))),
                            };
                            let (pk, sk, want) = (unhex(f[7]), unhex(f[8]), unhex(f[9]));
                            let got = match iface {
                                "external" => {
                                    let sig = set::sign(&sk, &msg, &ctx, addrnd.as_ref()).unwrap();
                                    assert!(set::verify(&pk, &msg, &ctx, &sig), "sign tc{tc}");
                                    sig
                                }
                                "internal" => {
                                    let sig =
                                        set::sign_internal(&sk, &msg, addrnd.as_ref()).unwrap();
                                    assert!(set::verify_internal(&pk, &msg, &sig), "sign tc{tc}");
                                    sig
                                }
                                other => panic!("unknown interface {other}"),
                            };
                            assert!(got == want, "sign tc{tc} {iface} {mode}: signature");
                            key
                        }
                        "verify" => {
                            let (iface, expect) = (f[2], f[3] == "pass");
                            let (ctx, msg, pk, sig) =
                                (unhex(f[4]), unhex(f[5]), unhex(f[6]), unhex(f[7]));
                            let reason = f[8..].join(" ");
                            let got = match iface {
                                "external" => {
                                    let got = set::verify(&pk, &msg, &ctx, &sig);
                                    let mp = m_prime(&msg, &ctx);
                                    assert_eq!(
                                        set::verify_internal(&pk, &mp, &sig),
                                        got,
                                        "verify tc{tc}: internal"
                                    );
                                    got
                                }
                                "internal" => set::verify_internal(&pk, &msg, &sig),
                                other => panic!("unknown interface {other}"),
                            };
                            assert_eq!(got, expect, "verify tc{tc} {iface}: {reason}");
                            format!("verify/{iface}/{}", f[3])
                        }
                        other => panic!("unknown record {other}"),
                    };
                    *counts.entry(key).or_insert(0) += 1;
                }
                let want = [
                    ("keygen", 10),
                    ("sign/external/det", 7),
                    ("sign/external/hedged", 7),
                    ("sign/internal/det", 7),
                    ("sign/internal/hedged", 7),
                    ("verify/external/fail", 12),
                    ("verify/external/pass", 2),
                    ("verify/internal/fail", 12),
                    ("verify/internal/pass", 2),
                ];
                let got: Vec<_> = counts.iter().map(|(k, n)| (k.as_str(), *n)).collect();
                assert_eq!(got, want);
            }

            /// FIPS 205 Table 2, and the layout of the keys (Algorithm 18):
            /// sk = SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root, pk = PK.seed ‖ PK.root.
            #[test]
            fn sizes_and_key_layout() {
                assert_eq!((PK_BYTES, SK_BYTES, SIG_BYTES), (64, 128, $sig));
                let (pk, sk) = set::keygen_internal(&SEEDS[0], &SEEDS[1], &SEEDS[2]);
                assert_eq!(sk[..32], SEEDS[0]);
                assert_eq!(sk[32..64], SEEDS[1]);
                assert_eq!(sk[64..96], SEEDS[2]);
                assert_eq!(sk[64..], pk);
                // Key generation is a function of the seeds; SK.prf does
                // not enter the public key.
                let (pk2, _) = set::keygen_internal(&SEEDS[0], &SEEDS[0], &SEEDS[2]);
                assert_eq!(pk2, pk);
                let (pk3, _) = set::keygen_internal(&SEEDS[1], &SEEDS[1], &SEEDS[2]);
                assert_ne!(pk3, pk);
            }

            /// One signature exercised every way the API allows: both
            /// interfaces, `sign_into`, determinism, the hedged variant,
            /// wrong lengths, an over-long context, and changed bits in the
            /// message, context, public key and each part of the signature.
            #[test]
            fn api() {
                let (pk, sk) = set::keygen_internal(&SEEDS[0], &SEEDS[1], &SEEDS[2]);
                let (m, ctx) = (b"moduletto SLH-DSA fixture message", b"fixture context");
                let sig = set::sign(&sk, m, ctx, None).unwrap();
                assert_eq!(sig.len(), SIG_BYTES);
                assert!(set::verify(&pk, m, ctx, &sig));
                let mp = m_prime(m, ctx);
                assert!(set::verify_internal(&pk, &mp, &sig));
                assert!(!set::verify_internal(&pk, m, &sig), "M is not M'");

                // The other entry points produce the same signature.
                assert!(set::sign_internal(&sk, &mp, None).unwrap() == sig);
                let mut into = Box::new([0xffu8; SIG_BYTES]);
                set::sign_into(&sk, m, ctx, None, &mut into).unwrap();
                assert!(into[..] == sig[..]);
                // The deterministic variant is the hedged one with
                // addrnd = PK.seed (Algorithm 19 line 2).
                assert!(set::sign(&sk, m, ctx, Some(&SEEDS[2])).unwrap() == sig);
                if !cfg!(debug_assertions) {
                    let hedged = set::sign(&sk, m, ctx, Some(&[0x42; 32])).unwrap();
                    assert!(hedged != sig);
                    assert!(set::verify(&pk, m, ctx, &hedged));
                }

                // Context: 255 bytes is the limit, and |ctx| is bound.
                let long = [0xc7u8; MAX_CONTEXT_BYTES + 1];
                assert_eq!(set::sign(&sk, m, &long, None), Err(SlhError::Context));
                assert_eq!(
                    set::sign_into(&sk, m, &long, None, &mut into),
                    Err(SlhError::Context)
                );
                assert!(into[..] == sig[..], "sign_into left the buffer alone");
                assert!(!set::verify(&pk, m, &long, &sig));
                assert!(!set::verify(&pk, m, b"", &sig));
                assert!(!set::verify(&pk, m, &ctx[1..], &sig));
                let mut longer_ctx = ctx.to_vec();
                longer_ctx.push(m[0]);
                assert!(!set::verify(&pk, &m[1..], &longer_ctx, &sig));

                // Lengths, including the other parameter set's signature size.
                for n in [0, 1, 32, 64, 127, 129] {
                    assert_eq!(
                        set::sign(&sk[..n.min(128)].repeat(2)[..n], m, ctx, None),
                        Err(SlhError::Length),
                        "sk {n}"
                    );
                }
                for n in [0, 32, 63, 65, 128] {
                    assert!(!set::verify(&sk[..n], m, ctx, &sig), "pk {n}");
                }
                for n in [0, 32, 29_792, 49_856, SIG_BYTES - 1, SIG_BYTES + 1] {
                    if n != SIG_BYTES {
                        let mut bad = sig.clone();
                        bad.resize(n, 0);
                        assert!(!set::verify(&pk, m, ctx, &bad), "sig {n}");
                    }
                }

                // Changed bits. Every byte of pk and of the message; in the
                // signature, a spread of positions that covers R, each FORS
                // tree and each hypertree layer.
                for i in 0..PK_BYTES {
                    let mut bad = pk;
                    bad[i] ^= 1 << (i % 8);
                    assert!(!set::verify(&bad, m, ctx, &sig), "pk byte {i}");
                }
                for i in 0..m.len() {
                    let mut bad = m.to_vec();
                    bad[i] ^= 1 << (i % 8);
                    assert!(!set::verify(&pk, &bad, ctx, &sig), "msg byte {i}");
                }
                let step = if cfg!(debug_assertions) { 997 } else { 61 };
                for i in (0..SIG_BYTES).step_by(step).chain([SIG_BYTES - 1]) {
                    let mut bad = sig.clone();
                    bad[i] ^= 1 << (i % 8);
                    assert!(!set::verify(&pk, m, ctx, &bad), "sig byte {i}");
                }
            }

            /// FIPS 205 Algorithms 21 and 22 with the operating system's
            /// random source.
            #[cfg(feature = "getrandom")]
            #[test]
            fn os_random_keygen_and_hedged_sign() {
                let (pk, sk) = set::keygen().unwrap();
                let (pk2, _) = set::keygen().unwrap();
                assert_ne!(pk, pk2);
                assert_ne!(sk[..32], sk[32..64]);
                let s1 = set::sign_hedged(&sk, b"hedged", b"ctx").unwrap();
                assert!(set::verify(&pk, b"hedged", b"ctx", &s1));
                assert!(!set::verify(&pk2, b"hedged", b"ctx", &s1));
                assert!(s1 != set::sign(&sk, b"hedged", b"ctx", None).unwrap());
                assert_eq!(
                    set::sign_hedged(&sk[..127], b"hedged", b"ctx"),
                    Err(SlhError::Length)
                );
                assert_eq!(
                    set::sign_hedged(&sk, b"hedged", &[0; 256]),
                    Err(SlhError::Context)
                );
            }
        }
    };
}

suite!(
    slh_dsa_shake_256s,
    include_str!("kat/slh_dsa_shake_256s_fips205.txt"),
    29_792
);
suite!(
    slh_dsa_shake_256f,
    include_str!("kat/slh_dsa_shake_256f_fips205.txt"),
    49_856
);

/// The two parameter sets share key sizes but not keys or signatures.
#[test]
fn parameter_sets_do_not_accept_each_other() {
    use moduletto::slh::{slh_dsa_shake_256f as fast, slh_dsa_shake_256s as small};
    let seeds = [[1u8; 32], [2; 32], [3; 32]];
    let (pk_f, sk_f) = fast::keygen_internal(&seeds[0], &seeds[1], &seeds[2]);
    let (pk_s, _) = small::keygen_internal(&seeds[0], &seeds[1], &seeds[2]);
    assert_ne!(pk_f, pk_s, "PK.root depends on the tree shape");
    let sig = fast::sign(&sk_f, b"m", b"", None).unwrap();
    assert!(fast::verify(&pk_f, b"m", b"", &sig));
    assert!(!small::verify(&pk_f, b"m", b"", &sig));
    assert!(!small::verify(&pk_s, b"m", b"", &sig[..small::SIG_BYTES]));
}
