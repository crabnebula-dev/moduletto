//! The safe API, dispatched by parameter set, for the language bindings
//! (`bindings/`): the C ABI, the Node.js addon, and the KEM and signature
//! exports of the `wasm` feature. Behind the `bindings` feature and hidden
//! from the documentation: applications should use `kem`, `dsa` and `slh`.
//!
//! Every function writes into caller-provided output slices of exactly the
//! documented size and returns an [`Error`] otherwise, so the C ABI can pass
//! the caller's buffers straight through, and the WebAssembly and Node
//! bindings can allocate them. Nothing here allocates.
//!
//! The surface is the safe API only: key generation (random or from a
//! stored seed), encapsulation and decapsulation, the FIPS 203 key checks,
//! hedged and deterministic signing, and verification. The internal
//! interfaces behind the `hazmat` feature, and `encaps_derand`, are not
//! exposed: FIPS 203, 204 and 205 expect those for testing only.
//!
//! Secrets that the core library returns by value (the ML-KEM decapsulation
//! key and shared secret) are copied into the output and the local copy is
//! wiped. Copies the compiler makes in this module's own frames are not
//! covered by the core library's stack scrub.

#![forbid(unsafe_code)]

use crate::{dsa, kem, slh};
use zeroize::{Zeroize, Zeroizing};

/// The parameter sets, with the numeric ids every binding uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Set {
    MlKem512 = 0,
    MlKem768 = 1,
    MlKem1024 = 2,
    MlDsa65 = 3,
    MlDsa87 = 4,
    SlhDsaShake256s = 5,
    SlhDsaShake256f = 6,
}

impl Set {
    /// The set with this id, if any.
    pub fn from_id(id: u32) -> Option<Set> {
        Some(match id {
            0 => Set::MlKem512,
            1 => Set::MlKem768,
            2 => Set::MlKem1024,
            3 => Set::MlDsa65,
            4 => Set::MlDsa87,
            5 => Set::SlhDsaShake256s,
            6 => Set::SlhDsaShake256f,
            _ => return None,
        })
    }

    /// The standard's name for the set.
    pub fn name(self) -> &'static str {
        match self {
            Set::MlKem512 => "ML-KEM-512",
            Set::MlKem768 => "ML-KEM-768",
            Set::MlKem1024 => "ML-KEM-1024",
            Set::MlDsa65 => "ML-DSA-65",
            Set::MlDsa87 => "ML-DSA-87",
            Set::SlhDsaShake256s => "SLH-DSA-SHAKE-256s",
            Set::SlhDsaShake256f => "SLH-DSA-SHAKE-256f",
        }
    }

    /// The sizes in bytes of the set's values.
    pub fn sizes(self) -> Sizes {
        macro_rules! kem {
            ($m:ident) => {
                Sizes {
                    public_key: kem::$m::EK_BYTES,
                    secret_key: kem::$m::DK_BYTES,
                    ciphertext_or_signature: kem::$m::CT_BYTES,
                    shared_secret: kem::SS_BYTES,
                    seed: 64,
                }
            };
        }
        macro_rules! dsa {
            ($m:ident) => {
                Sizes {
                    public_key: dsa::$m::PK_BYTES,
                    secret_key: dsa::$m::SK_BYTES,
                    ciphertext_or_signature: dsa::$m::SIG_BYTES,
                    shared_secret: 0,
                    seed: 32,
                }
            };
        }
        macro_rules! slh {
            ($m:ident) => {
                Sizes {
                    public_key: slh::$m::PK_BYTES,
                    secret_key: slh::$m::SK_BYTES,
                    ciphertext_or_signature: slh::$m::SIG_BYTES,
                    shared_secret: 0,
                    seed: 96,
                }
            };
        }
        match self {
            Set::MlKem512 => kem!(ml_kem_512),
            Set::MlKem768 => kem!(ml_kem_768),
            Set::MlKem1024 => kem!(ml_kem_1024),
            Set::MlDsa65 => dsa!(ml_dsa_65),
            Set::MlDsa87 => dsa!(ml_dsa_87),
            Set::SlhDsaShake256s => slh!(slh_dsa_shake_256s),
            Set::SlhDsaShake256f => slh!(slh_dsa_shake_256f),
        }
    }
}

/// Sizes in bytes. For a KEM: encapsulation key, decapsulation key,
/// ciphertext, shared secret, and the 64-byte seed d ‖ z. For a signature
/// scheme: public key, private key, signature, no shared secret, and the
/// seed (32 bytes ξ for ML-DSA; 96 bytes SK.seed ‖ SK.prf ‖ PK.seed for
/// SLH-DSA).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sizes {
    pub public_key: usize,
    pub secret_key: usize,
    pub ciphertext_or_signature: usize,
    pub shared_secret: usize,
    pub seed: usize,
}

/// Why a call failed. The numeric codes are part of every binding's ABI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum Error {
    /// A null pointer was passed for a non-empty buffer (C ABI only).
    Null = -1,
    /// A buffer had the wrong length for the parameter set.
    Length = -2,
    /// A key failed the FIPS 203 checks.
    InvalidKey = -3,
    /// The context string is longer than 255 bytes.
    Context = -4,
    /// The operating system's random source failed.
    Randomness = -5,
    /// The signature did not verify.
    Verify = -6,
    /// Input and output buffers overlap (C ABI only).
    Overlap = -7,
    /// The parameter set id is unknown, or belongs to the other kind of
    /// scheme (a KEM call with a signature set, or the reverse).
    UnknownSet = -8,
}

impl Error {
    /// A short description, the same in every binding.
    pub fn message(self) -> &'static str {
        match self {
            Error::Null => "null pointer for a non-empty buffer",
            Error::Length => "wrong buffer length for the parameter set",
            Error::InvalidKey => "invalid key",
            Error::Context => "context string longer than 255 bytes",
            Error::Randomness => "operating system random source failed",
            Error::Verify => "signature did not verify",
            Error::Overlap => "input and output buffers overlap",
            Error::UnknownSet => "unknown parameter set for this operation",
        }
    }

    pub fn code(self) -> i32 {
        self as i32
    }
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.message())
    }
}

impl std::error::Error for Error {}

impl From<kem::KemError> for Error {
    fn from(e: kem::KemError) -> Error {
        match e {
            kem::KemError::Length => Error::Length,
            kem::KemError::InvalidKey => Error::InvalidKey,
            kem::KemError::Randomness => Error::Randomness,
        }
    }
}

impl From<dsa::DsaError> for Error {
    fn from(e: dsa::DsaError) -> Error {
        match e {
            dsa::DsaError::Length => Error::Length,
            dsa::DsaError::Context => Error::Context,
            dsa::DsaError::Randomness => Error::Randomness,
        }
    }
}

impl From<slh::SlhError> for Error {
    fn from(e: slh::SlhError) -> Error {
        match e {
            slh::SlhError::Length => Error::Length,
            slh::SlhError::Context => Error::Context,
            slh::SlhError::Randomness => Error::Randomness,
        }
    }
}

/// Is this set a KEM (as opposed to a signature scheme)?
pub fn is_kem(set: Set) -> bool {
    matches!(set, Set::MlKem512 | Set::MlKem768 | Set::MlKem1024)
}

fn random<const N: usize>() -> Result<Zeroizing<[u8; N]>, Error> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::fill(&mut buf[..]).map_err(|_| Error::Randomness)?;
    Ok(buf)
}

fn exact<const N: usize>(buf: &mut [u8]) -> Result<&mut [u8; N], Error> {
    buf.try_into().map_err(|_| Error::Length)
}

fn exact_ref<const N: usize>(buf: &[u8]) -> Result<&[u8; N], Error> {
    buf.try_into().map_err(|_| Error::Length)
}

// ── ML-KEM ──────────────────────────────────────────────────────────────────

macro_rules! with_kem {
    ($set:expr, $m:ident => $body:expr) => {
        match $set {
            Set::MlKem512 => {
                use kem::ml_kem_512 as $m;
                $body
            }
            Set::MlKem768 => {
                use kem::ml_kem_768 as $m;
                $body
            }
            Set::MlKem1024 => {
                use kem::ml_kem_1024 as $m;
                $body
            }
            _ => Err(Error::UnknownSet),
        }
    };
}

/// ML-KEM key generation from a 64-byte seed d ‖ z (FIPS 203
/// `ML-KEM.KeyGen_internal`). The seed is a valid way to store the key.
pub fn kem_keygen_from_seed(
    set: Set,
    seed: &[u8],
    ek: &mut [u8],
    dk: &mut [u8],
) -> Result<(), Error> {
    let seed: &[u8; 64] = exact_ref(seed)?;
    with_kem!(set, m => {
        let ek: &mut [u8; m::EK_BYTES] = exact(ek)?;
        let dk_out: &mut [u8; m::DK_BYTES] = exact(dk)?;
        let mut d = Zeroizing::new([0u8; 32]);
        let mut z = Zeroizing::new([0u8; 32]);
        d.copy_from_slice(&seed[..32]);
        z.copy_from_slice(&seed[32..]);
        let (e, mut k) = m::keygen_derand(&d, &z);
        ek.copy_from_slice(&e);
        dk_out.copy_from_slice(&k);
        k.zeroize();
        Ok(())
    })
}

/// ML-KEM key generation with a seed from the operating system's CSPRNG
/// (FIPS 203 `ML-KEM.KeyGen`).
pub fn kem_keygen(set: Set, ek: &mut [u8], dk: &mut [u8]) -> Result<(), Error> {
    if !is_kem(set) {
        return Err(Error::UnknownSet);
    }
    let seed = random::<64>()?;
    kem_keygen_from_seed(set, &seed[..], ek, dk)
}

/// ML-KEM encapsulation with fresh randomness (FIPS 203 `ML-KEM.Encaps`,
/// including the encapsulation-key check of section 7.2).
pub fn kem_encaps(set: Set, ek: &[u8], ct: &mut [u8], ss: &mut [u8]) -> Result<(), Error> {
    with_kem!(set, m => {
        let ct: &mut [u8; m::CT_BYTES] = exact(ct)?;
        let ss: &mut [u8; kem::SS_BYTES] = exact(ss)?;
        let (c, mut k) = m::encaps(ek)?;
        ct.copy_from_slice(&c);
        ss.copy_from_slice(&k);
        k.zeroize();
        Ok(())
    })
}

/// ML-KEM decapsulation (FIPS 203 `ML-KEM.Decaps`, including the
/// decapsulation-key check of section 7.3). A ciphertext of the right length
/// is never an error: a tampered one gives the implicit-rejection key.
pub fn kem_decaps(set: Set, dk: &[u8], ct: &[u8], ss: &mut [u8]) -> Result<(), Error> {
    with_kem!(set, m => {
        let ss: &mut [u8; kem::SS_BYTES] = exact(ss)?;
        let mut k = m::decaps(dk, ct)?;
        ss.copy_from_slice(&k);
        k.zeroize();
        Ok(())
    })
}

/// The FIPS 203 section 7.2 check of an encapsulation key.
pub fn kem_check_encapsulation_key(set: Set, ek: &[u8]) -> Result<(), Error> {
    with_kem!(set, m => Ok(m::check_encapsulation_key(ek)?))
}

/// The FIPS 203 section 7.3 check of a decapsulation key.
pub fn kem_check_decapsulation_key(set: Set, dk: &[u8]) -> Result<(), Error> {
    with_kem!(set, m => Ok(m::check_decapsulation_key(dk)?))
}

// ── Signatures: ML-DSA and SLH-DSA ──────────────────────────────────────────

/// Key generation from a stored seed: ξ (32 bytes) for ML-DSA, SK.seed ‖
/// SK.prf ‖ PK.seed (96 bytes) for SLH-DSA.
pub fn sig_keygen_from_seed(
    set: Set,
    seed: &[u8],
    pk: &mut [u8],
    sk: &mut [u8],
) -> Result<(), Error> {
    macro_rules! dsa_arm {
        ($m:ident) => {{
            use dsa::$m as m;
            let xi: &[u8; 32] = exact_ref(seed)?;
            m::keygen_internal_into(xi, exact(pk)?, exact(sk)?);
            Ok(())
        }};
    }
    macro_rules! slh_arm {
        ($m:ident) => {{
            use slh::$m as m;
            let seed: &[u8; 96] = exact_ref(seed)?;
            let (pk, sk) = (exact(pk)?, exact(sk)?);
            let mut parts = Zeroizing::new([[0u8; 32]; 3]);
            for (i, p) in parts.iter_mut().enumerate() {
                p.copy_from_slice(&seed[32 * i..32 * (i + 1)]);
            }
            m::keygen_internal_into(&parts[0], &parts[1], &parts[2], pk, sk);
            Ok(())
        }};
    }
    match set {
        Set::MlDsa65 => dsa_arm!(ml_dsa_65),
        Set::MlDsa87 => dsa_arm!(ml_dsa_87),
        Set::SlhDsaShake256s => slh_arm!(slh_dsa_shake_256s),
        Set::SlhDsaShake256f => slh_arm!(slh_dsa_shake_256f),
        _ => Err(Error::UnknownSet),
    }
}

/// Key generation with a seed from the operating system's CSPRNG
/// (FIPS 204 `ML-DSA.KeyGen`, FIPS 205 `slh_keygen`).
pub fn sig_keygen(set: Set, pk: &mut [u8], sk: &mut [u8]) -> Result<(), Error> {
    match set {
        Set::MlDsa65 | Set::MlDsa87 => {
            let seed = random::<32>()?;
            sig_keygen_from_seed(set, &seed[..], pk, sk)
        }
        Set::SlhDsaShake256s | Set::SlhDsaShake256f => {
            let seed = random::<96>()?;
            sig_keygen_from_seed(set, &seed[..], pk, sk)
        }
        _ => Err(Error::UnknownSet),
    }
}

/// Pure signing with a context string of at most 255 bytes (FIPS 204
/// `ML-DSA.Sign`, FIPS 205 `slh_sign`). `deterministic` selects the
/// deterministic variant; otherwise the hedged variant draws fresh
/// randomness from the operating system, which is the default the
/// standards recommend.
pub fn sig_sign(
    set: Set,
    sk: &[u8],
    msg: &[u8],
    ctx: &[u8],
    deterministic: bool,
    sig: &mut [u8],
) -> Result<(), Error> {
    macro_rules! dsa_arm {
        ($m:ident) => {{
            use dsa::$m as m;
            let out: &mut [u8; m::SIG_BYTES] = exact(sig)?;
            let s = if deterministic {
                m::sign(sk, msg, ctx, &[0u8; 32])?
            } else {
                let rnd = random::<32>()?;
                m::sign(sk, msg, ctx, &rnd)?
            };
            out.copy_from_slice(&s);
            Ok(())
        }};
    }
    macro_rules! slh_arm {
        ($m:ident) => {{
            use slh::$m as m;
            let out: &mut [u8; m::SIG_BYTES] = exact(sig)?;
            if deterministic {
                m::sign_into(sk, msg, ctx, None, out)?;
            } else {
                let addrnd = random::<32>()?;
                m::sign_into(sk, msg, ctx, Some(&addrnd), out)?;
            }
            Ok(())
        }};
    }
    match set {
        Set::MlDsa65 => dsa_arm!(ml_dsa_65),
        Set::MlDsa87 => dsa_arm!(ml_dsa_87),
        Set::SlhDsaShake256s => slh_arm!(slh_dsa_shake_256s),
        Set::SlhDsaShake256f => slh_arm!(slh_dsa_shake_256f),
        _ => Err(Error::UnknownSet),
    }
}

/// Pure verification (FIPS 204 `ML-DSA.Verify`, FIPS 205 `slh_verify`).
/// `Err(Error::Verify)` if the signature does not verify;
/// `Err(Error::Length)` for a key or signature of the wrong size, and
/// `Err(Error::Context)` for a context string over 255 bytes.
pub fn sig_verify(set: Set, pk: &[u8], msg: &[u8], ctx: &[u8], sig: &[u8]) -> Result<(), Error> {
    if is_kem(set) {
        return Err(Error::UnknownSet);
    }
    let z = set.sizes();
    if pk.len() != z.public_key || sig.len() != z.ciphertext_or_signature {
        return Err(Error::Length);
    }
    if ctx.len() > 255 {
        return Err(Error::Context);
    }
    let ok = match set {
        Set::MlDsa65 => dsa::ml_dsa_65::verify(pk, msg, ctx, sig),
        Set::MlDsa87 => dsa::ml_dsa_87::verify(pk, msg, ctx, sig),
        Set::SlhDsaShake256s => slh::slh_dsa_shake_256s::verify(pk, msg, ctx, sig),
        Set::SlhDsaShake256f => slh::slh_dsa_shake_256f::verify(pk, msg, ctx, sig),
        _ => return Err(Error::UnknownSet),
    };
    if ok {
        Ok(())
    } else {
        Err(Error::Verify)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: [Set; 7] = [
        Set::MlKem512,
        Set::MlKem768,
        Set::MlKem1024,
        Set::MlDsa65,
        Set::MlDsa87,
        Set::SlhDsaShake256s,
        Set::SlhDsaShake256f,
    ];

    #[test]
    fn ids_round_trip() {
        for s in ALL {
            assert_eq!(Set::from_id(s as u32), Some(s));
        }
        assert_eq!(Set::from_id(7), None);
    }

    #[test]
    fn kem_round_trip_and_errors() {
        for set in &ALL[..3] {
            let z = set.sizes();
            let (mut ek, mut dk) = (vec![0; z.public_key], vec![0; z.secret_key]);
            kem_keygen(*set, &mut ek, &mut dk).unwrap();
            let (mut ct, mut ss, mut ss2) = (vec![0; z.ciphertext_or_signature], [0; 32], [0; 32]);
            kem_encaps(*set, &ek, &mut ct, &mut ss).unwrap();
            kem_decaps(*set, &dk, &ct, &mut ss2).unwrap();
            assert_eq!(ss, ss2);
            kem_check_encapsulation_key(*set, &ek).unwrap();
            kem_check_decapsulation_key(*set, &dk).unwrap();
            // seeded keygen is deterministic
            let seed = [7u8; 64];
            let (mut a, mut b) = (ek.clone(), dk.clone());
            kem_keygen_from_seed(*set, &seed, &mut ek, &mut dk).unwrap();
            kem_keygen_from_seed(*set, &seed, &mut a, &mut b).unwrap();
            assert_eq!((ek.clone(), dk.clone()), (a, b));
            // wrong lengths and wrong family
            assert_eq!(
                kem_encaps(*set, &ek[1..], &mut ct, &mut ss),
                Err(Error::Length)
            );
            assert_eq!(
                kem_encaps(*set, &ek, &mut ct[1..], &mut ss),
                Err(Error::Length)
            );
            assert_eq!(kem_decaps(*set, &dk, &ct, &mut ss[1..]), Err(Error::Length));
            assert_eq!(
                kem_keygen_from_seed(*set, &seed[1..], &mut ek, &mut dk),
                Err(Error::Length)
            );
            let mut bad = ek.clone();
            bad[0] = 0xff;
            bad[1] |= 0x0f;
            assert_eq!(
                kem_check_encapsulation_key(*set, &bad),
                Err(Error::InvalidKey)
            );
            assert_eq!(sig_keygen(*set, &mut ek, &mut dk), Err(Error::UnknownSet));
        }
    }

    /// The seeded outputs that `bindings/kat.json` pins (as SHA-256 digests,
    /// checked by every language's tests) are the core library's own: the
    /// dispatch layer adds nothing and reorders nothing.
    #[test]
    fn seeded_outputs_are_the_core_librarys() {
        let seed = |n: usize| (0..n).map(|i| i as u8).collect::<Vec<u8>>();
        let (msg, ctx) = (b"moduletto".as_slice(), b"kat".as_slice());
        macro_rules! kem_case {
            ($set:expr, $m:ident) => {{
                let s = seed(64);
                let (ek0, dk0) = kem::$m::keygen_derand(
                    s[..32].try_into().unwrap(),
                    s[32..].try_into().unwrap(),
                );
                let z = $set.sizes();
                let (mut ek, mut dk) = (vec![0; z.public_key], vec![0; z.secret_key]);
                kem_keygen_from_seed($set, &s, &mut ek, &mut dk).unwrap();
                assert_eq!((&ek0[..], &dk0[..]), (&ek[..], &dk[..]));
            }};
        }
        kem_case!(Set::MlKem512, ml_kem_512);
        kem_case!(Set::MlKem768, ml_kem_768);
        kem_case!(Set::MlKem1024, ml_kem_1024);
        macro_rules! sig_case {
            ($set:expr, $core:expr) => {{
                let z = $set.sizes();
                let s = seed(z.seed);
                let (pk0, sk0, sig0): (Vec<u8>, Vec<u8>, Vec<u8>) = $core(&s);
                let (mut pk, mut sk, mut sig) = (
                    vec![0; z.public_key],
                    vec![0; z.secret_key],
                    vec![0; z.ciphertext_or_signature],
                );
                sig_keygen_from_seed($set, &s, &mut pk, &mut sk).unwrap();
                sig_sign($set, &sk, msg, ctx, true, &mut sig).unwrap();
                assert_eq!((pk0, sk0, sig0), (pk, sk, sig), "{}", $set.name());
            }};
        }
        sig_case!(Set::MlDsa65, |s: &[u8]| {
            let (pk, sk) = dsa::ml_dsa_65::keygen_internal(s.try_into().unwrap());
            let sig = dsa::ml_dsa_65::sign(&sk, msg, ctx, &[0; 32]).unwrap();
            (pk.to_vec(), sk.to_vec(), sig.to_vec())
        });
        sig_case!(Set::MlDsa87, |s: &[u8]| {
            let (pk, sk) = dsa::ml_dsa_87::keygen_internal(s.try_into().unwrap());
            let sig = dsa::ml_dsa_87::sign(&sk, msg, ctx, &[0; 32]).unwrap();
            (pk.to_vec(), sk.to_vec(), sig.to_vec())
        });
        if cfg!(debug_assertions) {
            return; // SLH-DSA-SHAKE-256s signing takes minutes unoptimised
        }
        sig_case!(Set::SlhDsaShake256s, |s: &[u8]| {
            let (pk, sk) = slh::slh_dsa_shake_256s::keygen_internal(
                s[..32].try_into().unwrap(),
                s[32..64].try_into().unwrap(),
                s[64..].try_into().unwrap(),
            );
            let sig = slh::slh_dsa_shake_256s::sign(&sk, msg, ctx, None).unwrap();
            (pk.to_vec(), sk.to_vec(), sig)
        });
        sig_case!(Set::SlhDsaShake256f, |s: &[u8]| {
            let (pk, sk) = slh::slh_dsa_shake_256f::keygen_internal(
                s[..32].try_into().unwrap(),
                s[32..64].try_into().unwrap(),
                s[64..].try_into().unwrap(),
            );
            let sig = slh::slh_dsa_shake_256f::sign(&sk, msg, ctx, None).unwrap();
            (pk.to_vec(), sk.to_vec(), sig)
        });
    }

    #[test]
    fn signatures_round_trip_and_errors() {
        // Debug builds of SLH-DSA-SHAKE-256s sign slowly; one set of each
        // scheme suffices there.
        let sets: &[Set] = if cfg!(debug_assertions) {
            &[Set::MlDsa65, Set::MlDsa87, Set::SlhDsaShake256f]
        } else {
            &ALL[3..]
        };
        for set in sets {
            let z = set.sizes();
            let (mut pk, mut sk) = (vec![0; z.public_key], vec![0; z.secret_key]);
            sig_keygen(*set, &mut pk, &mut sk).unwrap();
            let mut sig = vec![0; z.ciphertext_or_signature];
            for det in [false, true] {
                sig_sign(*set, &sk, b"msg", b"ctx", det, &mut sig).unwrap();
                sig_verify(*set, &pk, b"msg", b"ctx", &sig).unwrap();
                assert_eq!(
                    sig_verify(*set, &pk, b"msh", b"ctx", &sig),
                    Err(Error::Verify)
                );
                assert_eq!(sig_verify(*set, &pk, b"msg", b"", &sig), Err(Error::Verify));
            }
            let mut sig2 = sig.clone();
            sig_sign(*set, &sk, b"msg", b"ctx", true, &mut sig2).unwrap();
            assert_eq!(sig, sig2, "deterministic signing repeats");
            assert_eq!(
                sig_sign(*set, &sk, b"m", &[0; 256], false, &mut sig),
                Err(Error::Context)
            );
            assert_eq!(
                sig_verify(*set, &pk, b"m", &[0; 256], &sig),
                Err(Error::Context)
            );
            assert_eq!(
                sig_sign(*set, &sk, b"m", b"", false, &mut sig[1..]),
                Err(Error::Length)
            );
            assert_eq!(
                sig_verify(*set, &pk, b"msg", b"ctx", &sig[1..]),
                Err(Error::Length)
            );
            assert_eq!(
                sig_verify(*set, &pk[1..], b"msg", b"ctx", &sig),
                Err(Error::Length)
            );
            let seed = vec![3u8; z.seed];
            let (mut a, mut b) = (pk.clone(), sk.clone());
            sig_keygen_from_seed(*set, &seed, &mut pk, &mut sk).unwrap();
            sig_keygen_from_seed(*set, &seed, &mut a, &mut b).unwrap();
            assert_eq!((pk, sk), (a, b));
            let (mut ek, mut dk) = (vec![0; 800], vec![0; 1632]);
            assert_eq!(kem_keygen(*set, &mut ek, &mut dk), Err(Error::UnknownSet));
        }
    }
}
