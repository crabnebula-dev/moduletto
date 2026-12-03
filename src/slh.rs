//! SLH-DSA (FIPS 205, the standardised SPHINCS+) as a library API: the two
//! NIST security category 5 parameter sets over SHAKE256,
//! SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f.
//!
//! The API mirrors [`crate::dsa`]: one module per parameter set, slices for
//! keys and signatures, and the randomness taken explicitly unless the
//! `getrandom` feature is enabled. A signature is tens of kilobytes, so
//! signing returns a `Vec<u8>`, or writes into a caller-owned array with
//! `sign_into`.
//!
//! | | [`slh_dsa_shake_256s`] | [`slh_dsa_shake_256f`] |
//! |---|---:|---:|
//! | NIST security category | 5 | 5 |
//! | n, h, d, h′ | 32, 64, 8, 8 | 32, 68, 17, 4 |
//! | a, k, lg w, m | 14, 22, 4, 47 | 9, 35, 4, 49 |
//! | public key `pk` | 64 | 64 |
//! | private key `sk` | 128 | 128 |
//! | signature `sig` | 29 792 | 49 856 |
//!
//! Parameters and sizes are from FIPS 205 Table 2. The "s" set has the
//! smaller signature and is slow to sign; the "f" set signs about ten times
//! faster with a larger signature. The NIST ACVP vectors in `tests/kat/`
//! validate both (see `tests/slh_kat.rs`).
//!
//! The SHA2 parameter sets (SLH-DSA-SHA2-256s/f) are not provided: this
//! crate has no SHA-512. HashSLH-DSA (Algorithms 23 and 25, the pre-hash
//! variant) is out of scope and not provided.
//!
//! # Interfaces
//!
//! * `keygen_internal(SK.seed, SK.prf, PK.seed)` is `slh_keygen_internal`
//!   (Algorithm 18). With the `getrandom` feature, `keygen()` is
//!   `slh_keygen` (Algorithm 21).
//! * `sign` and `verify` are pure `slh_sign` and `slh_verify` (Algorithms 22
//!   and 24). They take a context string of at most 255 bytes and form
//!   `M' = 0 ‖ |ctx| ‖ ctx ‖ M`.
//! * `sign_internal` and `verify_internal` are `slh_sign_internal` and
//!   `slh_verify_internal` (Algorithms 19 and 20). They take `M'` as given
//!   and need the `hazmat` feature: FIPS 205 expects them to be exposed for
//!   testing only.
//!
//! Signing takes `addrnd` from the caller: `Some` of 32 bytes from a CSPRNG
//! for the default hedged variant, or `None` for the deterministic variant,
//! which substitutes `PK.seed` (Algorithm 19 line 2). With the `getrandom`
//! feature, `sign_hedged()` draws `addrnd` from the operating system.
//!
//! # Handling of secrets
//!
//! The secrets are `SK.seed` and `SK.prf`, and every value derived from
//! `SK.seed` that the signature does not publish: the WOTS+ chain starts and
//! the FORS leaves. They enter only SHAKE256, whose permutation is a fixed
//! sequence of XOR, AND, NOT and rotations with no secret-dependent branch
//! or memory access. The values that select branches and indices (the
//! message digest, the FORS indices, the WOTS+ chain lengths, the tree
//! indices) are computed from the published randomizer `R` and from public
//! tree nodes, so they are public once the signature is.
//!
//! Keccak states are wiped inside the sponge (`src/keccak.rs`), buffers holding an
//! unpublished FORS leaf are wiped with [`zeroize`], and after key
//! generation and signing a stack scrub overwrites the region the
//! operation used, as in [`crate::dsa`]. That is a best-effort measure.
//! `keygen_internal` and `keygen()` return the private key by value as a
//! plain array, and the compiler may leave copies of it in the entry
//! point's own frames; `keygen_internal_into` writes it into storage you
//! own instead. Either way, wrap the key in [`zeroize::Zeroizing`] or wipe
//! it yourself when you are done.
//!
//! The dudect and Valgrind harnesses (`examples/ct_dudect.rs`,
//! `examples/valgrind_ct.rs`) do not cover this module. `audits/README.md`
//! records its review of 2026-12-03, by AI models only.
//!
//! SLH-DSA is stateless: unlike LMS or XMSS there is no signature counter
//! to keep. FIPS 205 bounds one key at 2⁶⁴ signatures.

#![allow(clippy::needless_range_loop)]
// Signature parts stay slices: most chunk sizes here are associated
// constants of a generic parameter, which `as_chunks` cannot take.
#![allow(clippy::chunks_exact_to_as_chunks)]

extern crate std;

use zeroize::Zeroize;

use crate::keccak::shake256;

/// Longest context string that Algorithms 22 and 24 accept.
pub const MAX_CONTEXT_BYTES: usize = 255;
/// Size of each of `SK.seed`, `SK.prf`, `PK.seed` and `addrnd`: n bytes.
pub const SEED_BYTES: usize = N;
/// Size of a public key, `PK.seed ‖ PK.root`, for both parameter sets.
pub const PK_BYTES: usize = 2 * N;
/// Size of a private key, `SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root`, for both
/// parameter sets.
pub const SK_BYTES: usize = 4 * N;

/// Why an input was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SlhError {
    /// A key had the wrong length.
    Length,
    /// The context string is longer than [`MAX_CONTEXT_BYTES`]
    /// (FIPS 205 Algorithm 22 line 1).
    Context,
    /// The operating system's random source failed (`getrandom` feature).
    Randomness,
}

impl core::fmt::Display for SlhError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            SlhError::Length => f.write_str("SLH-DSA: wrong input length"),
            SlhError::Context => f.write_str("SLH-DSA: context string longer than 255 bytes"),
            SlhError::Randomness => f.write_str("SLH-DSA: OS random source failed"),
        }
    }
}

impl std::error::Error for SlhError {}

// ── Parameters (FIPS 205 Table 2) ───────────────────────────────────────────

/// Security parameter n in bytes, the same for both category 5 sets.
const N: usize = 32;
/// Winternitz parameter w = 2^lg_w.
const LG_W: usize = 4;
const W: u32 = 1 << LG_W;
/// len₁ = ⌈8n / lg w⌉ message digits and len₂ = 3 checksum digits
/// (FIPS 205 equations 5.2 to 5.4).
const LEN1: usize = 8 * N / LG_W;
const LEN2: usize = 3;
const LEN: usize = LEN1 + LEN2;
/// The largest k (SLH-DSA-SHAKE-256f) and m, which size stack buffers.
const K_MAX: usize = 35;
const M_MAX: usize = 49;

/// The parameters that differ between the two sets. Every use is a constant
/// after monomorphisation.
trait Params {
    /// Total height h of the hypertree.
    const H: usize;
    /// Number of XMSS layers d.
    const D: usize;
    /// Height h′ = h/d of one XMSS tree.
    const HP: usize = Self::H / Self::D;
    /// Height a of one FORS tree.
    const A: usize;
    /// Number k of FORS trees.
    const K: usize;

    /// Bytes of the digest that select the FORS leaves: ⌈k·a / 8⌉.
    const MD_BYTES: usize = (Self::K * Self::A).div_ceil(8);
    /// Bytes that select the XMSS tree: ⌈(h − h′) / 8⌉.
    const TREE_BYTES: usize = (Self::H - Self::HP).div_ceil(8);
    /// Bytes that select the leaf of that tree: ⌈h′ / 8⌉.
    const LEAF_BYTES: usize = Self::HP.div_ceil(8);
    /// Digest length m.
    const M: usize = Self::MD_BYTES + Self::TREE_BYTES + Self::LEAF_BYTES;

    const FORS_SIG_BYTES: usize = Self::K * (1 + Self::A) * N;
    const XMSS_SIG_BYTES: usize = (LEN + Self::HP) * N;
    /// R ‖ SIG_FORS ‖ SIG_HT.
    const SIG_BYTES: usize = N + Self::FORS_SIG_BYTES + Self::D * Self::XMSS_SIG_BYTES;
}

/// SLH-DSA-SHAKE-256s.
struct Shake256s;
impl Params for Shake256s {
    const H: usize = 64;
    const D: usize = 8;
    const A: usize = 14;
    const K: usize = 22;
}

/// SLH-DSA-SHAKE-256f.
struct Shake256f;
impl Params for Shake256f {
    const H: usize = 68;
    const D: usize = 17;
    const A: usize = 9;
    const K: usize = 35;
}

macro_rules! parameter_set {
    ($module:ident, $name:literal, $params:ident) => {
        #[doc = concat!($name, " (FIPS 205).")]
        pub mod $module {
            use super::{Params, SlhError, MAX_CONTEXT_BYTES, SEED_BYTES};
            use std::vec::Vec;

            type P = super::$params;

            /// Size of a public key (FIPS 205 Table 2).
            pub const PK_BYTES: usize = super::PK_BYTES;
            /// Size of a private key (FIPS 205 Table 2).
            pub const SK_BYTES: usize = super::SK_BYTES;
            /// Size of a signature (FIPS 205 Table 2).
            pub const SIG_BYTES: usize = P::SIG_BYTES;

            const _: () = assert!(P::K <= super::K_MAX && P::M <= super::M_MAX);
            const _: () = assert!(P::H - P::HP <= 64 && P::HP <= 32 && P::A <= 24);

            /// FIPS 205 `slh_keygen_internal(SK.seed, SK.prf, PK.seed)`
            /// (Algorithm 18): returns `(pk, sk)`.
            ///
            /// Each seed must be 32 bytes from a CSPRNG, drawn independently.
            /// The returned `sk` is secret: wipe it when you are done with it.
            ///
            /// The arrays are returned by value, so the compiler may leave
            /// copies of `sk` in the entry point's own frames, where the
            /// stack scrub does not reach. Use [`keygen_internal_into`] to
            /// write `sk` straight into storage you own.
            pub fn keygen_internal(
                sk_seed: &[u8; SEED_BYTES],
                sk_prf: &[u8; SEED_BYTES],
                pk_seed: &[u8; SEED_BYTES],
            ) -> ([u8; PK_BYTES], [u8; SK_BYTES]) {
                let mut pk = [0u8; PK_BYTES];
                let mut sk = [0u8; SK_BYTES];
                keygen_internal_into(sk_seed, sk_prf, pk_seed, &mut pk, &mut sk);
                (pk, sk)
            }

            /// FIPS 205 `slh_keygen_internal` (Algorithm 18) into
            /// caller-owned `pk` and `sk`. Both arrays are overwritten in
            /// full, and no copy of `sk` is left on the stack above the
            /// scrubbed region.
            pub fn keygen_internal_into(
                sk_seed: &[u8; SEED_BYTES],
                sk_prf: &[u8; SEED_BYTES],
                pk_seed: &[u8; SEED_BYTES],
                pk: &mut [u8; PK_BYTES],
                sk: &mut [u8; SK_BYTES],
            ) {
                crate::dit::with_dit(|| {
                    super::keygen::<P>(sk_seed, sk_prf, pk_seed, pk, sk);
                    super::scrub_stack();
                })
            }

            /// FIPS 205 `slh_keygen()` (Algorithm 21): draws the three seeds
            /// from the operating system's CSPRNG and returns `(pk, sk)`.
            /// Requires the `getrandom` feature.
            #[cfg(feature = "getrandom")]
            pub fn keygen() -> Result<([u8; PK_BYTES], [u8; SK_BYTES]), SlhError> {
                let mut seeds = zeroize::Zeroizing::new([[0u8; SEED_BYTES]; 3]);
                for s in seeds.iter_mut() {
                    super::os_random(s)?;
                }
                Ok(keygen_internal(&seeds[0], &seeds[1], &seeds[2]))
            }

            /// FIPS 205 `slh_sign(M, ctx, SK)` (Algorithm 22) with `addrnd`
            /// supplied by the caller.
            ///
            /// Pass `Some` of 32 bytes from a CSPRNG for the hedged variant
            /// or `None` for the deterministic variant. Fails with
            /// [`SlhError::Context`] if `ctx` is longer than 255 bytes and
            /// with [`SlhError::Length`] if `sk` is not [`SK_BYTES`] long.
            pub fn sign(
                sk: &[u8],
                m: &[u8],
                ctx: &[u8],
                addrnd: Option<&[u8; SEED_BYTES]>,
            ) -> Result<Vec<u8>, SlhError> {
                let mut sig = std::vec![0u8; SIG_BYTES];
                sign_into(sk, m, ctx, addrnd, (&mut sig[..]).try_into().unwrap())?;
                Ok(sig)
            }

            /// [`sign`] into a caller-owned array, which is overwritten in
            /// full on success and left untouched on error.
            pub fn sign_into(
                sk: &[u8],
                m: &[u8],
                ctx: &[u8],
                addrnd: Option<&[u8; SEED_BYTES]>,
                sig: &mut [u8; SIG_BYTES],
            ) -> Result<(), SlhError> {
                if ctx.len() > MAX_CONTEXT_BYTES {
                    return Err(SlhError::Context);
                }
                // Algorithm 22 line 8: M' = 0 ‖ |ctx| ‖ ctx ‖ M, absorbed in
                // parts.
                let prefix = [0u8, ctx.len() as u8];
                super::sign_entry::<P>(sk, &[&prefix, ctx, m], addrnd, sig)
            }

            /// FIPS 205 `slh_sign(M, ctx, SK)` (Algorithm 22), hedged, with
            /// `addrnd` drawn from the operating system's CSPRNG. Requires
            /// the `getrandom` feature.
            #[cfg(feature = "getrandom")]
            pub fn sign_hedged(sk: &[u8], m: &[u8], ctx: &[u8]) -> Result<Vec<u8>, SlhError> {
                if ctx.len() > MAX_CONTEXT_BYTES {
                    return Err(SlhError::Context);
                }
                if sk.len() != SK_BYTES {
                    return Err(SlhError::Length);
                }
                let mut addrnd = zeroize::Zeroizing::new([0u8; SEED_BYTES]);
                super::os_random(&mut *addrnd)?;
                sign(sk, m, ctx, Some(&addrnd))
            }

            /// FIPS 205 `slh_sign_internal(M, SK, addrnd)` (Algorithm 19).
            ///
            /// `m_prime` is the formatted message M'; no context string is
            /// added. Fails with [`SlhError::Length`] if `sk` is not
            /// [`SK_BYTES`] long.
            ///
            /// Requires the `hazmat` feature. FIPS 205 section 9.2 expects this
            /// interface to be exposed for testing only: whoever controls M′
            /// can have the key sign a message that is not the pure encoding
            /// of anything, for example a HashSLH-DSA one.
            #[cfg(feature = "hazmat")]
            pub fn sign_internal(
                sk: &[u8],
                m_prime: &[u8],
                addrnd: Option<&[u8; SEED_BYTES]>,
            ) -> Result<Vec<u8>, SlhError> {
                let mut sig = std::vec![0u8; SIG_BYTES];
                super::sign_entry::<P>(sk, &[m_prime], addrnd, &mut sig)?;
                Ok(sig)
            }

            /// FIPS 205 `slh_verify(M, SIG, ctx, PK)` (Algorithm 24).
            ///
            /// The arguments come in the order `(pk, m, ctx, sig)`, as in
            /// [`crate::dsa`]. Returns `false` for a wrong-length `pk` or
            /// `sig` and for a context string longer than 255 bytes.
            pub fn verify(pk: &[u8], m: &[u8], ctx: &[u8], sig: &[u8]) -> bool {
                if ctx.len() > MAX_CONTEXT_BYTES {
                    return false;
                }
                let prefix = [0u8, ctx.len() as u8];
                super::verify::<P>(pk, &[&prefix, ctx, m], sig)
            }

            /// FIPS 205 `slh_verify_internal(M, SIG, PK)` (Algorithm 20).
            /// Returns `false` for a wrong-length `pk` or `sig`.
            ///
            /// Requires the `hazmat` feature. FIPS 205 section 9.2 expects this
            /// interface to be exposed for testing only: whoever controls M′
            /// can have a signature accepted for a message that is not the
            /// pure encoding of anything, for example a HashSLH-DSA one.
            #[cfg(feature = "hazmat")]
            pub fn verify_internal(pk: &[u8], m_prime: &[u8], sig: &[u8]) -> bool {
                super::verify::<P>(pk, &[m_prime], sig)
            }
        }
    };
}

parameter_set!(slh_dsa_shake_256s, "SLH-DSA-SHAKE-256s", Shake256s);
parameter_set!(slh_dsa_shake_256f, "SLH-DSA-SHAKE-256f", Shake256f);

#[cfg(feature = "getrandom")]
fn os_random(buf: &mut [u8]) -> Result<(), SlhError> {
    getrandom::fill(buf).map_err(|_| SlhError::Randomness)
}

/// Overwrite the stack region below the caller's frame: the same measure as
/// `dsa::scrub_stack`. The cores [`keygen`] and [`sign`] are kept out of
/// line, so their frames lie below the frame that calls this function. The
/// deepest path is the FORS tree recursion (15 frames for a = 14), each
/// frame a few hundred bytes, above one WOTS+ public key computation (about
/// 2 KiB) and the Keccak sponge; `tests/stack_scrub.rs` checks that 64 KiB
/// covers it in the release and debug profiles.
#[inline(never)]
fn scrub_stack() {
    const BYTES: usize = 64 * 1024;
    let mut buf = core::mem::MaybeUninit::<[u8; BYTES]>::uninit();
    let p = buf.as_mut_ptr() as *mut u8;
    // SAFETY: `p` points to `BYTES` writable bytes owned by this frame.
    unsafe { core::ptr::write_bytes(p, 0, BYTES) };
    core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    core::hint::black_box(p);
}

// ── Addresses (FIPS 205 section 4.2) ────────────────────────────────────────

const WOTS_HASH: u32 = 0;
const WOTS_PK: u32 = 1;
const TREE: u32 = 2;
const FORS_TREE: u32 = 3;
const FORS_ROOTS: u32 = 4;
const WOTS_PRF: u32 = 5;
const FORS_PRF: u32 = 6;

/// The 32-byte address ADRS: layer (4 bytes) ‖ tree (12) ‖ type (4) ‖ three
/// 4-byte words whose meaning depends on the type. All integers are
/// big-endian (FIPS 205 Table 1).
#[derive(Clone, Copy)]
struct Adrs([u8; 32]);

impl Adrs {
    fn new() -> Self {
        Adrs([0; 32])
    }
    fn set_layer(&mut self, layer: u32) {
        self.0[..4].copy_from_slice(&layer.to_be_bytes());
    }
    /// The tree address is 12 bytes; no parameter set needs more than 8.
    fn set_tree(&mut self, tree: u64) {
        self.0[4..8].fill(0);
        self.0[8..16].copy_from_slice(&tree.to_be_bytes());
    }
    fn set_type_and_clear(&mut self, ty: u32) {
        self.0[16..20].copy_from_slice(&ty.to_be_bytes());
        self.0[20..].fill(0);
    }
    fn set_keypair(&mut self, i: u32) {
        self.0[20..24].copy_from_slice(&i.to_be_bytes());
    }
    /// `setKeyPairAddress(other.getKeyPairAddress())`.
    fn copy_keypair(&mut self, other: &Adrs) {
        self.0[20..24].copy_from_slice(&other.0[20..24]);
    }
    /// The chain address and the tree height share a word.
    fn set_chain(&mut self, i: u32) {
        self.0[24..28].copy_from_slice(&i.to_be_bytes());
    }
    fn set_tree_height(&mut self, z: u32) {
        self.set_chain(z);
    }
    /// The hash address and the tree index share a word.
    fn set_hash(&mut self, i: u32) {
        self.0[28..].copy_from_slice(&i.to_be_bytes());
    }
    fn set_tree_index(&mut self, i: u32) {
        self.set_hash(i);
    }
    fn tree_index(&self) -> u32 {
        u32::from_be_bytes(self.0[28..].try_into().unwrap())
    }
}

// ── Hash functions (FIPS 205 section 11.1, the SHAKE instantiation) ─────────

/// F, H and T_ℓ: SHAKE256(PK.seed ‖ ADRS ‖ M, 8n). They differ only in the
/// length of M.
#[inline]
fn thash(pk_seed: &[u8], adrs: &Adrs, m: &[u8], out: &mut [u8]) {
    debug_assert_eq!(out.len(), N);
    shake256(&[pk_seed, &adrs.0, m], out);
}

/// PRF(PK.seed, SK.seed, ADRS) = SHAKE256(PK.seed ‖ ADRS ‖ SK.seed, 8n).
#[inline]
fn prf(pk_seed: &[u8], sk_seed: &[u8], adrs: &Adrs, out: &mut [u8]) {
    thash(pk_seed, adrs, sk_seed, out);
}

/// FIPS 205 Algorithm 4 (base_2^b): the first `out.len()` b-bit digits of
/// X, most significant first.
fn base_2b(x: &[u8], b: usize, out: &mut [u32]) {
    debug_assert!(b <= 24 && x.len() * 8 >= out.len() * b);
    let (mut next, mut bits, mut total) = (0usize, 0usize, 0u32);
    for o in out.iter_mut() {
        while bits < b {
            total = (total << 8) | x[next] as u32;
            next += 1;
            bits += 8;
        }
        bits -= b;
        *o = (total >> bits) & ((1 << b) - 1);
    }
}

// ── WOTS+ (FIPS 205 section 5) ──────────────────────────────────────────────

/// FIPS 205 Algorithm 5 (chain), in place: F applied `steps` times starting
/// at hash address `start`.
fn chain(x: &mut [u8], start: u32, steps: u32, pk_seed: &[u8], adrs: &mut Adrs) {
    let mut out = [0u8; N];
    for j in start..start + steps {
        adrs.set_hash(j);
        thash(pk_seed, adrs, x, &mut out);
        x.copy_from_slice(&out);
    }
    out.zeroize();
}

/// The len base-w digits that WOTS+ signs for the n-byte message M: its
/// len₁ digits followed by the len₂ digits of the checksum (Algorithm 7
/// lines 1 to 7 and Algorithm 8 lines 1 to 7).
fn wots_digits(m: &[u8]) -> [u32; LEN] {
    let mut d = [0u32; LEN];
    base_2b(m, LG_W, &mut d[..LEN1]);
    let mut csum: u32 = d[..LEN1].iter().map(|&x| W - 1 - x).sum();
    // Left-align the len₂·lg w = 12 checksum bits in two bytes.
    csum <<= (8 - (LEN2 * LG_W) % 8) % 8;
    let bytes = (csum as u16).to_be_bytes();
    base_2b(&bytes, LG_W, &mut d[LEN1..]);
    d
}

/// FIPS 205 Algorithm 6 (wots_pkGen) for the key pair named by `adrs`.
fn wots_pk_gen(sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, pk: &mut [u8]) {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.copy_keypair(adrs);
    let mut chain_adrs = *adrs;
    // Each chain runs in place from the secret start to its public end.
    let mut tmp = [0u8; LEN * N];
    for (i, x) in tmp.chunks_exact_mut(N).enumerate() {
        sk_adrs.set_chain(i as u32);
        prf(pk_seed, sk_seed, &sk_adrs, x);
        chain_adrs.set_chain(i as u32);
        chain(x, 0, W - 1, pk_seed, &mut chain_adrs);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.copy_keypair(adrs);
    thash(pk_seed, &pk_adrs, &tmp, pk);
    // The chain ends are public, but each chunk held its secret start first.
    tmp.zeroize();
}

/// FIPS 205 Algorithm 7 (wots_sign) of the n-byte message `m` into `sig`
/// (len·n bytes).
fn wots_sign(m: &[u8], sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, sig: &mut [u8]) {
    debug_assert_eq!(sig.len(), LEN * N);
    let digits = wots_digits(m);
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(WOTS_PRF);
    sk_adrs.copy_keypair(adrs);
    let mut chain_adrs = *adrs;
    for (i, x) in sig.chunks_exact_mut(N).enumerate() {
        sk_adrs.set_chain(i as u32);
        prf(pk_seed, sk_seed, &sk_adrs, x);
        chain_adrs.set_chain(i as u32);
        chain(x, 0, digits[i], pk_seed, &mut chain_adrs);
    }
}

/// FIPS 205 Algorithm 8 (wots_pkFromSig).
fn wots_pk_from_sig(sig: &[u8], m: &[u8], pk_seed: &[u8], adrs: &Adrs, pk: &mut [u8]) {
    debug_assert_eq!(sig.len(), LEN * N);
    let digits = wots_digits(m);
    let mut chain_adrs = *adrs;
    let mut tmp = [0u8; LEN * N];
    tmp.copy_from_slice(sig);
    for (i, x) in tmp.chunks_exact_mut(N).enumerate() {
        chain_adrs.set_chain(i as u32);
        chain(x, digits[i], W - 1 - digits[i], pk_seed, &mut chain_adrs);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(WOTS_PK);
    pk_adrs.copy_keypair(adrs);
    thash(pk_seed, &pk_adrs, &tmp, pk);
}

// ── XMSS (FIPS 205 section 6) ───────────────────────────────────────────────

/// FIPS 205 Algorithm 9 (xmss_node): the node at height z and index i of
/// the XMSS tree that `adrs` names by layer and tree address.
fn xmss_node(sk_seed: &[u8], i: u32, z: u32, pk_seed: &[u8], adrs: &mut Adrs, node: &mut [u8]) {
    if z == 0 {
        adrs.set_type_and_clear(WOTS_HASH);
        adrs.set_keypair(i);
        wots_pk_gen(sk_seed, pk_seed, adrs, node);
    } else {
        let mut lr = [0u8; 2 * N];
        let (l, r) = lr.split_at_mut(N);
        xmss_node(sk_seed, 2 * i, z - 1, pk_seed, adrs, l);
        xmss_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs, r);
        adrs.set_type_and_clear(TREE);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        thash(pk_seed, adrs, &lr, node);
    }
}

/// FIPS 205 Algorithm 10 (xmss_sign): the WOTS+ signature of `m` under
/// leaf `idx`, then the authentication path.
fn xmss_sign<P: Params>(
    m: &[u8],
    sk_seed: &[u8],
    idx: u32,
    pk_seed: &[u8],
    adrs: &mut Adrs,
    sig: &mut [u8],
) {
    debug_assert_eq!(sig.len(), P::XMSS_SIG_BYTES);
    let (wots, auth) = sig.split_at_mut(LEN * N);
    for (j, node) in auth.chunks_exact_mut(N).enumerate() {
        let k = (idx >> j) ^ 1;
        xmss_node(sk_seed, k, j as u32, pk_seed, adrs, node);
    }
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    wots_sign(m, sk_seed, pk_seed, adrs, wots);
}

/// FIPS 205 Algorithm 11 (xmss_pkFromSig).
fn xmss_pk_from_sig<P: Params>(
    idx: u32,
    sig: &[u8],
    m: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    root: &mut [u8; N],
) {
    debug_assert_eq!(sig.len(), P::XMSS_SIG_BYTES);
    let (wots, auth) = sig.split_at(LEN * N);
    adrs.set_type_and_clear(WOTS_HASH);
    adrs.set_keypair(idx);
    wots_pk_from_sig(wots, m, pk_seed, adrs, root);
    adrs.set_type_and_clear(TREE);
    adrs.set_tree_index(idx);
    climb(auth, idx, pk_seed, adrs, root);
}

/// The shared loop of Algorithms 11 and 17: hash `node` with each
/// authentication-path entry up to the root. `adrs` holds the node's tree
/// index; bit k of `idx` says whether the node is a right child at height k.
fn climb(auth: &[u8], idx: u32, pk_seed: &[u8], adrs: &mut Adrs, node: &mut [u8; N]) {
    let mut lr = [0u8; 2 * N];
    for (k, sibling) in auth.chunks_exact(N).enumerate() {
        adrs.set_tree_height(k as u32 + 1);
        let index = adrs.tree_index();
        if (idx >> k) & 1 == 0 {
            adrs.set_tree_index(index / 2);
            lr[..N].copy_from_slice(node);
            lr[N..].copy_from_slice(sibling);
        } else {
            adrs.set_tree_index((index - 1) / 2);
            lr[..N].copy_from_slice(sibling);
            lr[N..].copy_from_slice(node);
        }
        thash(pk_seed, adrs, &lr, node);
    }
}

// ── Hypertree (FIPS 205 section 7) ──────────────────────────────────────────

/// FIPS 205 Algorithm 12 (ht_sign).
fn ht_sign<P: Params>(
    m: &[u8; N],
    sk_seed: &[u8],
    pk_seed: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    sig: &mut [u8],
) {
    debug_assert_eq!(sig.len(), P::D * P::XMSS_SIG_BYTES);
    let mut adrs = Adrs::new();
    let (mut tree, mut leaf) = (idx_tree, idx_leaf);
    let mut root = *m;
    for (j, layer_sig) in sig.chunks_exact_mut(P::XMSS_SIG_BYTES).enumerate() {
        if j > 0 {
            leaf = (tree & ((1 << P::HP) - 1)) as u32;
            tree >>= P::HP;
        }
        adrs.set_layer(j as u32);
        adrs.set_tree(tree);
        xmss_sign::<P>(&root, sk_seed, leaf, pk_seed, &mut adrs, layer_sig);
        if j + 1 < P::D {
            let signed = root;
            xmss_pk_from_sig::<P>(leaf, layer_sig, &signed, pk_seed, &mut adrs, &mut root);
        }
    }
}

/// FIPS 205 Algorithm 13 (ht_verify).
fn ht_verify<P: Params>(
    m: &[u8; N],
    sig: &[u8],
    pk_seed: &[u8],
    idx_tree: u64,
    idx_leaf: u32,
    pk_root: &[u8],
) -> bool {
    debug_assert_eq!(sig.len(), P::D * P::XMSS_SIG_BYTES);
    let mut adrs = Adrs::new();
    let (mut tree, mut leaf) = (idx_tree, idx_leaf);
    let mut node = *m;
    for (j, layer_sig) in sig.chunks_exact(P::XMSS_SIG_BYTES).enumerate() {
        if j > 0 {
            leaf = (tree & ((1 << P::HP) - 1)) as u32;
            tree >>= P::HP;
        }
        adrs.set_layer(j as u32);
        adrs.set_tree(tree);
        let signed = node;
        xmss_pk_from_sig::<P>(leaf, layer_sig, &signed, pk_seed, &mut adrs, &mut node);
    }
    node[..] == *pk_root
}

// ── FORS (FIPS 205 section 8) ───────────────────────────────────────────────

/// FIPS 205 Algorithm 14 (fors_skGen): the secret leaf value at `idx`.
fn fors_sk_gen(sk_seed: &[u8], pk_seed: &[u8], adrs: &Adrs, idx: u32, out: &mut [u8]) {
    let mut sk_adrs = *adrs;
    sk_adrs.set_type_and_clear(FORS_PRF);
    sk_adrs.copy_keypair(adrs);
    sk_adrs.set_tree_index(idx);
    prf(pk_seed, sk_seed, &sk_adrs, out);
}

/// FIPS 205 Algorithm 15 (fors_node). The leaf value is secret unless the
/// signature reveals it, so its buffer is wiped.
fn fors_node(sk_seed: &[u8], i: u32, z: u32, pk_seed: &[u8], adrs: &mut Adrs, node: &mut [u8]) {
    if z == 0 {
        let mut sk = [0u8; N];
        fors_sk_gen(sk_seed, pk_seed, adrs, i, &mut sk);
        adrs.set_tree_height(0);
        adrs.set_tree_index(i);
        thash(pk_seed, adrs, &sk, node);
        sk.zeroize();
    } else {
        let mut lr = [0u8; 2 * N];
        let (l, r) = lr.split_at_mut(N);
        fors_node(sk_seed, 2 * i, z - 1, pk_seed, adrs, l);
        fors_node(sk_seed, 2 * i + 1, z - 1, pk_seed, adrs, r);
        adrs.set_tree_height(z);
        adrs.set_tree_index(i);
        thash(pk_seed, adrs, &lr, node);
    }
}

/// FIPS 205 Algorithm 16 (fors_sign).
fn fors_sign<P: Params>(
    md: &[u8],
    sk_seed: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    sig: &mut [u8],
) {
    debug_assert_eq!(sig.len(), P::FORS_SIG_BYTES);
    let mut indices = [0u32; K_MAX];
    base_2b(md, P::A, &mut indices[..P::K]);
    for (i, tree_sig) in sig.chunks_exact_mut((1 + P::A) * N).enumerate() {
        let (sk, auth) = tree_sig.split_at_mut(N);
        let i = i as u32;
        fors_sk_gen(
            sk_seed,
            pk_seed,
            adrs,
            (i << P::A) + indices[i as usize],
            sk,
        );
        for (j, node) in auth.chunks_exact_mut(N).enumerate() {
            let s = (indices[i as usize] >> j) ^ 1;
            fors_node(
                sk_seed,
                (i << (P::A - j)) + s,
                j as u32,
                pk_seed,
                adrs,
                node,
            );
        }
    }
}

/// FIPS 205 Algorithm 17 (fors_pkFromSig).
fn fors_pk_from_sig<P: Params>(
    sig: &[u8],
    md: &[u8],
    pk_seed: &[u8],
    adrs: &mut Adrs,
    pk: &mut [u8; N],
) {
    debug_assert_eq!(sig.len(), P::FORS_SIG_BYTES);
    let mut indices = [0u32; K_MAX];
    base_2b(md, P::A, &mut indices[..P::K]);
    let mut roots = [0u8; K_MAX * N];
    let mut node = [0u8; N];
    for (i, tree_sig) in sig.chunks_exact((1 + P::A) * N).enumerate() {
        let (sk, auth) = tree_sig.split_at(N);
        adrs.set_tree_height(0);
        adrs.set_tree_index(((i as u32) << P::A) + indices[i]);
        thash(pk_seed, adrs, sk, &mut node);
        climb(auth, indices[i], pk_seed, adrs, &mut node);
        roots[i * N..(i + 1) * N].copy_from_slice(&node);
    }
    let mut pk_adrs = *adrs;
    pk_adrs.set_type_and_clear(FORS_ROOTS);
    pk_adrs.copy_keypair(adrs);
    thash(pk_seed, &pk_adrs, &roots[..P::K * N], pk);
}

// ── SLH-DSA (FIPS 205 section 9) ────────────────────────────────────────────

/// FIPS 205 Algorithm 18 (slh_keygen_internal) into `pk` and `sk`.
///
/// Kept out of line so that its frame lies below the frame that calls
/// [`scrub_stack`].
#[inline(never)]
fn keygen<P: Params>(
    sk_seed: &[u8; N],
    sk_prf: &[u8; N],
    pk_seed: &[u8; N],
    pk: &mut [u8; PK_BYTES],
    sk: &mut [u8; SK_BYTES],
) {
    let mut adrs = Adrs::new();
    adrs.set_layer(P::D as u32 - 1);
    let mut root = [0u8; N];
    xmss_node(sk_seed, 0, P::HP as u32, pk_seed, &mut adrs, &mut root);
    pk[..N].copy_from_slice(pk_seed);
    pk[N..].copy_from_slice(&root);
    sk[..N].copy_from_slice(sk_seed);
    sk[N..2 * N].copy_from_slice(sk_prf);
    sk[2 * N..].copy_from_slice(&pk[..]);
}

/// H_msg (FIPS 205 section 11.1) and the split of its output (Algorithm 19
/// lines 6 to 10): `(md, idx_tree, idx_leaf)`, with md in the first
/// `P::MD_BYTES` bytes of the returned buffer.
fn message_digest<P: Params>(
    r: &[u8],
    pk_seed: &[u8],
    pk_root: &[u8],
    m: &[&[u8]],
) -> ([u8; M_MAX], u64, u32) {
    debug_assert!(m.len() <= 3);
    let mut parts: [&[u8]; 6] = [r, pk_seed, pk_root, &[], &[], &[]];
    parts[3..3 + m.len()].copy_from_slice(m);
    let mut digest = [0u8; M_MAX];
    shake256(&parts[..3 + m.len()], &mut digest[..P::M]);

    let tree_bytes = &digest[P::MD_BYTES..P::MD_BYTES + P::TREE_BYTES];
    let leaf_bytes = &digest[P::MD_BYTES + P::TREE_BYTES..P::M];
    let to_int = |b: &[u8]| b.iter().fold(0u64, |acc, &x| (acc << 8) | x as u64);
    // mod 2^(h − h′), which is the whole u64 for SLH-DSA-SHAKE-256f.
    let tree_bits = (P::H - P::HP) as u32;
    let idx_tree = to_int(tree_bytes) & u64::MAX.checked_shr(64 - tree_bits).unwrap_or(0);
    let idx_leaf = (to_int(leaf_bytes) & ((1 << P::HP) - 1)) as u32;
    (digest, idx_tree, idx_leaf)
}

/// Length check, DIT, the signing core and the stack scrub.
fn sign_entry<P: Params>(
    sk: &[u8],
    m: &[&[u8]],
    addrnd: Option<&[u8; N]>,
    sig: &mut [u8],
) -> Result<(), SlhError> {
    if sk.len() != SK_BYTES {
        return Err(SlhError::Length);
    }
    crate::dit::with_dit(|| {
        sign::<P>(sk, m, addrnd, sig);
        scrub_stack();
    });
    Ok(())
}

/// FIPS 205 Algorithm 19 (slh_sign_internal) into `sig`, with M given in
/// parts so that Algorithm 22's prefix needs no copy of the message.
///
/// Kept out of line so that its frame lies below the frame that calls
/// [`scrub_stack`].
#[inline(never)]
fn sign<P: Params>(sk: &[u8], m: &[&[u8]], addrnd: Option<&[u8; N]>, sig: &mut [u8]) {
    debug_assert_eq!(sig.len(), P::SIG_BYTES);
    debug_assert!(m.len() <= 3);
    let (sk_seed, rest) = sk.split_at(N);
    let (sk_prf, rest) = rest.split_at(N);
    let (pk_seed, pk_root) = rest.split_at(N);
    let (r, rest) = sig.split_at_mut(N);
    let (sig_fors, sig_ht) = rest.split_at_mut(P::FORS_SIG_BYTES);

    // Lines 2 to 4: opt_rand is addrnd, or PK.seed for the deterministic
    // variant. R = PRF_msg(SK.prf, opt_rand, M) = SHAKE256(SK.prf ‖
    // opt_rand ‖ M, 8n).
    let opt_rand: &[u8] = match addrnd {
        Some(a) => a,
        None => pk_seed,
    };
    let mut parts: [&[u8]; 5] = [sk_prf, opt_rand, &[], &[], &[]];
    parts[2..2 + m.len()].copy_from_slice(m);
    shake256(&parts[..2 + m.len()], r);

    // Lines 6 to 10.
    let (digest, idx_tree, idx_leaf) = message_digest::<P>(r, pk_seed, pk_root, m);
    let md = &digest[..P::MD_BYTES];

    // Lines 11 to 17.
    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_keypair(idx_leaf);
    fors_sign::<P>(md, sk_seed, pk_seed, &mut adrs, sig_fors);
    let mut pk_fors = [0u8; N];
    fors_pk_from_sig::<P>(sig_fors, md, pk_seed, &mut adrs, &mut pk_fors);
    ht_sign::<P>(&pk_fors, sk_seed, pk_seed, idx_tree, idx_leaf, sig_ht);
}

/// FIPS 205 Algorithm 20 (slh_verify_internal), with the length checks of
/// its line 1 and of the public key. Everything here is public.
fn verify<P: Params>(pk: &[u8], m: &[&[u8]], sig: &[u8]) -> bool {
    if pk.len() != PK_BYTES || sig.len() != P::SIG_BYTES {
        return false;
    }
    let (pk_seed, pk_root) = pk.split_at(N);
    let (r, rest) = sig.split_at(N);
    let (sig_fors, sig_ht) = rest.split_at(P::FORS_SIG_BYTES);

    let (digest, idx_tree, idx_leaf) = message_digest::<P>(r, pk_seed, pk_root, m);
    let md = &digest[..P::MD_BYTES];

    let mut adrs = Adrs::new();
    adrs.set_tree(idx_tree);
    adrs.set_type_and_clear(FORS_TREE);
    adrs.set_keypair(idx_leaf);
    let mut pk_fors = [0u8; N];
    fors_pk_from_sig::<P>(sig_fors, md, pk_seed, &mut adrs, &mut pk_fors);
    ht_verify::<P>(&pk_fors, sig_ht, pk_seed, idx_tree, idx_leaf, pk_root)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// FIPS 205 Table 2: m, the derived lengths and the signature sizes.
    #[test]
    fn derived_parameters_match_table_2() {
        assert_eq!((LEN1, LEN2, LEN), (64, 3, 67));
        assert_eq!((Shake256s::HP, Shake256s::M), (8, 47));
        assert_eq!((Shake256f::HP, Shake256f::M), (4, 49));
        assert_eq!(Shake256s::SIG_BYTES, 29_792);
        assert_eq!(Shake256f::SIG_BYTES, 49_856);
        assert_eq!((PK_BYTES, SK_BYTES), (64, 128));
    }

    /// Algorithm 4 against a bit-at-a-time reading.
    #[test]
    fn base_2b_matches_bit_string() {
        let x: [u8; 40] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x9d) ^ 0x5a);
        let bit = |n: usize| (x[n / 8] >> (7 - n % 8)) as u32 & 1;
        for (b, count) in [(4, 80), (9, 35), (14, 22), (8, 40), (1, 320)] {
            let mut got = std::vec![0u32; count];
            base_2b(&x, b, &mut got);
            for (i, &g) in got.iter().enumerate() {
                let want = (0..b).fold(0, |acc, t| (acc << 1) | bit(i * b + t));
                assert_eq!(g, want, "b = {b}, digit {i}");
            }
        }
    }

    /// The checksum digits make the digit sum invariant: raising any message
    /// digit lowers the checksum, which is what stops a forger from only
    /// advancing chains.
    #[test]
    fn wots_checksum() {
        assert_eq!(wots_digits(&[0xff; N])[LEN1..], [0, 0, 0]);
        // All-zero message: checksum 64·15 = 960 = 0x3c0.
        assert_eq!(wots_digits(&[0; N])[LEN1..], [0x3, 0xc, 0x0]);
        let m: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(37));
        let d = wots_digits(&m);
        assert_eq!((d[0], d[1], d[2], d[3]), (0, 0, 2, 5));
        let csum = (d[LEN1] << 8) | (d[LEN1 + 1] << 4) | d[LEN1 + 2];
        assert_eq!(csum + d[..LEN1].iter().sum::<u32>(), 15 * LEN1 as u32);
    }

    /// WOTS+ and XMSS: a signature leads back to the node that key
    /// generation computes, for every digit value and both child positions.
    #[test]
    fn wots_and_xmss_signatures_lead_to_the_root() {
        let (sk_seed, pk_seed) = ([0x17u8; N], [0x42u8; N]);
        let m: [u8; N] = core::array::from_fn(|i| (i as u8).wrapping_mul(0x11) ^ (i as u8 >> 3));
        let mut adrs = Adrs::new();
        adrs.set_layer(3);
        adrs.set_tree(0x0123_4567_89ab_cdef);
        let mut root = [0u8; N];
        xmss_node(sk_seed.as_slice(), 0, 4, &pk_seed, &mut adrs, &mut root);
        for idx in [0u32, 5, 10, 15] {
            let mut sig = [0u8; Shake256f::XMSS_SIG_BYTES];
            xmss_sign::<Shake256f>(&m, &sk_seed, idx, &pk_seed, &mut adrs, &mut sig);
            let mut got = [0u8; N];
            xmss_pk_from_sig::<Shake256f>(idx, &sig, &m, &pk_seed, &mut adrs, &mut got);
            assert_eq!(got, root, "leaf {idx}");
            let mut other = m;
            other[7] ^= 0x10;
            xmss_pk_from_sig::<Shake256f>(idx, &sig, &other, &pk_seed, &mut adrs, &mut got);
            assert_ne!(got, root, "leaf {idx}, other message");
        }
    }
}
