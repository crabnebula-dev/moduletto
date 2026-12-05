# Moduletto Native Smart

Moduletto is a post-quantum cryptography library in pure Rust. It provides
ML-KEM key encapsulation (FIPS 203), ML-DSA lattice signatures (FIPS 204) and
SLH-DSA hash-based signatures (FIPS 205, the standardised SPHINCS+), on top of
its own modular arithmetic and NTT. CI runs the NIST ACVP vectors against
every parameter set.

- **A safe Rust API.** The library has no C code, and calling the `kem`,
  `dsa` and `slh` modules needs no `unsafe`. Inside the library, `unsafe` is
  limited to the NEON and SHA3 intrinsics, the AArch64 DIT register access,
  unchecked construction of already-reduced values, the wiping of secrets,
  optimisation barriers and the optional Valgrind hooks. The dispatch layer that every language binding shares is
  `#![forbid(unsafe_code)]`.
- **WebAssembly.** The `wasm` feature compiles the same library to
  `wasm32-unknown-unknown` and exports every parameter set to JavaScript.
  [`examples/wasm_demo`](examples/wasm_demo) runs all of them in a browser.
- **Other languages.** C, Go, Python, PHP and TypeScript packages sit over
  one C ABI and a Node.js addon. Every package checks the same known answers.
  See [Language bindings](#language-bindings).
- **Hardening.** Secret-dependent paths are branchless, with an ARM64
  NEON int16 NTT for ML-KEM, the AArch64 DIT guard, and wiping of secrets with
  `zeroize`. [Security](#security) states what is checked and what is not.
- **Optional `no_std`.** The `kem`, `dsa` and `slh` modules need the `std`
  feature (on by default). The `no_std` builds provide the modular arithmetic
  and NTT only.

| NIST security category | KEM | Lattice signature | Hash-based signature |
|---|---|---|---|
| 1 | `kem::ml_kem_512` | | |
| 3 | `kem::ml_kem_768` | `dsa::ml_dsa_65` | |
| 5 | `kem::ml_kem_1024` | `dsa::ml_dsa_87` | `slh::slh_dsa_shake_256s`, `slh::slh_dsa_shake_256f` |

## ML-KEM API

`moduletto::kem::ml_kem_512`, `moduletto::kem::ml_kem_768` and
`moduletto::kem::ml_kem_1024` (feature `std`, on by default) have the same
functions:

```rust
use moduletto::kem::ml_kem_768;

// d, z and m come from a CSPRNG; the crate has no RNG dependency.
let (ek, dk) = ml_kem_768::keygen_derand(&d, &z);
let (c, k_sender) = ml_kem_768::encaps_derand(&ek, &m)?; // checks ek (FIPS 203 7.2)
let k_receiver = ml_kem_768::decaps(&dk, &c)?;            // checks dk (FIPS 203 7.3)
assert_eq!(k_sender, k_receiver);
```

`tests/kem_kat.rs` runs the NIST ACVP vectors for all three parameter sets against
these entry points: 25 keyGen, 25 encapsulation and 10 decapsulation cases
each, plus 10 encapsulation-key and 10 decapsulation-key checks each.
`tests/kat/extract.mjs` regenerates the vector files from an ACVP-Server
checkout.

## ML-DSA API

`moduletto::dsa::ml_dsa_65` and `moduletto::dsa::ml_dsa_87` (feature `std`,
on by default) are pure ML-DSA (FIPS 204) with the same functions.

| | `ml_dsa_65` | `ml_dsa_87` |
|---|---:|---:|
| NIST security category | 3 | 5 |
| public key | 1952 | 2592 |
| private key | 4032 | 4896 |
| signature | 3309 | 4627 |

```rust
use moduletto::dsa::ml_dsa_65;

// xi and rnd come from a CSPRNG; rnd = [0; 32] selects deterministic signing.
let (pk, sk) = ml_dsa_65::keygen_internal(&xi);                  // Algorithm 6
let sig = ml_dsa_65::sign(&sk, b"message", b"context", &rnd)?;  // Algorithm 2
assert!(ml_dsa_65::verify(&pk, b"message", b"context", &sig));  // Algorithm 3
```

The context string may be at most 255 bytes. `sign_internal` and
`verify_internal` take the formatted message M′ (Algorithms 7 and 8). They
need the `hazmat` feature: FIPS 204 expects them to be exposed for testing
only.
`external_mu`, `sign_mu` and `verify_mu` support a message representative μ
computed elsewhere. HashML-DSA (the pre-hash variant, Algorithms 4 and 5) is
out of scope and not provided.

`tests/dsa_kat.rs` runs the NIST ACVP vectors for each parameter set: 25
keyGen cases, 90 sigGen cases and 45 sigVer cases. The sigGen cases cover the
pure, internal and external-μ interfaces, each deterministic and hedged. The
sigVer cases include 36 negative cases. The HashML-DSA groups are skipped.
The same file checks the context limit, input lengths and single-bit changes
to signatures, keys, messages and contexts.

## SLH-DSA API

`moduletto::slh::slh_dsa_shake_256s` and `moduletto::slh::slh_dsa_shake_256f`
(feature `std`, on by default) are pure SLH-DSA (FIPS 205), the standardised
SPHINCS+, in its two category 5 parameter sets over SHAKE256. Its security
rests on the hash function alone, not on lattices.

| | `slh_dsa_shake_256s` | `slh_dsa_shake_256f` |
|---|---:|---:|
| public key | 64 | 64 |
| private key | 128 | 128 |
| signature | 29 792 | 49 856 |
| signing, Apple M5 | 843 ms | 88 ms |
| verification, Apple M5 | 1.2 ms | 2.3 ms |

```rust
use moduletto::slh::slh_dsa_shake_256f;

// The three seeds come from a CSPRNG. addrnd = None selects deterministic
// signing; Some(&random32) is the hedged variant.
let (pk, sk) = slh_dsa_shake_256f::keygen_internal(&sk_seed, &sk_prf, &pk_seed); // Algorithm 18
let sig = slh_dsa_shake_256f::sign(&sk, b"message", b"context", None)?;          // Algorithm 22
assert!(slh_dsa_shake_256f::verify(&pk, b"message", b"context", &sig));          // Algorithm 24
```

`sign` returns a `Vec<u8>`; `sign_into` writes into an array you own.
`sign_internal` and `verify_internal` take the formatted message M′
(Algorithms 19 and 20) and need the `hazmat` feature, as for ML-DSA. The SHA2 parameter sets and HashSLH-DSA (the
pre-hash variant) are not provided. The timings are single runs of the
scalar Keccak, one hash at a time; the two-lane FEAT_SHA3 Keccak that ML-KEM
and ML-DSA use for sampling is not used here yet.

`tests/slh_kat.rs` runs the NIST ACVP vectors for each parameter set: 10
keyGen, 28 sigGen (external and internal, deterministic and hedged) and 28
sigVer cases, 24 of them negative. The HashSLH-DSA groups are skipped.

## Security

- **Randomness.** The `*_derand` functions take `d`, `z` and `m` from the
  caller, who must draw them from a CSPRNG. With the `getrandom` feature,
  `keygen()` and `encaps(ek)` draw them from the operating system. ML-DSA
  takes ξ and `rnd` from the caller in the same way; with `getrandom`,
  `keygen()`, `keygen_into` and `sign_hedged()` of `ml_dsa_65` and
  `ml_dsa_87` draw them from the operating system. Prefer
  `keygen_into`, which leaves no copy of the private key above the scrub.
  SLH-DSA takes its three seeds and `addrnd` from the caller; with
  `getrandom`, its `keygen()` and `sign_hedged()` draw them from the
  operating system.
- **Secrets in memory.** Seeds, noise polynomials, Keccak states and the
  re-encryption state of decapsulation are wiped with `zeroize`; the internal
  key structs wipe themselves on drop; polynomials are transformed in place
  rather than copied. After each ML-KEM operation returns, a stack scrub of
  48, 64 or 80 KiB (for ML-KEM-512, -768 and -1024) overwrites the region its frames used, so spilled registers and
  compiler temporaries are cleared too (libsodium's `sodium_stackzero`
  approach; best effort, not a guarantee). The returned decapsulation key and
  shared secret are plain arrays: wrap them in `zeroize::Zeroizing` or wipe
  them yourself. ML-DSA does the same for ρ′, K, s₁, s₂, t₀, ρ″, μ, the
  mask y, the rejected candidate signatures and the Keccak states. It
  scrubs 256 KiB of stack after key generation and signing. Measured from
  the scrubbing frame on Apple M5, ML-DSA-87 signing, the deepest path, uses
  about 91 KiB in release builds and 174 KiB in debug builds (ML-DSA-65:
  69 KiB and 132 KiB). SLH-DSA wipes the FORS leaves it does not publish and
  scrubs 64 KiB after key generation and signing. `tests/stack_scrub.rs`
  checks the coverage for every parameter set of all three schemes in both
  profiles. `keygen_internal` and `keygen()` of ML-DSA and SLH-DSA return
  the private key as a plain array. The by-value return can leave copies of
  it in frames above the scrub. `keygen_internal_into` (and for ML-DSA
  `keygen_into`) write it straight into storage you own instead.
  Verification wipes its buffers for tr, μ, w′, the w₁′ encoding and the
  recomputed c̃ (FIPS 204 section 3.6.3), and computes μ in place. It does
  not scrub the stack. Copies in callee frames, such as the Keccak
  permutation's locals, or in compiler spill slots can remain after it
  returns.
- **Timing: code shape.** Decapsulation has no secret-dependent branch,
  memory access or division. The implicit-rejection comparison and selection
  go through `subtle`, and the rounding divisions by q in message decoding and
  compression are fixed-point multiplications (the KyberSlash pattern). The
  `ct_*` operations in `modn_ct` and `ntt` are branchless by construction.
  ML-DSA key generation and signing have no secret-dependent branch, memory
  index or division either. `Decompose` and `Power2Round` are fixed-point,
  and `SampleInBall` places each ±1 with a masked pass over the polynomial.
  The four rejection checks run over every coefficient and fold into one
  bit. Three decisions are branched on. The first is whether a signing
  iteration is rejected, since FIPS 204 lets the loop count vary. The other
  two are whether a candidate in `RejBoundedPoly` or `SampleInBall` is
  rejected. This crate treats those as public, because rejected candidates
  are independent of the accepted values. The loop count dominates signing
  time, and its distribution depends on the private key, so two keys can
  differ in mean signing time. The claim is that signing time does not
  depend on secrets at a given loop count. `ExpandA` over the public seed ρ
  is variable-time, as in ML-KEM. Verification is not constant-time: it
  treats its inputs as public. In SLH-DSA the secrets (SK.seed, SK.prf, the
  WOTS+ chain starts and the unpublished FORS leaves) enter only SHAKE256;
  the branches and indices of signing depend on the message digest and on
  tree nodes, which the signature publishes.
- **Timing: hardware.** Branch-free code is constant-time only if the
  instructions are. On AArch64 that holds for the listed instructions only
  while `PSTATE.DIT` is set: on Apple M5 a dependent chain of 64-bit
  multiplies takes ~25% longer on zero operands than on random ones with DIT
  clear, and the same time with DIT set. The ML-KEM, ML-DSA and SLH-DSA
  entry points therefore run under `moduletto::dit::with_dit`, which sets the bit for the
  call and restores it (a no-op off AArch64, or where FEAT_DIT is absent).
  Wrap your own secret computations on `modn_ct`/`ntt` in `with_dit` too. On
  Apple M3 and later DIT also disables the data-memory-dependent prefetcher
  (GoFetch).
- **Timing: verification.** Two checks, both configured in CI:
  `examples/ct_dudect.rs` is a [dudect](https://github.com/oreparaz/dudect)
  statistical test (Welch's t on interleaved input classes; |t| > 4.5 means a
  leak) over decapsulation valid-vs-tampered and fixed-vs-random message,
  encapsulation (each for all three ML-KEM sets), ML-DSA-65 and ML-DSA-87
  signing under two private keys at the same
  rejection-loop count (feature `ct-bench`), the NTT and the field
  operations, plus a CPU-only bench that shows the multiplier effect above
  with and without DIT.
  `examples/valgrind_ct.rs` is a ctgrind-style check: secrets are marked
  undefined for Valgrind memcheck, which reports any branch or memory address
  that depends on them (feature `valgrind-ct`, x86-64 Linux, scalar path).
  It covers ML-KEM key generation, encapsulation and decapsulation, and
  ML-DSA-65 and ML-DSA-87 key generation and signing, with rejected
  iterations included. Neither check covers SLH-DSA.
  The ML-DSA cases first passed under Valgrind in the CI constant-time job
  on 2026-10-28 (GitHub Actions run 40753126905).
  Measured ML-KEM results are in [audits/](audits/); the dudect figures
  measured while writing ML-DSA-65 are in the header of
  `examples/ct_dudect.rs`. The ML-KEM-1024 and ML-DSA-87 cases were added
  on 2026-12-03: their dudect benches ran clean on Apple M5 (|t| ≤ 2.4 in
  one run), and their Valgrind cases have run only as a smoke test, off
  x86-64 Linux, until the CI constant-time job runs them.

  ```bash
  cargo run --release --features ct-bench --example ct_dudect     # all benches once
  cargo run --release --features ct-bench --example ct_dudect -- \
    --continuous decaps_valid_vs_tampered_768
  # x86-64 Linux:
  cargo build --release --features valgrind-ct --example valgrind_ct
  valgrind --tool=memcheck --error-exitcode=1 -q target/release/examples/valgrind_ct
  ```
- **Reviews.** Security reviews and their remediation are recorded in
  [audits/](audits/). The category 5 additions of 2026-12-03 (ML-KEM-1024,
  ML-DSA-87 and the whole of `src/slh.rs`) were reviewed on
  2026-12-03 in three passes by AI models (Claude Fable 5.2, Claude
  Mythos 5.2 and Claude Opus 5.5), with no finding at medium or above. That
  is not an independent audit. Report vulnerabilities as described in
  [SECURITY.md](SECURITY.md).

## Conformance

The Kyber-512 implementation in `examples/kyber_benchmark.rs` is validated against
the **official NIST ACVP known-answer tests for ML-KEM-512 (FIPS 203)** —
60 cases covering all three operations:

| Operation | Cases | Checks |
|-----------|------:|--------|
| `keyGen` (AFT) | 25 | `(d, z)` → encapsulation and decapsulation keys, byte for byte |
| `encapsulation` (AFT) | 25 | `(ek, m)` → ciphertext and shared secret |
| `decapsulation` (VAL) | 10 | `(dk, c)` → shared secret, including modified-ciphertext cases that must yield the implicit-rejection key |

Vectors are in [tests/kat/](tests/kat/), extracted verbatim from
[usnistgov/ACVP-Server](https://github.com/usnistgov/ACVP-Server). The harness runs
on every `cargo run --release --example kyber_benchmark` and exits non-zero on any
mismatch.

All three backends are validated — 180 cases per run — through a shared
byte-level interface, so the NEON int16 path and both i64 paths are covered,
not only the one that gets benchmarked:

```
FIPS 203 KATs (NIST ACVP ML-KEM-512), all backends:
    NEON i16 NTT + inline Keccak: PASSED (25 keygen, 25 encaps, 10 decaps)
    i64 NTT + inline Keccak:      PASSED (25 keygen, 25 encaps, 10 decaps)
    i64 NTT + sha3 crate (asm):   PASSED (25 keygen, 25 encaps, 10 decaps)
```

The self-consistency check the example previously relied on — encapsulate,
decapsulate, confirm the shared secrets agree — passes for any internally coherent
scheme. Running the official vectors showed this code was implementing round-3
Kyber rather than FIPS 203 ML-KEM, plus a parameter error:

- `G(d)` instead of `G(d ‖ k)` — FIPS 203's key-generation domain separation
- encapsulation hashed `m` before use; FIPS 203 feeds it in directly
- round-3's final `KDF(K ‖ H(c))`; FIPS 203 uses `K` as the shared secret
- implicit rejection via `SHA3-256(z ‖ H(c))` instead of `J(z ‖ c)`
- the implicit-rejection seed `z` was hardcoded to zero. This is a security
  defect, not only a conformance one: a predictable `z` makes the rejection key
  computable by anyone holding the ciphertext
- η₁ = 2 where ML-KEM-512 requires η₁ = 3

All are fixed and the KATs pass. The corrections also reduced runtime: dropping
round-3's KDF removes a SHA3-256 over the full 768-byte ciphertext (six Keccak
permutations) from every encapsulation, which exceeds the added cost of η₁ = 3
noise sampling.

## Performance

The public API, as applications call it (`cargo bench --bench api`), on
Apple M5, rustc 1.98.1, release profile; Criterion medians, 95% intervals
within ±1%. These calls include the input checks, DIT, wiping and the stack
scrub:

| ML-KEM | 512 | 768 | 1024 |
|---|---:|---:|---:|
| `keygen_derand` | 5.43 µs | 8.89 µs | 13.02 µs |
| `encaps_derand` | 6.37 µs | 10.34 µs | 14.64 µs |
| `decaps` | 10.23 µs | 15.53 µs | 21.41 µs |
| **Session** | **22.0 µs** | **34.8 µs** | **49.1 µs** |

No other library was measured against this harness, so these figures make no
claim about how the library ranks against LibOQS or anyone else.

### Standalone prototype (not the library API)

The table below times `examples/kyber_benchmark.rs`, a standalone ML-KEM-512
implementation inside the example. It shares the library's NTT and hashing
ideas but has its own key generation, encapsulation and decapsulation,
without the library's input checks, DIT and wiping, so it is about 1.6×
faster than the API above. LibOQS was rebuilt and re-measured on the same
machine, in the same session, with the same 10,000-iteration methodology.
Both pass the same NIST ACVP vectors:

| Phase | Moduletto NEON i16 | LibOQS 0.16.0 | LibOQS 0.15.0 | Kyber C Reference |
|-------|:------------------:|:-------------:|:-------------:|:-----------------:|
| Key generation | **4.07 us** | 4.72 us | 5.80 us | 14.93 us |
| Encapsulation | **3.84 us** | 5.25 us | 6.60 us | 14.57 us |
| Decapsulation | **5.80 us** | 6.22 us | 8.03 us | 18.37 us |
| **Total** | **13.7–14.1 us** | 16.19 us | 20.43 us | 47.87 us |
| Sessions/sec | **~72,000** | 61,800 | 48,900 | 20,900 |

The prototype is ~1.18x faster than LibOQS 0.16.0. That compares the
prototype, not the hardened library API, with LibOQS: a like-for-like
comparison (same session, equivalent validation, randomness, wiping and
DIT settings, both through their public APIs) has not been run.

> LibOQS 0.16.0 (released 2026-07-09) is itself 1.26x faster than 0.15.0 at
> ML-KEM-512, so comparisons against the older release overstate our lead.
> The Kyber C Reference column is carried over from an earlier session and was
> not re-measured.

Library primitives (Criterion, q = 3329, n = 256):

| Operation | Variable-time | Constant-time |
|-----------|--------------:|--------------:|
| `forward_ntt` | 176 ns | 177 ns |
| `inverse_ntt` | 239 ns | 239 ns |
| `mul_ntt` | 503 ns | 504 ns |
| `poly_add` / `poly_sub` | 63 ns | 63 ns |

The constant-time transforms cost the same as the variable-time ones because they
are the same code: the kernel is branchless straight-line arithmetic with no
data-dependent branch and no conditional move, so no optimisation barrier is
required. See [BENCHMARKS.md](BENCHMARKS.md) for the measurement history.

## What's Inside

### Core (`src/`)

- **`modn.rs`** -- Generic `ModN<N>` type for modular arithmetic over any modulus < 2^31. Variable-time operations using i64 native register arithmetic (3x faster than i128).
- **`modn_ct.rs`** -- Constant-time variant of `ModN` with side-channel resistant operations, backed by `subtle` optimisation barriers (built with `core_hint_black_box`, so the barrier is a register fence rather than a stack round-trip).
- **`ntt.rs`** -- Number Theoretic Transform for `ModN<N>` polynomials (degree 256). Cooley-Tukey/Gentleman-Sande butterflies over a lazy, redundant coefficient representation, with a fully vectorised ARM64 NEON int16 backend and a portable i64 fallback. Both backends are cross-checked against each other in the test suite.
- **`dit.rs`** -- `with_dit`: runs a closure with AArch64 `PSTATE.DIT` set, so the instructions the architecture lists are data-independent in timing. Used by every ML-KEM, ML-DSA and SLH-DSA entry point.
- **`keccak.rs`** -- Keccak-f[1600], SHA-3 and SHAKE (FIPS 202), translated from XKCP, with a two-lane FEAT_SHA3 variant on AArch64. Shared by `kem`, `dsa` and `slh`.
- **`kem.rs`** -- ML-KEM-512, ML-KEM-768 and ML-KEM-1024 (FIPS 203): the NEON int16 path with inline Keccak, zeroization, stack scrub and DIT. Optional RNG-backed API behind `getrandom`.
- **`slh.rs`** -- Pure SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f (FIPS 205): WOTS+, XMSS, the hypertree and FORS over SHAKE256, the pure and internal interfaces, deterministic and hedged signing, stack scrub and DIT. Optional RNG-backed API behind `getrandom`.
- **`dsa.rs`** -- Pure ML-DSA-65 and ML-DSA-87 (FIPS 204), generic over the parameter set: a 32-bit Montgomery NTT over q = 8380417 with the FIPS 204 zetas, the pure, internal and external-μ interfaces, deterministic and hedged signing, zeroization, stack scrub and DIT. Optional RNG-backed API behind `getrandom`.
- **`valgrind.rs`** -- Valgrind client requests (poison, declassify) for the ctgrind-style check; feature `valgrind-ct`.
- **`wasm.rs`** -- Optional WebAssembly bindings via `wasm-bindgen`: ML-KEM, ML-DSA and SLH-DSA (`wasm/pq.rs`, used by `bindings/typescript`) and the arithmetic demo.
- **`bindings.rs`** -- The safe API dispatched by parameter set, shared by the WebAssembly exports, the C ABI and the Node.js addon (`bindings` feature, hidden from the docs).

### Kyber Benchmark (`examples/kyber_benchmark.rs`)

A standalone Kyber-512 KEM implementation featuring:
- **ARM64 NEON int16 NTT** -- Montgomery multiplication via `vmull_s16`/`vmovn_s32`/`vshrn_n_s32`, processing 8 coefficients per butterfly
- **Inline Keccak-f[1600]** -- Pure-Rust implementation translated from XKCP
- **SHA3-256/512, SHAKE-128/256** -- Complete hash suite for Kyber key derivation and sampling
- **Full KEM flow** -- keygen, encapsulation, decapsulation with implicit rejection (FO transform)

### Post-quantum KEM/DEM encryption (`examples/hybrid_pq_aes.rs`)

ML-KEM-512 + AES-256-GCM as an unauthenticated KEM/DEM, built on the
library's `moduletto::kem::ml_kem_512`. It shares with TLS 1.3 and Signal's
PQXDH only the idea of a KEM feeding a symmetric cipher: it has no sender or
key authentication, no classical (ECDH) contribution, and no transcript key
schedule, so it is a demonstration, not a protocol to copy (see the
example's header).

```bash
cargo run --release --example hybrid_pq_aes
```

1. ML-KEM-512 establishes a 256-bit shared secret (768-byte ciphertext); `d`,
   `z`, `m` and the GCM nonce come from the OS CSPRNG
2. AES-256-GCM encrypts arbitrary plaintext with the shared secret
3. Tamper detection: a changed AES ciphertext fails the GCM tag; a changed
   KEM ciphertext yields the implicit-rejection key, so the tag fails too
4. Seeds, decapsulation keys, shared secrets and the decrypted plaintext are
   held in `Zeroizing`; `aes-gcm`'s `zeroize` feature wipes the AES key
   schedule and GHASH state on drop. Compiler temporaries are not covered

## Usage

```rust
use moduletto::ModN;

// Kyber-512 modulus
type Mod3329 = ModN<3329>;

let a = Mod3329::new(1234);
let b = Mod3329::new(5678);
let c = a.ct_mul(b);

// Polynomial operations
use moduletto::ntt;
let mut poly = [Mod3329::zero(); 256];
// ... populate poly ...
// NTT-based polynomial multiplication available via ntt module
```

### Constant-time operations

```rust
use moduletto::{ConstantTimeOps, ModN};

type F = ModN<3329>;
// Secrets enter through `ct_new` (no division, no branch). `new` reduces
// with `%`, a variable-time divide in size-optimised and debug builds.
let a = F::ct_new(42);
let b = F::ct_new(-99);

// No data-dependent branches or memory access
let sum = a.ct_add(b);
let selected = F::ct_select(a, b, 1); // constant-time conditional
```

## Running Benchmarks

```bash
# Full Kyber-512 KEM benchmark (NEON i16 NTT on ARM64)
cargo run --release --example kyber_benchmark

# Criterion microbenchmarks for polynomial primitives
cargo bench

# no_std compatibility check
cargo test --lib --no-default-features --release

# Timing checks (see Security)
cargo run --release --features ct-bench --example ct_dudect
```

## Feature Flags

| Feature | Description |
|---------|-------------|
| `std` (default) | Standard library support; enables the `kem`, `dsa` and `slh` modules |
| `alloc` | Heap allocation + `libm` for no_std math |
| `wasm` | WebAssembly bindings via `wasm-bindgen`: ML-KEM, ML-DSA and SLH-DSA (key generation, encapsulation, signing, verification), plus the arithmetic demo. Implies `bindings`; randomness from `Crypto.getRandomValues` on wasm32-unknown-unknown |
| `bindings` | `moduletto::bindings`, the safe API dispatched by parameter-set id, for the language bindings in `bindings/` (hidden from the docs; applications use `kem`, `dsa` and `slh`). Implies `getrandom` |
| `getrandom` | `kem::*::keygen()` and `encaps(ek)`, `dsa::*::keygen()`, `keygen_into` and `sign_hedged()`, `slh::*::keygen()` and `sign_hedged()`, backed by the OS CSPRNG |
| `valgrind-ct` | Valgrind memcheck hooks for `examples/valgrind_ct.rs` (x86-64 Linux); not for production builds |
| `ct-bench` | Exposes the public ML-DSA signing-loop count to `examples/ct_dudect.rs`. Not for production |
| `hazmat` | `sign_internal` and `verify_internal` of `dsa` and `slh`, which take the formatted message M′ as given. FIPS 204 and FIPS 205 expect these to be exposed for testing only; the known-answer tests and fuzz targets use them |

```toml
# Default (std)
moduletto = "0.1"

# no_std without allocator
moduletto = { version = "0.1", default-features = false }

# no_std with allocator
moduletto = { version = "0.1", default-features = false, features = ["alloc"] }

# WebAssembly
moduletto = { version = "0.1", features = ["wasm"] }

# ML-KEM, ML-DSA and SLH-DSA with OS randomness
moduletto = { version = "0.1", features = ["getrandom"] }
```

## Language bindings

The KEM and signature APIs are also available from C, WebAssembly, Go,
Python, PHP and TypeScript, through one C ABI and the crate's own `wasm`
feature; see
[`bindings/`](bindings/README.md).

| Language | Package | Over |
|----------|---------|------|
| C | [`bindings/c`](bindings/c) (`moduletto.h`, `libmoduletto_ffi`) | the Rust library |
| Go | [`bindings/go`](bindings/go) | the C library (cgo) |
| Python | [`bindings/python`](bindings/python) | the C library (ctypes) |
| PHP | [`bindings/php`](bindings/php) | the C library (FFI) |
| TypeScript | [`bindings/typescript`](bindings/typescript), with a [WebCrypto interface](bindings/typescript/README.md#webcrypto-interface) | a native Node.js addon, or WebAssembly |

Only the safe API is exposed: key generation (random or seeded),
encapsulation, decapsulation and key checks for ML-KEM-512/768/1024; key
generation, hedged and deterministic signing, and verification for
ML-DSA-65/87 and SLH-DSA-SHAKE-256s/f. The `hazmat` interfaces are not.

## Architecture

- **ARM64 (Apple Silicon, Cortex-A)**: NEON int16 NTT for Kyber, i64 scalar for generic ModN
- **x86-64**: i64 scalar (no SIMD NTT yet)
- **WebAssembly**: Supported via `wasm` feature flag

### Why i64 for generic ModN

For moduli < 2^31, i64 is 3x faster than i128 on 64-bit platforms. i64 maps to native register width -- add/sub/mul are single instructions. i128 requires register pairs and multi-instruction sequences.

| Operation (n=256) | i64 (this) | i128 | Speedup |
|-------------------|:----------:|:----:|:-------:|
| poly_add | 63 ns | ~295 ns | 3.2x |
| poly_sub | 72 ns | ~370 ns | 3.5x |

### Why int16 for Kyber NTT

Kyber's modulus q=3329 fits in 12 bits. Using i16 coefficients with ARM64 NEON intrinsics (`int16x8_t`) processes 8 coefficients per vector instruction. Montgomery multiplication (`fqmul`) uses `vmull_s16` -> `vmovn_s32` -> `vshrn_n_s32` to compute `a*b*R^{-1} mod q` entirely in NEON registers.

## Formal Verification (`proofs/`)

The Rocq 9.1 proofs establish properties of hand-written mathematical
models (over the integers) of selected formulas: the Barrett reductions,
the branchless addition, subtraction, select, swap and less-than, and facts
about the Kyber NTT parameters. They are not proofs about the Rust code:
there is no refinement proof linking the models to `src/`, and the Rust
implementation, the NEON (Montgomery) backend and the timing of compiled
code are **not formally verified**. The table below maps each claim to its
theorem; anything not in it is checked by tests, not proofs.

| Claim | Theorem | Scope |
|-------|---------|-------|
| Rounding Barrett reduction gives `x mod N` for `0 <= x < N^2` | `BarrettReduction.v`: `barrett_reduce_correct`, `barrett_reduce_in_range`, `barrett_kyber_correct` | Integer model with stated hypotheses |
| The portable NTT's lazy `fq_reduce` is congruent and bounded for q = 3329 | `fq_reduce_congruent`, `fq_reduce_bound`, `fq_reduce_kyber`, `lazy_mu_value` | Integer model of the portable kernel; not the ARM64 NEON Montgomery path |
| Branchless add/sub equal the branching versions, correct mod N and in range | `ModularArithmetic.v`: `ct_mod_add_equiv_vt`, `ct_mod_add_correct`, `ct_mod_sub_equiv_vt`, `ct_mod_sub_correct` | Model with the sign shift abstracted as a mask |
| Variable-time add/sub/neg and the multiplication model stay in `[0, N)`; basic identities | `vt_mod_*_correct`, `vt_mod_*_in_range`, `mod_mul_in_range`, `mod_add_*`, `mod_mul_*` | Model; constant-time negation and `ct_new` are not modelled |
| `ct_select`, `ct_swap` pick the right operand; `ct_lt` is correct on `[0, 2^62)` | `ConstantTime.v`: `ct_select_0/1/binary`, `ct_swap_0/1`, `ct_lt_correct`, `ct_lt_not` | Model |
| `ct_is_zero`, `ct_eq` | Supporting lemmas only (`lor_neg_zero`, `lor_neg_nonzero`, `xor_eq_zero`, `xor_neq_nonzero`) | The shift formula is not proved against `ct_is_zero_spec`; `ct_eq` has no model |
| zeta = 17 has order 256 mod 3329; 128^(-1) = 3303; 3329 is prime | `NTT.v`: `zeta_256_is_1`, `zeta_128_is_neg1`, `zeta_*_neq_1`, `n_inv_correct`, `kyber_q_not_div_*` | Parameter facts |
| The NTT evaluation map is additive | `ntt_additive_point` | Model of one evaluation point; no multiplication correspondence, round trip or butterfly model |

The proofs do not cover ML-DSA: its NTT over q = 8380417, the Montgomery reduction and
the `Decompose` and `Power2Round` formulas in `src/dsa.rs` are checked by
unit tests instead. Those tests compare the NTT with a schoolbook product
and with Algorithm 41 as written, and compare `Decompose` and `Power2Round`
with Algorithms 36 and 35 for every input in [0, q). SLH-DSA has no
arithmetic to prove; its unit tests check `base_2^b`, the WOTS+ checksum and
that XMSS signatures lead back to the tree root.

### Prerequisites

```bash
# macOS (Homebrew)
brew install rocq opam

# Linux (apt) — install opam, then use it for Rocq
sudo apt install opam
opam init
opam install rocq-prover
```

Requires Rocq/Coq >= 9.0 and OCaml >= 5.0.

### Running

```bash
# Compile all Coq proofs and run OCaml tests
cd proofs && make

# Coq proofs only (type-checks all theorems)
make coq

# OCaml runtime tests only (27,000+ test cases)
make ocaml

# Clean build artifacts
make clean
```

A successful `make coq` means every theorem has been machine-checked by the
Rocq kernel. The development uses no axioms and has no `Admitted` lemmas.
Build outputs (`.vo`, `.glob`, …) are not committed; `make coq` regenerates
them. CI builds the proofs and runs the OCaml harness on every push in a
Rocq 9.1 container (`proofs` job in `.github/workflows/ci.yml`).

### Coq proofs

- **`ModularArithmetic.v`** -- Models of branchless add/sub (equivalence to the branching versions, correctness mod N, range closure), variable-time negation, and algebraic properties. Constant-time negation is not modelled
- **`BarrettReduction.v`** -- Barrett reduction produces `x mod N` for inputs < N^2, with quotient approximation bounds and Kyber-3329 instantiation, over the integers
- **`ConstantTime.v`** -- Models of ct_select, ct_swap (XOR swap) and ct_lt, proved correct; supporting lemmas for ct_is_zero and ct_eq, whose formulas are not proved
- **`NTT.v`** -- Kyber parameter facts: zeta=17 has order 256 mod 3329, 128^(-1) = 3303 mod 3329, 3329 is prime; additivity of the NTT evaluation map (by induction over the coefficient list). No multiplication or round-trip theorem

### OCaml test harness

- **`test_moduletto.ml`** -- 27,000+ runtime tests validating VT/CT agreement, Barrett reduction, CT primitives, and NTT root-of-unity properties across sampled Kyber coefficient ranges

## Fuzzing (`fuzz/`)

Coverage-guided fuzzing via [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) (libFuzzer). Requires a nightly toolchain.

### Prerequisites

```bash
cargo install cargo-fuzz
rustup toolchain install nightly
```

### Running

```bash
# Run a specific target (runs until stopped with Ctrl-C)
cargo +nightly fuzz run fuzz_ct_arith

# Run for a fixed duration
cargo +nightly fuzz run fuzz_barrett -- -max_total_time=60

# List all available targets
cargo +nightly fuzz list

# Run all targets for 30 seconds each
for target in $(cargo +nightly fuzz list); do
  echo "=== $target ==="
  cargo +nightly fuzz run "$target" -- -max_total_time=30
done
```

### Fuzz targets

| Target | What it tests |
|--------|---------------|
| `fuzz_ct_arith` | CT vs VT equivalence for add/sub/mul/neg, range invariants, algebraic properties (identity, inverse, roundtrip) |
| `fuzz_barrett` | Barrett reduction correctness across six different moduli (7, 127, 251, 257, 3329, 65537) |
| `fuzz_ntt_roundtrip` | NTT -> INTT roundtrip for arbitrary polynomials, CT vs VT NTT agreement |
| `fuzz_ct_primitives` | ct_select, ct_swap, ct_eq, ct_lt: specification compliance, reflexivity, double-swap identity |
| `fuzz_poly_mul` | NTT polynomial multiplication vs schoolbook (ground truth), CT vs VT agreement |
| `fuzz_dsa_sig_decode` | ML-DSA-65 and ML-DSA-87 signature decoding (sigDecode, HintBitUnpack): arbitrary and spliced signatures verify only if they equal the real one |
| `fuzz_dsa_key_decode` | ML-DSA-65 and ML-DSA-87 key decoding: arbitrary and spliced public keys verify only if they equal the real one; spliced private keys sign deterministically without panicking |
| `fuzz_slh_sig_decode` | SLH-DSA-SHAKE-256f and -256s signature and public key decoding: arbitrary and spliced signatures and keys verify only if they equal the real ones |
| `fuzz_dsa_roundtrip` | ML-DSA-65 and ML-DSA-87 key generation, signing and verification from fuzzed ξ, rnd, context and message, across the pure, internal and external-μ interfaces |

CI (the `fuzz` job in `.github/workflows/ci.yml`) builds every target with
`nightly-2026-10-24` and runs the ML-DSA, ML-KEM and SLH-DSA targets for 30
seconds each.

Crash artifacts are saved to `fuzz/artifacts/<target>/` and can be replayed with:

```bash
cargo +nightly fuzz run fuzz_ct_arith fuzz/artifacts/fuzz_ct_arith/<crash-file>
```

## License

Licensed under either of

- Apache License, Version 2.0 ([LICENSE-APACHE](LICENSE-APACHE) or <https://www.apache.org/licenses/LICENSE-2.0>)
- MIT license ([LICENSE-MIT](LICENSE-MIT) or <https://opensource.org/licenses/MIT>)

at your option. [NOTICE](NOTICE) carries the attribution notices that the
Apache License asks redistributors to preserve, the full list of third-party
material and dependencies with their licences, the licensing history, and a
development disclosure.

Releases before this change were published under the PolyForm Noncommercial License 1.0.0.

### Contribution

Unless you explicitly state otherwise, any contribution intentionally submitted
for inclusion in the work by you, as defined in the Apache-2.0 license, shall be
dual licensed as above, without any additional terms or conditions.

### Third-party material

- The inline Keccak-f[1600] in `src/keccak.rs` is translated from the XKCP
  (eXtended Keccak Code Package), released to the public domain.
- The int16 NTT constants and structure follow the pqcrystals Kyber reference
  implementation (CC0-1.0 or Apache-2.0).
- The ML-DSA zetas are those of FIPS 204 Appendix B. The `reduce32` and
  `Decompose` formulas in `src/dsa.rs` follow the pqcrystals Dilithium
  reference implementation (CC0-1.0 or Apache-2.0).
- `src/slh.rs` was written from the pseudocode of FIPS 205 and includes no
  third-party source.
- `tests/kat/` holds NIST ACVP-Server test vectors (a US Government work).
