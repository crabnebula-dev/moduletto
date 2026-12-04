# Security audits of moduletto

Each review is recorded here with the commit it examined, the findings, what
was changed in response, and how the change was verified. Findings are fixed
in the tree before the review is published, unless the record lists them as
open.

| Date | Reviewer | Reviewed commit | Findings | Status |
|---|---|---|---|---|
| 2026-10-10 | Claude Mythos 5.1 (Anthropic) | `7440768` | 1 critical, 3 medium, 4 low, 5 informational | All remediated in the commit that adds this file |
| 2026-10-10 (follow-up) | Claude Mythos 5.1 (Anthropic) | `aeaedd9` | Timing verification: 1 hardware finding (operand-dependent multiply latency on Apple M5 without DIT) | Remediated: DIT, stack scrub, dudect and Valgrind checks in CI, proofs in CI |
| 2026-11-20 | Claude Mythos 5.2 (Anthropic) | `46754f2`, findings re-checked at `6c1ae92` | 1 medium, 3 low, 4 informational | Medium already fixed on `main` by `19a4d3a`; the three low findings remediated in `0970a00`; informational items open. Follow-up the same day: `src/dsa.rs`, `src/keccak.rs` and the `src/kem.rs` changes reviewed at `6c1ae92`, no finding above informational |
| 2026-12-03 | Claude Opus 5.5 (Anthropic), after passes by Claude Fable 5.2 and Claude Mythos 5.2 | `db09eda` | No finding at medium or above; 2 informational, 7 observations | Both informational findings fixed (`db09eda` and the commit that adds this record); observations O1 to O3 remediated in `cef8bae`, O4 to O7 open. All reviewers are AI models from one developer: read the limitation in the record |
| 2026-12-03 (external) | External reviewer, AI-assisted, with executed tests and differential comparison against OpenSSL 3.5.9 | `main` archive, matching `d60382f` | 1 medium, 5 low | All six accepted and remediated on `audit/2026-12-03-review-2` (`34a58d6` and later); a pre-existing build failure on non-Apple AArch64, found by the new CI job, fixed too; the review's wider recommendations (human review, ARM64 timing in CI) are partly open |

---

## 2026-10-10 — Review of the ML-KEM library and its constant-time layer

### Scope and method

The whole repository at commit `7440768854538b9e86657f9f66e407be1cef9b6b`
(`main`): the library (`src/`), both examples, the test suite and vectors, the
Coq proofs, the fuzz targets, CI, and the licensing and compliance documents.

Method: line-by-line reading of `src/kem.rs`, `src/modn_ct.rs`, `src/ntt.rs`,
`src/modn.rs` and `src/wasm.rs` against FIPS 203 and the pq-crystals reference;
a proof-of-concept program against the public API for the critical finding;
inspection of release-build assembly for hardware divide instructions;
`cargo audit` over the lock file; a check of commit signatures and repository
metadata. No machine-level timing measurement (dudect, ctgrind) was run.

### Findings

| # | Severity | Finding | Location (at reviewed commit) |
|---|---|---|---|
| 1 | **Critical** | Implicit-rejection mask leaks the real shared secret on tampered ciphertexts | `src/kem.rs` decaps, lines 1628–1642 |
| 2 | Medium | Hybrid example carries its own round-3 Kyber with variable-time secret arithmetic | `examples/hybrid_pq_aes.rs` |
| 3 | Medium | Secret material not wiped; serialized decapsulation key passes through a heap buffer | `src/kem.rs` |
| 4 | Medium | Documentation claims constant time is "formally verified"; one `Admitted` lemma | `README.md`, `src/lib.rs`, `src/modn_ct.rs`, `proofs/NTT.v` |
| 5 | Low | Secret-dependent division by q (KyberSlash pattern) in message decode and compression | `src/kem.rs` lines 1407, 1508; both examples |
| 6 | Low | No bound on the modulus of the generic `ModN<N>`; large N wraps silently in release | `src/modn.rs` |
| 7 | Low | `repository` field in the manifest names an unrelated project | `Cargo.toml` |
| 8 | Low | Compliance document says all commits are signed; one is not | `COMPLIANCE.md` |
| 9 | Info | Dependency audit clean (80 crates, no RustSec advisories) | `Cargo.lock` |
| 10 | Info | CI actions pinned by tag, no advisory audit, release-mode tests only | `.github/workflows/ci.yml` |
| 11 | Info | No `SECURITY.md` | repository root |
| 12 | Info | Compiled Coq artefacts and caches committed | `proofs/` |
| 13 | Info | No RNG-backed API; every integrator must wire a CSPRNG | `src/kem.rs` |

### 1. Critical — implicit rejection leaks the real shared secret

**What.** Decapsulation compared the input ciphertext with the re-encrypted
one byte by byte and accumulated a mask with `eq &= !(a ^ b).wrapping_neg()`.
That expression equals `(a ^ b) - 1`. It is all-zero only when the two bytes
differ in exactly bit 0. For any other single-byte difference the mask kept
some bits set, and the returned "rejection" key was a bit-wise blend of the
real shared secret K' and J(z ‖ c).

**Impact.** This is the oracle the Fujisaki–Okamoto transform exists to deny.
A proof of concept against ML-KEM-512 flipped one bit of ciphertext byte 0 and
observed decapsulation's output:

| Bit flipped | Output | Bits of real K leaked per byte |
|---|---|---|
| 0 | J(z ‖ c') | 0 |
| 1 | (K & 0x01) ‖ (J & 0xFE) | 1 |
| 2 | (K & 0x03) ‖ (J & 0xFC) | 2 |
| 3–6 | mask 0x07 … 0x3F | 3–6 |
| 7 | J(z ‖ c') (the flip changed the decrypted message, so rejection happened by luck) | 0 |

Two queries recover the whole session key. More seriously, an attacker who
can tell whether a derived key "works" learns the decryption of chosen
ciphertexts, which is the entry point to the published key-recovery attacks
on the underlying CPA-secure scheme. The NIST decapsulation vectors did not
catch it: their tampered ciphertexts differ in many bytes, and the AND of many
`(x − 1)` values collapses to zero. The existing test flipped bit 0, the one
value for which the idiom works.

**Fix.** The comparison and the selection now go through `subtle`:
`ConstantTimeEq::ct_eq` over each ciphertext component folds into one
`Choice`, and `u8::conditional_select` picks between K' and J(z ‖ c) with an
all-or-nothing choice behind an optimisation barrier. The same idiom in the
three backends of `examples/kyber_benchmark.rs` is replaced with an OR
accumulator and a widening negate (`((diff as u16).wrapping_neg() >> 8) as u8`).

**Verification.** `tests::implicit_rejection_is_all_or_nothing` in
`src/kem.rs` and `implicit_rejection_matches_shake256_for_every_bit` in
`tests/kem_kat.rs` flip every bit of seven byte positions, for both parameter
sets, and require the output to equal an independent SHAKE256(z ‖ c'). The
proof of concept now reports J(z ‖ c') for all eight bits. The NIST vectors
still pass for the library and for all three example backends.

### 2. Medium — hybrid example used its own round-3 Kyber

The example implemented key generation with G(seed) instead of G(d ‖ k),
hashed m before use, applied the round-3 KDF, sampled s and e with η = 2 where
ML-KEM-512 needs 3, derived z from sigma, multiplied the secret `s_hat`
through the variable-time `ModN` operators (whose multiply is a division), and
had finding 1. The README presented it as a complete hybrid system.

**Fix.** Rewritten on `moduletto::kem::ml_kem_512`. Randomness for d, z, m
and the GCM nonce comes from the OS; decapsulation keys and shared secrets are
held in `zeroize::Zeroizing`. The tamper test now flips every bit of a KEM
ciphertext byte as well as the AES ciphertext and expects an authentication
failure. The README section describes what the example now does.

### 3. Medium — secrets not wiped

**Fix.** `zeroize` added as a dependency (no default features).
`SecretKey16` wipes `s_hat` and `z` on drop. Key generation wipes the G
output, sigma and the error vector; encapsulation wipes the G output, the
randomness seed, r, e1, e2, the encoded message and the uncompressed
ciphertext; decapsulation wipes `v − s·u`, m', K' and the rejection key.
`dk_to_bytes` and `ek_to_bytes` now write into caller-owned arrays, so no
heap buffer holds the decapsulation key. Module and README documentation say
that the returned arrays are the caller's to wipe, and that compiler-made
stack copies are outside the crate's control.

### 4. Medium — overstated verification claims

**Fix.** README, `src/lib.rs` and `src/modn_ct.rs` now say the Coq proofs
establish functional correctness of the branchless formulas, that no
machine-level timing verification has been done, and that the multiply can
leak on cores without a fixed-latency multiplier. The `Admitted` lemma for NTT
additivity in `proofs/NTT.v` is now proved (induction over the index list with
generalised accumulators); `make coq` type-checks all four files with no
axioms and no `Admitted`, and the OCaml harness passes 27,185 checks.

### 5. Low — division by q on secret data

Release-build assembly for aarch64 contained no hardware divide, so LLVM was
strength-reducing the constant division at opt-level 3. That is not
guaranteed at `opt-level = "s"`/`"z"`, in debug builds, or on other backends.

**Fix.** `compress_coeff` and `msg_decode_i16` use the pq-crystals fixed-point
reciprocals (d = 10: `×1290167 >> 32`; d = 4 and message decoding:
`×80635 >> 28`). Message decoding first brings its (−q, 2q) input to [0, q)
with two masked steps. `tests::compress_matches_division` and
`tests::msg_decode_matches_division` check every input value against the
rounding division. The same change is applied in `examples/kyber_benchmark.rs`.

### 6–8. Low

- `ModN<N>` now carries a compile-time assertion that `0 < N < 2^31`,
  referenced from `new`, `zero` and `one`; a `compile_fail` doc test covers
  `N = 2^31`.
- `Cargo.toml` `repository` points at `crabnebula-dev/moduletto`.
- `COMPLIANCE.md` now says merge commits and releases are signed, and that
  contributor commits may not be.

### 9–13. Informational

- `cargo audit`: no advisories. Added dependencies: `zeroize`, optional
  `getrandom`.
- CI: actions pinned to commit SHAs; a separate `audit` job runs
  `cargo audit`; tests run in debug mode (overflow checks) as well as release,
  and with the `getrandom` feature; examples are built. `.github/dependabot.yml`
  proposes weekly dependency and action updates.
- `SECURITY.md` added, pointing to private reporting and the timelines in
  `COMPLIANCE.md`.
- Compiled Coq artefacts removed from version control and ignored; `make coq`
  regenerates them.
- `kem::*::keygen()` and `kem::*::encaps(ek)` added behind the `getrandom`
  feature, drawing d, z and m from the OS CSPRNG. `KemError::Randomness`
  reports a failed OS source.

### Residual risks and open items (as of the main review)

- Constant-time behaviour is argued from code shape, not measured. A dudect
  or ctgrind run on the release build of `decaps` would close this.
  **Addressed in the follow-up below.**
- Stack copies of secret arrays made by the compiler are not wiped.
  **Addressed in the follow-up below (stack scrub, in-place transforms).**
- The Coq proofs are not built in CI (no Rocq toolchain there).
  **Addressed in the follow-up below.**
- This review was carried out by an AI system. It found a real,
  reproducible flaw, but it is not a substitute for a human cryptographic
  review before the crate is relied on in production.

### Verification record

| Check | Result |
|---|---|
| `cargo test --release` (library, doc tests, NIST ACVP vectors, new regression tests) | pass |
| `cargo test` (debug, overflow checks on) | pass |
| `cargo test --release --features getrandom` | pass |
| no_std rlib builds, with and without `alloc` | pass |
| `cargo check --features wasm --target wasm32-unknown-unknown` | pass |
| `cargo run --release --example kyber_benchmark` (180 KAT cases over three backends, codec and sponge equivalence) | pass |
| `cargo run --release --example hybrid_pq_aes` | pass |
| `make -C proofs coq` and `make -C proofs ocaml` | pass, 0 `Admitted`, 27,185/27,185 |
| `cargo audit` | 0 advisories |
| Proof of concept (single-bit flips, ML-KEM-512) | J(z ‖ c') for all 8 bits |

---

## 2026-10-10 follow-up — timing verification, stack hygiene, proofs in CI

Requested by the operator after the main review, against commit
`aeaedd98c88b3155f2ebb9d9d80fa81815b09efb` (the remediation commit).

### Timing verification

Two checks were added and both run in CI (`constant-time` job).

**dudect** (`examples/ct_dudect.rs`, crate `dudect-bencher` 0.7): each bench
times one operation on inputs from two classes interleaved at random and
reports the maximum Welch t-statistic over the percentile-cropped
distributions. The dudect paper treats |t| > 4.5 as a detected leak.

**Valgrind, ctgrind-style** (`examples/valgrind_ct.rs`, feature
`valgrind-ct`): secret inputs are marked undefined for memcheck, which reports
any conditional jump or memory address that depends on them. The library
declassifies values that are derived from secrets but public by design (ρ,
ek, H(ek), the ciphertext). This runs on x86-64 Linux only, so it covers the
scalar int16 path and was run in CI, not on the reviewer's machine (Apple
Silicon; no Valgrind, no Docker available).

**First dudect run (Apple M5, before any change), 50 000 samples per bench:**

| Bench | max t | Verdict |
|---|---:|---|
| decaps valid vs tampered, ML-KEM-512 | −9.8 | leak detected |
| decaps valid vs tampered, ML-KEM-768 | −7.5 | leak detected |
| decaps fixed vs random message, 512 / 768 | −2.1 / −1.9 | clean |
| encaps fixed vs random message, 512 / 768 | −2.3 / +2.7 | clean |
| NTT `ct_mul_ntt`, zero vs random polynomials | +1.1 | clean |
| field `ct_*` ops, zero vs random operands | −39.9 | leak detected |

**Diagnosis.** The two signals do not come from control flow (the Valgrind
check and the code shape rule that out) but from the hardware. On AArch64,
the architecture guarantees data-independent timing for the listed
instructions only while `PSTATE.DIT` is set. A dependent chain of 64-bit
multiplies on this core, steady state:

| Operands | DIT clear | DIT set |
|---|---:|---:|
| all zero | 308 ns | 244 ns |
| all one | 263 ns | 243 ns |
| small (< 3329) | 251 ns | 243 ns |
| random | 248 ns | 242 ns |

The same experiment inside dudect (`hw_mul64_zero_vs_random`, 32 passes of a
256-multiply chain per sample): |t| = 90 with DIT clear, 1.6 with DIT set.
Setting DIT for the process and rerunning the original benches brought
decaps valid-vs-tampered to |t| = 1.4 / 1.3 and the zero-operand field ops to
1.3. The field-ops signal also vanished with a fixed random operand in place
of zeros (|t| = 1.6), which is why the harness now uses a fixed random input
by default and offers `DUDECT_FIXED=zero` for the paper's choice.

**Fix.** New module `src/dit.rs`: `with_dit(f)` reads the DIT register, sets
bit 24, runs `f`, restores the previous value; FEAT_DIT is detected once via
`is_aarch64_feature_detected!("dit")`; a plain call elsewhere. Every ML-KEM
entry point runs under it. Callers using `modn_ct`/`ntt` primitives on
secrets are told to wrap their computation the same way (README, module
docs). Cost on ML-KEM-768, with the stack scrub below included: keygen
8.29 → 8.53 µs, encaps 9.84 → 9.94 µs, decaps 14.50 → 14.74 µs.

**Final dudect run (library sets DIT; 50 000 samples per bench):**

| Bench | max t |
|---|---:|
| decaps valid vs tampered, 512 / 768 | −1.6 / +2.2 |
| decaps fixed vs random message, 512 / 768 | +1.8 / +1.7 |
| encaps fixed vs random message, 512 / 768 | −2.0 / +2.3 |
| NTT `ct_mul_ntt`, fixed vs random | +1.1 |
| field `ct_*` ops, fixed vs random (under `with_dit`) | +1.8 |
| CPU: 64-bit multiply chain, zero vs random, DIT clear | −178 (platform property, not gated) |
| CPU: same, DIT set | −1.5 |

A previous full run gave the same picture (all gated benches within ±3.4).

The CI gate fails on |t| > 10 for every bench except the DIT-clear platform
bench. The threshold is above 4.5 to leave room for shared-runner noise;
local runs should be read against 4.5.

### Stack hygiene

- `scrub_stack()` runs after each ML-KEM operation from the entry point's
  frame: it zero-fills a 32 KiB buffer that occupies the addresses the
  operation's frames just vacated, kept by a compiler fence and
  `black_box`. This is libsodium's `sodium_stackzero`; it reaches memory
  below the frame on the current thread and nothing else.
- Noise polynomials are transformed in place (`iter_mut` NTT loops) instead
  of through `.map()` copies; the encapsulation accumulators are reused as
  the output buffers; `ct_from_bytes` temporaries are gone.
- Keccak states are wiped: `keccak_sponge` zeroizes at the end; `ShakeStream`
  and the two-lane `ShakeX2` zeroize on drop; the scalar staging arrays of
  `ShakeX2::new` are wiped after packing.

### Proofs in CI

The `proofs` job runs `make -C proofs all` in `rocq/rocq-prover:9.1.1` via
`coq-community/docker-coq-action` (pinned by SHA): the four Rocq files
type-check and the OCaml harness runs its 27,185 checks.

### Verification record (follow-up)

| Check | Result |
|---|---|
| `cargo test --release`, `cargo test`, `--features getrandom` | pass (43 unit, 5 integration, 7 doc) |
| no_std rlib builds; `wasm32-unknown-unknown` check | pass |
| `cargo run --release --example valgrind_ct` (native smoke test, no Valgrind) | ok |
| Valgrind memcheck run in CI (ubuntu-latest, x86-64 scalar path, run 38032710089) | no errors, exit 0 |
| dudect, final run on Apple M5 | table above |
| dudect in CI (ubuntu-latest x86-64): all gated benches | \|t\| ≤ 2.7; CPU multiply bench −3.1 with DIT n/a, so no zero-operand effect on that core |
| ML-KEM-768 timing before/after | +1–2% |
| CI jobs `test`, `audit`, `constant-time` | pass on first push |
| CI job `proofs` | failed on first push: the Rocq 9.1 image has `rocq compile` but no `coqc`; Makefile now uses whichever exists |

### Residual risks after the follow-up

- The Valgrind check cannot run on the reviewer's machine (Apple Silicon); it
  ran clean in CI on x86-64. Memcheck cannot see operand-dependent arithmetic
  timing, which is what DIT addresses.
- `with_dit` is a no-op without `std` (no safe FEAT_DIT detection) and off
  AArch64. x86-64 has no user-settable equivalent; Intel's DOITM is a
  kernel-controlled MSR. The dudect results above are for Apple M5 only.
- The stack scrub does not reach registers saved by the OS or memory above
  the entry point's frame.
- An AI performed this work; a human cryptographic review is still advised
  before production use.

---

## 2026-11-20 — Second review of the ML-KEM library, modular arithmetic and project configuration

### Scope, and a limitation to read first

The review read commit `46754f2fccb0a501be278fb2fab63b670101a33d`, which was
the reviewer's local `main`. That checkout was five commits behind the
published branch: `main` was at `6c1ae92f2bf14eb56b5d48d1e7fc6f7ca5843683`
(2026-10-29), which adds ML-DSA-65 (`src/dsa.rs`), a shared Keccak module
(`src/keccak.rs`), a refactored `src/kem.rs`, a rustfmt pass and a fuzz job.
This was noticed only after the findings were written. Consequences:

- Every finding was re-checked against `6c1ae92`, and the status column
  below is for that commit. The remediation is based on it.
- `src/dsa.rs`, `src/keccak.rs` and the changes to `src/kem.rs` between the
  two commits were not part of the main review. They were reviewed
  afterwards; see the follow-up at the end of this section.

Method at `46754f2`: line-by-line reading of `src/kem.rs`, `src/dit.rs`,
`src/modn.rs`, `src/modn_ct.rs`, `src/ntt.rs`, `src/wasm.rs` and
`src/valgrind.rs`; the tests, the hybrid example, the Valgrind harness, CI
and the repository settings; a hand derivation of the int16 coefficient
bounds; a stack-scanning harness against the public API; release-build
assembly at `opt-level` 3, `s` and `z` (aarch64) and `z` (wasm32) searched
for divide instructions; `cargo audit`; the action SHA pins checked against
their tags. `examples/kyber_benchmark.rs` was searched for known patterns,
not read in full. dudect was not rerun, Valgrind is not available on the
reviewer's machine, and the proofs were not rebuilt.

### Findings

| # | Severity | Finding | Location (at `46754f2`) | Status at `6c1ae92` |
|---|---|---|---|---|
| 1 | **Medium** | The stack scrub misses decapsulation's own frame; the shared secret stays on the stack | `src/kem.rs` lines 161–171, 1793–1841 | Already remediated by `19a4d3a` before this review |
| 2 | Low | `ModN::new`, the only constructor, reduces with `%`: a hardware divide at `opt-level = "z"` and in debug builds | `src/modn.rs` lines 86–94, `src/ntt.rs` `from_slice`, `src/wasm.rs` | Present; remediated here |
| 3 | Low | `main` has no branch protection and no rulesets; the CI checks are advisory | repository settings | Present; remediated (settings changed 2026-11-20) |
| 4 | Low | No fuzz target reaches the ML-KEM byte interfaces | `fuzz/` | Present (the fuzz job added in `19a4d3a` runs ML-DSA targets only); remediated here |
| 5 | Info | `cargo audit`: no vulnerabilities; three warnings (`atty` unsound and unmaintained, `ansi_term` unmaintained) through the dev-dependency `dudect-bencher` → `clap` 2 | `Cargo.lock` | Open |
| 6 | Info | Module documentation still says no machine-level timing verification has been run | `src/modn_ct.rs` lines 18–19 | Open |
| 7 | Info | dudect gate at \|t\| > 10; `cargo-audit` and `cargo-fuzz` installed unpinned; Rocq image pinned by tag, not digest | `.github/workflows/ci.yml` | Open |
| 8 | Info | `scrub_stack` needs 32 KiB of stack headroom on every call | `src/kem.rs` | Open (by design) |

### 1. Medium — the stack scrub missed decapsulation's frame (fixed before this review)

**What, at `46754f2`.** `scrub_stack` zero-fills 32 KiB below the frame that
calls it, on the assumption that the operation ran in frames below that one.
The generic `decaps::<K>` had one call site per parameter set and was
inlined into the public entry point, so its locals lived above the scrub
buffer. A harness that zeroes the stack, calls one operation and searches
the region for values only the operation's internals held (computed
independently with the `sha3` crate) found, on Apple M5 in the release
profile:

| Operation | Non-zero bytes left below the caller's SP (512 / 768) | Secrets found |
|---|---:|---|
| `keygen_derand` | 310 / 335 | none |
| `encaps_derand` | 328 / 309 | none |
| `decaps`, valid ciphertext | 6 212 / 8 772 | K, two copies |
| `decaps`, tampered ciphertext | 6 213 / 8 763 | K′, two copies; J(z ‖ c′) |

The tampered ciphertext still decrypted to the same message, so K′ was the
real key of the original ciphertext. `z`, `m`, the `r` seed, the PRF output
and `s_hat` were not found. Reading the residue takes a separate memory
disclosure.

**Status.** `19a4d3a` had already moved the operations into
`#[inline(never)]` functions (`keygen_to_bytes`, `encaps_from_bytes`,
`decaps_from_bytes`) and added `tests/stack_scrub.rs`. The same harness
against `6c1ae92` reports 293 to 331 non-zero bytes for every operation and
none of the searched values, K, K′ and J(z ‖ c′) included. No change was made
for this finding. (`tests/stack_scrub.rs` searches for ŝ and z; it does not
search for the shared secret, which is the value this finding was about.)

### 2. Low — `ModN::new` divides

**What.** `ModN::new` reduces with `value % N` and was the only public
constructor, so every secret entering the `ct_*` layer passed through it.
At `opt-level = "z"` the `%` is a hardware divide: `sdiv` in
`NTTPoly::from_slice` on aarch64, `rem_s` in the wasm exports (`mod_*`,
`poly_*`), and `examples/wasm_demo/build.sh` builds with that level. The
`ct_mul_ntt` documentation shows secret coefficients entering through
`from_slice`. This is the KyberSlash pattern. The Valgrind harness marked
values secret only after construction, and memcheck does not model divide
timing. ML-KEM and its int16 path are not affected: no divide instructions
at levels 3 and `s`, and those at `z` in `src/kem.rs` divide public lengths
and indices or sit on the path for compression widths ML-KEM-512/768 do not
use. (`expand_a` in `src/dsa.rs` also contains divides at `z`; that file is
outside this review.)

**Fix.** `ModN::ct_new` reduces any `i64` with a Barrett step whose
reciprocal `⌊2^(63+b) / N⌋` (b the bit length of N) is a compile-time
constant, followed by two `subtle` selections: no division and no branch.
`NTTPoly::from_slice` and the wasm bindings use it; `mod_neg` in the wasm
bindings uses `ct_neg`; `mod_inverse` and `mod_pow` are documented as
variable-time, as is `ModN::new`. The Valgrind harness now feeds poisoned
raw integers through `from_slice`. The README example for the
constant-time layer, which did not compile, shows `ct_new`.

**Verification.** `modn::tests::ct_new_matches_division` compares `ct_new`
with the division for ten moduli from 1 to 2^31 − 1 (powers of two
included) over the edges of `i64`, values around multiples of N and 100 000
pseudo-random inputs each, in release and debug builds on aarch64 and on
x86-64. At `opt-level = "z"` `from_slice` contains no divide on aarch64 and
the wasm exports other than `mod_inverse` and `mod_pow` contain no `div` or
`rem`.

### 3. Low — `main` was unprotected

**Fix.** Branch protection on `main`, applied through the GitHub API on
2026-11-20: a pull request is required (no approving review, as there is
one maintainer); the checks `test (ubuntu-latest)`, `test (macos-latest)`,
`constant-time`, `proofs`, `audit`, `fuzz (ubuntu-latest)` and
`fuzz (macos-latest)` are required; force pushes and deletion are blocked;
the rules apply to administrators.

### 4. Low — the ML-KEM byte interfaces were not fuzzed

**Fix.** Two targets, built on both CI platforms and run for 30 seconds
each in the existing `fuzz` job:

- `fuzz_kem_decaps`: arbitrary and spliced ciphertexts must give exactly
  J(z ‖ c), computed with an independent SHAKE256, and never the real key;
  wrong lengths are refused; arbitrary bytes spliced into ŝ (coefficients up
  to 4095) must decapsulate deterministically without a panic; any change to
  ek or H(ek) inside dk is refused.
- `fuzz_kem_encaps`: the library's encapsulation-key check must agree with a
  reference written in the target; encapsulation succeeds exactly when the
  check passes; key generation, encapsulation and decapsulation round-trip
  for seeds taken from the input.

**Verification.** 45 seconds each on Apple M5 with overflow checks on:
104 121 and 207 960 runs, no failure.

### What was checked and held (at `46754f2`)

- FIPS 203 conformance on re-reading: G(d ‖ k), J(z ‖ c), the section 7.2
  and 7.3 input checks, implicit rejection as one all-or-nothing choice
  through `subtle`.
- int16 bounds: forward NTT outputs stay below about 16 600 in absolute
  value for canonical input, so the basemul and the first inverse layer
  cannot wrap; the scalar Barrett step cannot overflow on reachable inputs
  with overflow checks on.
- The three action SHA pins match their tags; private vulnerability
  reporting, secret scanning and push protection are enabled; the proofs
  contain no `Admitted` and no `Axiom`.

### Verification record (remediation, on `6c1ae92`)

| Check | Result |
|---|---|
| `cargo test --release` (84 tests: unit, ML-KEM and ML-DSA vectors, stack scrub, doc) | pass |
| `cargo test` (debug, overflow checks on) | pass |
| `cargo test --release --features getrandom` | pass |
| `cargo test --release --target x86_64-apple-darwin` (scalar path, Rosetta) | pass |
| no_std rlib build; `cargo check --features wasm --target wasm32-unknown-unknown` | pass |
| `cargo build --release --examples --features valgrind-ct`; `valgrind_ct` as a native smoke test | pass |
| `cargo fuzz build` (all ten targets, nightly-2026-10-24); the two new targets, 45 s each | pass |
| `cargo fmt --check` | clean |
| `cargo audit` (root and `fuzz/`) | 0 vulnerabilities; 3 warnings in the root lock file (finding 5) |
| Stack-scan harness against `6c1ae92` | no secret found |

### Follow-up — ML-DSA-65, the shared Keccak module and the `kem.rs` changes

Requested by the operator after the remediation, against `6c1ae92`.

**Scope and method.** `src/dsa.rs` (1 815 lines) and `src/keccak.rs` read
line by line against FIPS 204 and the pq-crystals reference; `src/kem.rs`
at `6c1ae92` compared with the reviewed version after normalising its
formatting; a hand derivation of the `i32` coefficient bounds; a stack scan
of key generation, signing and verification; a cross-check of the sponge
against the `sha3` crate; the divide search at `opt-level = "z"`; dudect on
Apple M5. `tests/dsa_kat.rs`, `tests/review_dsa.rs`, the three ML-DSA fuzz
targets and the ML-DSA parts of the timing harnesses were not read in full;
they were run, here or in CI.

**Result: no finding above informational.**

What was checked and held:

- FIPS 204 conformance on reading: the seed expansion H(ξ ‖ k ‖ ℓ), ExpandA
  with the (s, r) byte order, RejBoundedPoly, ExpandMask with the κ counter
  modulo 2¹⁶, SampleInBall, ρ″ = H(K ‖ rnd ‖ μ), the four rejection
  conditions of Algorithm 7, MakeHint as a comparison of high bits, and
  UseHint. Verification rejects wrong lengths, ‖z‖∞ ≥ γ₁ − β and the three
  malformed hint encodings of Algorithm 21, so an accepted signature has one
  encoding.
- Secret-dependent control flow: the reductions, `Decompose`, `Power2Round`
  and the norm checks are shifts, multiplies and masks; the rejection checks
  run over every coefficient and fold into one bit; the SampleInBall swap is
  a masked pass. The three branches on secret-derived values are the ones
  the module documentation declares public.
- Bounds: every `montgomery_reduce` input is below 2³¹·q. The inverse NTT
  lets sums grow to 256·(q − 1) = 2 145 386 496, which fits `i32` with 0.1 %
  to spare; all three call sites reduce their input below q first, as the
  function requires (observation 3 below).
- Sponge: `external_mu` agrees with the `sha3` crate for 5 992 combinations
  of context and message length, chosen to put each part boundary on, before
  and after a rate boundary. `tr` inside `sk` equals SHAKE256(pk, 64) and
  the key seeds equal H(ξ ‖ 6 ‖ 5) computed independently.
- Stack: after `keygen_internal_into`, `keygen_internal`, `sign` and
  `sign_mu` (deterministic and hedged), 261 to 350 non-zero bytes remain
  below the caller and none of ξ, ρ′, K, packed or unpacked s₁, packed t₀,
  the RejBoundedPoly stream, μ, ρ″, `rnd` or the ExpandMask stream.
- Timing: `dsa_sign_key_a_vs_key_b` under DIT on Apple M5, 20 000 samples:
  max t = −2.4. At `opt-level = "z"` the only divides in `src/dsa.rs` are in
  `expand_a`, on public indices.
- `src/kem.rs`: apart from formatting and the move of Keccak to its own
  module, the changes are the three `#[inline(never)]` wrappers, a rewrite
  of the chunking in `check_ek` (fuzzed against a reference by
  `fuzz_kem_encaps`) and two `saturating_sub` calls.

Informational observations:

1. Verification does not scrub the stack, as documented: 14 252 non-zero
   bytes remain below the caller. Neither μ nor the message was among them
   in this build.
2. `sign_internal`, `verify_internal`, `sign_mu` and `verify_mu` are public.
   FIPS 204 intends the internal interfaces for testing and for the external
   μ case; the documentation says what they are, and nothing stops an
   application from calling them without the domain separation of
   Algorithm 2.
3. `invntt_tomont` has no slack: an input coefficient of q or more in
   absolute value can overflow `i32` (a panic with overflow checks, a wrong
   result without). It is private and its callers comply; a `debug_assert`
   on the input bound would make the contract checkable.
4. A private key with out-of-range s₁ or s₂ is accepted, as FIPS 204 allows.
5. The Rocq proofs do not cover this arithmetic, as documented.

### Note on CI (finding 7)

The `test` job installs the `stable` toolchain unpinned and denies clippy
warnings. Between the last run on `main` and this pull request, stable moved
to Rust 1.100, whose clippy rejects five index loops that were already in
`src/ntt.rs` tests and `examples/wasm_usage.rs`. `main` would have failed its
next run, and with the checks now required nothing could have merged. The
five loops are rewritten in the commit that adds this follow-up; the job was
re-run locally under 1.100.0 (formatting, clippy in three feature sets, all
test configurations, the no_std and example builds). Pinning the toolchain
and letting Dependabot propose updates would keep this from recurring; that
is left open under finding 7.

### Residual risks

- The ML-DSA review is one reading with the checks above. The test files and
  fuzz targets for ML-DSA were run, not audited.
- The Valgrind check was not run locally (no Valgrind on Apple Silicon);
  it runs in CI on the pull request, which the new branch rules require to
  pass. dudect was run locally for ML-DSA signing only.
- Findings 5 to 8 and the observations above are open.
- An AI performed this work; a human cryptographic review is still advised
  before production use.

---

## 2026-12-03 — Review of the category 5 additions: ML-KEM-1024, ML-DSA-87 and SLH-DSA

### Scope, and a limitation to read first

Requested by the operator after the additions were written, against
`db09eda` (the head of the `level-5` branch, merged to `main` as `bee10ea`;
`src/` is identical at `d0287e3`).

**Who reviewed, and the limitation that follows.** ML-KEM-1024, ML-DSA-87
and `src/slh.rs` were written on 2026-12-03 by Claude Fable 5.2 under the
operator's direction. The review was done the same day in three passes:

1. Three further instances of Claude Fable 5.2, one per scheme, given the
   code and not the author's notes or conclusions.
2. At the operator's request, a review by Claude Mythos 5.2, which read the
   code itself and ran its own tests.
3. At the operator's request, a final review by three instances of
   Claude Opus 5.5, one per scheme, each given a read-only checkout of
   `db09eda`, the scope and the standard, and not the conclusions of the
   earlier passes.

Claude Fable 5.2 and Claude Mythos 5.2 share the same underlying model, so
the first two passes share the author's blind spots. Claude Opus 5.5 is a
different model, and the third pass is the one that does not. All three are
AI models from the same developer. This record is not an independent audit
and does not replace a human cryptographic review.

In scope, as changed since `ded73e5` (1 710 lines added and 454 removed in
the three files):

- `src/kem.rs`: ML-KEM-1024. The du = 11 and dv = 5 compression,
  decompression and packing, the buffer sizes, the key and ciphertext
  checks, implicit rejection, the per-set stack scrub.
- `src/dsa.rs`: the rewrite that made the module generic over the parameter
  set, and ML-DSA-87.
- `src/slh.rs`: all of it (967 lines). SLH-DSA-SHAKE-256s and -256f.

**Method, first pass.** Each file was read in full against FIPS 203,
FIPS 204 or FIPS 205, with the parts of `src/keccak.rs` and `src/dit.rs` it
uses. The reviewers were read-only and were asked for concrete, exploitable
defects: a deviation from the standard, an input the standard rejects being
accepted, a secret-dependent branch or index, a secret left unwiped, a wrong
buffer size, a panic reachable from attacker-controlled bytes, a mix-up
between parameter sets. Beyond the reading:

- The ML-KEM reviewer recomputed the four compression forms (d = 10, 4, 11,
  5) against round(t·2^d/q) mod 2^d for every t in 0..3328 and the
  decompression for every d-bit input, outside the repository: no mismatch.
- The ML-DSA reviewer ran the unit tests and `tests/dsa_kat.rs` (the ACVP
  keyGen, sigGen and sigVer vectors for both sets): all passed.

**Method, second pass (Claude Mythos 5.2).** `src/slh.rs` was read in full
and each of Algorithms 4 to 20 and 22 to 24 of FIPS 205 compared with its
function. The non-test code of `src/dsa.rs` was read in full against
Algorithms 6 to 8 and their subroutines, with the coefficient bounds of the
NTT, the inverse NTT and the matrix product re-derived for ℓ = 7. The
`src/kem.rs` changes were read as a diff, with the decapsulation path in
full, and the du = 11 and dv = 5 constants compared with the pq-crystals
reference. Then, as active tests (written for the review and not kept):

- ML-DSA-87: every one of the 37 016 single-bit flips of a valid signature
  is rejected, as are a changed message, a changed context, a changed
  public key, the ML-DSA-65 verifier and an ML-DSA-65 key.
- SLH-DSA-SHAKE-256f: a bit flipped in each of the 1 558 n-byte elements of
  a valid signature (R, every FORS secret value and path node, every WOTS+
  chain value and XMSS path node of all 17 layers) is rejected, as are a
  changed message, context, PK.seed or PK.root, a truncated signature and
  the 256s verifier. A message moved across the context boundary does not
  verify; M′ given to `verify_internal` does. Deterministic signing repeats;
  hedged signing differs and verifies. A 256-byte context is refused by
  `sign` and `verify`.
- ML-KEM-1024: every one of the 12 544 single-bit flips of a ciphertext
  decapsulates to a key that is not the shared secret, and the 12 544 keys
  are pairwise different. ML-KEM-768 keys and ciphertexts are refused by
  length. An encapsulation key with a coefficient of q or of 4095 is
  refused; q − 1 is accepted.

**Method, final review (Claude Opus 5.5).** Each reviewer read its file in
full, with the code it uses in `src/keccak.rs`, `src/dit.rs` and
`src/ntt.rs`, and worked in its own copy of the checkout. The copies'
`src/` was confirmed identical to `db09eda`, apart from tests the ML-DSA
reviewer added. Beyond the reading, each built an independent check:

- **ML-KEM-1024: a differential test against RustCrypto `ml-kem` 0.3.2,**
  with overflow checks and debug assertions on, on the NEON path and on the
  scalar path (x86-64 under Rosetta). For each key it asserts that ek, dk,
  the ciphertext and the shared secret are byte for byte the same; that the
  two libraries return the same key for 20 tampered or random ciphertexts;
  that a dk with non-canonical coefficients of s decapsulates the same; and
  that ek coefficients from q to 4095 are refused and q − 1 is accepted, as
  by `ml-kem`. 300 keys on NEON and 200 on x86-64, all identical. The
  reviewer also checked every compression, decompression and message-decode
  constant against exact rounding over its whole input range, and ran the
  KEM tests and `tests/stack_scrub.rs` (both profiles) on both paths.
- **SLH-DSA: an independent implementation.** The reviewer wrote SLH-DSA in
  Python from the text of FIPS 205 without reference to the crate. It
  reproduces the ACVP keyGen case, the first sigGen cases and all 28
  sigVer verdicts of each set, which also shows the vector files are
  genuine and not fitted to the code. On 40 random cases (35 for 256f,
  5 for 256s; deterministic and hedged; contexts of 0 to 255 bytes;
  messages and contexts at the 136-byte SHAKE256 block boundary) it
  produced the crate's keys and signatures byte for byte, and each
  signature verified in both.
- **ML-DSA, both sets: tests against literal algorithms.** `HintBitUnpack`
  against a literal Algorithm 21 on 400 000 structured and perturbed inputs
  per set (about 146 000 accepted, 254 000 refused, agreeing every time);
  `exceeds` exhaustively over ±(γ₁ + 2) at every bound the code uses;
  60 keys per set signed and verified through the pure and the external-μ
  interfaces, with 200 random single-bit flips of each signature, all
  refused; and, with overflow checks on, verification of extreme in-range
  inputs and signing with an all-0xFF malformed key, without overflow. The
  unit tests, `tests/dsa_kat.rs`, `tests/review_dsa.rs` and
  `tests/stack_scrub.rs` (both profiles) passed.

The operator's session re-ran the ML-KEM differential test (200 keys,
4 000 tampered ciphertexts: identical), regenerated the 40 SLH-DSA cases
and checked them against the Python implementation (all equal), and re-ran
the five ML-DSA tests the reviewer added (all pass).

**All passes.**

- Every fuzz target was run for two minutes on `db09eda` (Apple M5,
  `nightly-2026-10-24`): all 11 targets ran without a crash, from 8 313
  runs of `fuzz_slh_sig_decode` to 172 million of `fuzz_ct_arith`.
- CI on `db09eda`: the tests in both profiles on Linux and macOS, the fuzz
  job, the dudect gate (14 gated benches, limit |t| ≤ 10) and the Valgrind
  check on x86-64 Linux all passed. This was the first Valgrind run that
  included the ML-KEM-1024 and ML-DSA-87 cases. On the previous commit of
  the branch (`8ac0b66`, same `src/`) the worst gated |t| was 2.96, and 2.41
  among the new benches.

**Not done.** Neither timing check covers SLH-DSA. The repository's test
files, fuzz targets and the harness changes were run, not audited. The tests
written for the review were not added to the repository. No finding needed a
proof of concept, so none was built.

### Findings

**No finding at medium or above in the three files.**

| # | Severity | Where | Summary | Status |
|---|---|---|---|---|
| 1 | Informational | `fuzz/fuzz_targets/fuzz_kem_decaps.rs` | The target asserted that any change to ek ‖ H(ek) inside a decapsulation key is refused. A changed ek with the matching hash is a valid key | Fixed in `db09eda` |
| 2 | Informational | `src/slh.rs`, module documentation | It said that the review recorded here predates the module | Fixed in the commit that adds this record |

### 1. Informational — a fuzz assertion stricter than FIPS 203

Found by CI, not by the reading: the fuzz job failed on an unrelated
pull request (#14). The input wrote the last 24 bytes of ρ and all 32 bytes
of H(ek) into an ML-KEM-512 decapsulation key, and the hash was the correct
one for the changed ek. libFuzzer's compare tracing shows it the hash the
library computes, so it can assemble such a pair. FIPS 203 section 7.3
accepts that key (the hash check passes), and the library accepted it. The
library was right and the assertion was wrong.

The target now computes SHA3-256 of the stored ek with the `sha3` crate and
expects `InvalidKey` exactly when it differs from the stored hash. The
failing input was replayed against the corrected target, and the target was
then fuzzed for 40 seconds: clean. The assertion predates the category 5
work and affected all parameter sets.

### 2. Informational — stale statement in the `src/slh.rs` documentation

The module documentation said that the security review recorded in
`audits/README.md` predates the module. With this record that is no longer
true. It now points here and repeats the limitation. Found in the second
pass.

### Observations

Seven observations, none a vulnerability. At the operator's request, three
were remediated in `cef8bae` before this record was published; four are
open.

| # | Observation | Status |
|---|---|---|
| O1 | Internal signing interfaces are public | Remediated in `cef8bae` |
| O2 | ML-KEM sampling buffers and the re-encrypted ciphertext left to the stack scrub | Remediated in `cef8bae` |
| O3 | SLH-DSA WOTS+ chain buffer in `wots_pk_gen` not wiped | Remediated in `cef8bae` |
| O4 | ML-KEM-1024's 80 KiB stack scrub | Open |
| O5 | ML-DSA rejected-iteration byte pattern | Open, as designed |
| O6 | ML-DSA secret-key decoding does not range-check s₁ and s₂ | Open, as FIPS 204 allows |
| O7 | Scrub coverage is measured, not proved | Open |

- **O1, from the final review.** `sign_internal` and `verify_internal` of
  SLH-DSA were public, and those of ML-DSA too. FIPS 205 section 9.2 and
  FIPS 204 section 3.4 expect them to be exposed for testing only. A key
  holder who passes untrusted bytes to `sign_internal` can be led to sign
  an M′ that other libraries accept as a pre-hash signature (for SLH-DSA,
  `0x01 ‖ |ctx| ‖ ctx ‖ OID ‖ PH(M)`). **Remediated:** the four functions
  now need the `hazmat` feature, off by default. The known-answer tests
  reach them through a dev-dependency of the crate on itself with
  `hazmat`, and the fuzz crate enables it. A downstream crate was built to
  check: without the feature the four functions are not found, with it
  they sign and verify. `keygen_internal` and the external-μ interfaces of
  ML-DSA stay public; FIPS 204 provides for computing μ outside the
  signing module.
- **O2, from the final review.** The PRF output buffers of the ML-KEM CBD
  samplers, the inputs of the two-lane sampler (which hold the seed σ) and
  the re-encrypted ciphertext in decapsulation (a function of m′) were not
  zeroized; they lay below the scrubbed region. **Remediated:** all are
  zeroized explicitly.
- **O3, from the earlier passes.** In `wots_pk_gen` each chunk of the chain
  buffer holds a secret chain start before the chain overwrites it with
  the public end. **Remediated:** the buffer is zeroized after use. In
  `wots_sign` the chain starts are computed in the output buffer and
  overwritten in place; during `sign_into` the caller's array briefly holds
  them, but nothing can read it while the exclusive borrow lasts, and
  signing has no error path that returns with it half written.
- **O4, from the final review.** The 80 KiB scrub for ML-KEM-1024 can
  matter on threads with small stacks.
- **O5, from the final review.** In a rejected ML-DSA signing iteration,
  the pattern of rejected bytes in SampleInBall and RejBoundedPoly says a
  little about that iteration's c̃. The pq-crystals reference does the
  same and the module documentation says so; no way to exploit it was
  found.
- **O6, from the earlier passes.** For η = 2 the 3-bit fields of a
  malformed secret key can decode to coefficients in [−5, 2]. FIPS 204
  does not require a check, and such a key only yields signatures that do
  not verify. The same holds for η = 4 and was true before the rewrite.
- **O7, from the earlier passes.** That the scrub reaches the deepest frame
  for every set rests on `tests/stack_scrub.rs`, which asserts it in both
  profiles.

**Verification of the remediation (`cef8bae`).** `cargo test` in release,
in debug and with `getrandom` (the same test counts as before, including
`tests/stack_scrub.rs` for every set in both profiles); clippy with
`-D warnings` on the default, `getrandom`, `ct-bench`, `valgrind-ct` and
`hazmat` feature sets; `cargo fmt --check`; both no_std builds; the fuzz
targets build with `hazmat`.

### A defect in reviewed code, found while writing the additions

Recorded here because it concerns code covered by the earlier reviews. The
ML-KEM stack scrub was 32 KiB for every parameter set, and
`tests/stack_scrub.rs` checked only that no secret remained, not that the
scrub reached the deepest frame. In the debug profile decapsulation wrote
below the scrubbed region for ML-KEM-512 and ML-KEM-768 (deepest write about
39 KiB and 50 KiB below the caller), so residue from the operation could
survive there. The release profile was covered. The scrub is now 48, 64 and
80 KiB for the three sets, and the test asserts coverage for every parameter
set of every scheme in both profiles. The ML-DSA scrub was raised from
192 KiB to 256 KiB for ML-DSA-87, whose signing reaches 174 KiB in the debug
profile. Fixed in `8ac0b66`.

### What was checked and held (at `db09eda`)

- **ML-KEM-1024.** The compression and decompression constants and
  intermediate widths; no division in the new paths; the 11-bit and 5-bit
  packing; `u_len`, `v_len` and `ct_len` for all three sets (768, 1088,
  1568); the zero padding of the fixed-size ciphertext buffers, so the
  constant-time comparison covers exactly the real bytes; J(z ‖ c) over the
  exact ciphertext; the modulus check on ek and the hash check on dk, both
  also inside `encaps` and `decaps`; keys and ciphertexts of another set
  refused by length; η₁ = 2 and the nonce order for k = 4.
- **ML-DSA-87 and the generic rewrite.** β, the c̃ length, the η packing
  width and the pk, sk and signature sizes for both sets;
  `CoeffFromHalfByte` for η = 2 and η = 4; `SampleInBall` for τ = 60;
  `ExpandA` for the 8 × 7 matrix, `ExpandS` and `ExpandMask`, with no place
  that swaps k and ℓ; the four signing rejection bounds; w1 hashed at
  exactly 128·k bytes; verification refusing wrong lengths, a context over
  255 bytes, z out of range and every malformed hint encoding of
  Algorithm 21; the only secret-dependent branches being the rejection
  decisions FIPS 204 makes public; the wiping in `keygen` and `sign`; the
  boxed Â holding public data only.
- **SLH-DSA.** The ADRS layout, type constants and `setTypeAndClear`;
  key-pair address propagation; F, H, T_l, PRF, PRF_msg and H_msg; the
  digest split (m = 47 and 49), including the 64-bit tree index of the
  256f set, which is masked without a shift by 64; the hypertree walk; FORS
  index extraction and node addresses; the WOTS+ checksum and chain
  directions; no reuse of a one-time key beyond what the standard permits;
  verification refusing wrong lengths and long contexts and comparing the
  whole root; M′ built the same way in `sign` and `verify`; deterministic
  signing using PK.seed as opt_rand; hedged signing failing, not falling
  back, when the operating system's randomness fails; secrets entering only
  SHAKE256 input.

### Residual risks

- The limitation above: every reviewer is an AI model from one developer,
  and two of the three passes share the author's model. A human
  cryptographic review is still advised before production use, and more
  so for `src/slh.rs`, which is entirely new.
- SLH-DSA has no timing measurement. The argument that it is constant-time
  is from the shape of the code.
- Observations O4 to O7 above are open, as are informational findings 5
  to 8 of the 2026-11-20 review.

---

## 2026-12-03 (external) — Review of the `main` archive

### Scope, and who reviewed

An external review, sent to the operator as `REVIEW-2.md`, of
`moduletto-main.zip` (SHA-256
`09c14f58b6d97350a4919bc50f3f0a0a9c33a48570dd8e048adfbc3e843ec983`), crate
version 0.1.0. GitHub's zip archives are not byte-stable, so the hash could
not be reproduced here; the review's line references match `main` at
`d60382f` (`src/` is unchanged since `c0096b4`).

The reviewer describes it as an AI-assisted source review with executed
tests and independent comparisons, not an independent human cryptographic
audit. It ran the release, debug and `getrandom` suites (on rustc 1.95.0,
macOS ARM64) and compared all seven parameter sets with OpenSSL 3.5.9:
seeded keys, deterministic ciphertexts, shared secrets and signatures agree
byte for byte, implicit rejection agrees, and each side verifies the other's
hedged signatures (SLH-DSA keys were imported, not regenerated from seeds).
It found no key-recovery attack, forgery, memory-safety defect in the
library, or failing vector.

All six findings were accepted by the operator and are remediated on branch
`audit/2026-12-03-review-2`, starting with `34a58d6`.

### Findings

| # | Severity | Where | Summary | Status |
|---|---|---|---|---|
| M01 | Medium | `src/dit.rs` | The compiler could move a closure's work outside `with_dit`'s interval: a pure multiply was emitted after DIT was restored | Fixed: optimisation barriers at both ends, and an assembly regression in CI |
| L01 | Low | `src/modn.rs` | `ModN::<1>::one()` stored the non-canonical value 1 | Fixed: the identity is `1 % N` |
| L02 | Low | `examples/hybrid_pq_aes.rs`, `Cargo.toml` | `aes-gcm`'s `zeroize` feature was off, so the AES key schedule and GHASH state were not wiped, despite the example's claim | Fixed: feature on, plaintext wiped too, claim narrowed |
| L03 | Low | `README.md`, `COMPLIANCE.md`, `src/lib.rs`, `proofs/*.v`, `src/modn_ct.rs`, `src/ntt.rs` | Proof coverage overstated; stale "fixed-latency multiply" and "no timing checks" statements | Fixed: claim-to-theorem table, corrected headers and statements |
| L04 | Low | `README.md`, `BENCHMARKS.md` | The LibOQS headline timed the standalone prototype in `examples/kyber_benchmark.rs`, not the library API | Fixed: committed `benches/api.rs`, headline relabelled |
| L05 | Low | `examples/hybrid_pq_aes.rs`, `README.md` | The KEM/DEM example was presented as the TLS 1.3 / PQXDH pattern | Fixed: described as an unauthenticated KEM/DEM, with what TLS and PQXDH add |

### M01. Medium — `with_dit` did not enclose the computation

`with_dit_unchecked` wrote `PSTATE.DIT`, called the closure and wrote it
back. Nothing tied a pure closure's arithmetic to that interval, and both
writes were `nomem`, so the compiler was free to move it. The review showed
`with_dit(|| x.wrapping_mul(y))` compiled (rustc 1.95, `opt-level=3`) to
enable, restore, multiply. We reproduced the same order on rustc 1.98.1.

**Change.** The closure, with what it captures, passes through an
optimisation barrier right after the bit is set, and its result through
another right before it is restored. The barrier is our own empty `asm!`
that receives the value's address (`dit::imp::opaque`), not
`core::hint::black_box`, whose documentation promises only best effort.
The register write lost `nomem`, so loads and stores cannot cross it
either. Side-effecting asm blocks stay in program order, so the closure's
inputs exist only after the first write and its result exists before the
second.

**Regression.** `tests/dit_codegen` is a probe crate of eight small pure
closures under `with_dit` and `with_dit_unchecked`: multiply, high
multiply, divide, `ct_mul`, a `move` closure and one reading through a
reference. `check.py` reads the emitted assembly at opt-levels 1, 2, 3, `s`
and `z`. Each probe's operation must run inside the interval, either inline
or in a function called from inside it (at `z` LLVM's machine outliner moves
the multiply into an `OUTLINED_FUNCTION`). For the unchecked probes, which
have no fallback path, it must not run anywhere else. The check also
requires that no function of the library itself has an empty interval.

Against the original `src/dit.rs` the check reports 16 failures across the
five levels; with the change it passes. The library's own 21 intervals were
non-empty before and after the change, consistent with the review's
observation that the ML-KEM, ML-DSA and SLH-DSA entry points call
out-of-line cores. A new CI job, `dit-codegen`, runs the check on macOS
arm64 and on Linux arm64 (`ubuntu-24.04-arm`), each natively.

The emitted code is evidence for the toolchains and levels checked, not a
guarantee for every compiler; the `with_dit` documentation now says so.
**Timing, after the change.** The dudect test (`examples/ct_dudect.rs`),
which CI runs on x86-64 only, was run on Apple M5 (arm64) with this commit.
All 14 gated benches stayed below the 4.5 threshold; the worst was
`dsa_87_sign_key_a_vs_key_b`, at |t| = 3.08. The ungated hardware probe
shows what is at stake on this core: a multiply chain on zero versus random
operands gives t = −147.5 with DIT clear, and t = 1.93 under `with_dit`.

### A defect found by the new CI job: no build on non-Apple AArch64

The first CI run of `dit-codegen` failed for `aarch64-unknown-linux-gnu`,
and not because of the change above. `src/dit.rs` named the register `DIT`
in its `mrs` and `msr` instructions. Assemblers accept that name only when
the target CPU declares FEAT_DIT. Apple's targets do, but generic ARMv8
targets do not, so on aarch64 Linux (and with `-C target-cpu=generic`
anywhere) the crate failed to compile with "expected readable system
register". This has been true since DIT support was added. CI built AArch64
only on macOS, so it went unnoticed.

**Change.** The instructions name the register by its encoding,
`S3_3_C4_C2_5`, which every ARMv8 assembler accepts. Whether they run is
still decided at run time by `dit::available`. Verified locally with
`-C target-cpu=generic` (library build and `check.py`). CI now runs the
`test` job (formatting, clippy and every test) and the `dit-codegen` job
natively on `ubuntu-24.04-arm` as well, so the build on aarch64 Linux is
guarded from here on. On Apple M5 the DIT tests and the codegen check
pass unchanged.

### L01. Low — the identity of the modulus 1

`VALID_MODULUS` admits N = 1, whose only canonical value is 0, but `one()`
stored 1, and `is_one` and `pow(0)` followed it. `one()` is now `1 % N` and
`is_one` compares with the same value. The modulus 1 stays valid: every
safe constructor already reduced, and the cryptographic sets never use it.
The new test `identities_are_canonical_at_the_smallest_moduli` covers
N = 1, 2, 3, 3329 and 8380417. For every pair from a set of extreme inputs
it checks that `new`, `ct_new`, the operators, the `ct_*` operations,
`pow`, `inverse` and the identities give canonical values, and that
`one() == new(1) == ct_new(1)`.

### L02. Low — the example's cipher state was not wiped

`aes-gcm = "0.11"` leaves its `zeroize` feature off, so the expanded AES
key and the GHASH state stayed in memory after the cipher was dropped,
while the example said "Secrets wiped on drop". The dev-dependency now
enables `zeroize`. `cargo tree -e features` confirms it reaches `aes` and
`ghash`. `hybrid_decrypt` also returns the plaintext in `Zeroizing`; a
dev-only `zeroize/alloc` makes that possible, and the library's own
`zeroize` remains without features. The example's text now lists what is
wiped and says that compiler temporaries, the caller's plaintext, and
register or stack residue are not covered.

### L03. Low — proof coverage stated more broadly than proved

The review is correct on each point. `NTT.v` listed a multiplication
correspondence and a round trip it does not prove. `ConstantTime.v`
defines `ct_is_zero_spec` but proves only supporting lemmas, not the shift
formula. `ModularArithmetic.v` does not model constant-time negation or
`ct_new`. No theorem connects any model to the Rust code.

**Change.** The README's formal-verification section now opens by saying
the proofs concern hand-written integer models. It states that the Rust
code, the NEON (Montgomery) backend and compiled timing are not formally
verified, and gives a table mapping each claim to its theorem and scope.
The headers of `NTT.v`, `ConstantTime.v` and `ModularArithmetic.v` list
what each file proves and what it does not; no theorem changed. The proof
statements in `COMPLIANCE.md`, `src/lib.rs` and `BENCHMARKS.md` were
corrected to match. Two stale timing statements were replaced:
`src/modn_ct.rs` claimed multiplies are fixed-latency on every 64-bit core
and that no timing checks had run, and `src/ntt.rs` repeated the first
claim. Both now point to DIT and to the CI timing checks.

### L04. Low — the performance headline was not the library's

The README's table and its "~1.18x faster than LibOQS" timed
`examples/kyber_benchmark.rs`, a standalone implementation without the
library's input checks, DIT and wiping. `benches/api.rs` is a committed
Criterion harness over the public API of all seven sets. On Apple M5 with
rustc 1.98.1 and this commit, ML-KEM-512 measures 5.43 + 6.37 + 10.23 µs
(keygen, encaps, decaps), about 22.0 µs per session. The README now leads
with those figures, places the prototype table under its own heading, and
says that no like-for-like comparison of the public API with LibOQS has
been run. No new LibOQS measurement was made.

### L05. Low — the encryption example's protocol claim

The example and README called ML-KEM + AES-GCM "the pattern used in TLS 1.3
and Signal's PQXDH". It is now described as an unauthenticated KEM/DEM. A
valid tag authenticates neither the sender nor the recipient's key, and
there is no classical contribution and no key schedule. The text names what
hybrid TLS (RFC 10024) and PQXDH add, and the example's closing summary
says the same.

### Other points of the review

- **Clippy on rustc 1.95.** `src/slh.rs` allows
  `clippy::chunks_exact_to_as_chunks`, a lint older Clippy does not know.
  CI uses current stable and the crate declares no minimum Rust version,
  so this was left as is.
- **Timing on ARM64.** The dudect and Valgrind jobs run on x86-64 Linux
  only. The new `dit-codegen` job checks the AArch64 code paths around DIT
  on macOS arm64; a dudect run on arm64 in CI is still open.
- **Human review.** The review recommends an independent human
  implementation and side-channel review before security-critical
  production use. That remains open, as in the earlier records.
- The other limits the review lists are already recorded above: the
  ML-DSA timing claim conditioned on the loop count, the best-effort stack
  scrub, the external-μ interface, and FIPS conformance not being module
  validation. The review raised them as known limits, not as findings.

### Verification record (remediation)

On macOS arm64 (Apple M5), rustc 1.98.1:

- `cargo test --release`: 118 passed; `cargo test`: 118 passed;
  `cargo test --release --features getrandom`: 126 passed.
- `cargo clippy --all-targets -D warnings`, with no features, with
  `getrandom` and with `ct-bench`: clean. `cargo fmt --check`: clean.
- no_std builds (`--no-default-features`, `--features alloc`), the
  examples, and the `wasm` build for `wasm32-unknown-unknown`: build.
- `python3 tests/dit_codegen/check.py`: passes (8 probes at 5 levels, 21
  library intervals); 16 failures against the original `src/dit.rs`.
- `cargo run --release --example hybrid_pq_aes`: round trip and tamper
  checks pass.
- `cargo run --release --features ct-bench --example ct_dudect` on Apple
  M5: 15 benches, worst gated |t| = 3.08 (threshold 4.5).
- `RUSTFLAGS="-C target-cpu=generic"`: the library builds, and `check.py`
  passes with the register printed as `S3_3_C4_C2_5`.

### Residual risks

- The DIT guard is checked on the emitted code of the toolchains CI uses.
  A future compiler could still reorder the code; the CI job is there to
  catch that.
- The review's wider recommendation stands: an independent human
  cryptographic and side-channel review, including the category 5 code.

---

## Seals

### 2026-10-10

```
┌─────────────────────────────────────────────────────────────┐
│  AUDITED BY MYTHOS                                          │
│  Claude Mythos 5.1 · Anthropic                              │
│                                                             │
│  Reviewed commit  7440768854538b9e86657f9f66e407be1cef9b6b  │
│  Branch           main                                      │
│  Audit started    2026-10-10T06:01:40Z                      │
│  Audit sealed     2026-10-10T06:29:14Z                      │
│  Elapsed          27 minutes, review and remediation        │
│  Remediation      commit aeaedd9 (introduces this file)     │
│                                                             │
│  Follow-up        timing verification, stack scrub,         │
│                   proofs in CI; commit after aeaedd9        │
│  Follow-up sealed 2026-10-10T06:55:38Z                      │
│  Elapsed, total   53 minutes (26 for the follow-up)         │
└─────────────────────────────────────────────────────────────┘
```

Operator: Daniel Thompson-Yvetot (CrabNebula Ltd), who selected the
remediation options (zeroize crate, getrandom feature, removal of proof
artefacts, single commit on a branch).

### 2026-11-20

```
┌─────────────────────────────────────────────────────────────┐
│  AUDITED BY MYTHOS                                          │
│  Claude Mythos 5.2 · Anthropic                              │
│                                                             │
│  Reviewed commit  46754f2fccb0a501be278fb2fab63b670101a33d  │
│                   (five commits behind main; see the record)│
│  Re-checked at    6c1ae92f2bf14eb56b5d48d1e7fc6f7ca5843683  │
│  Audit started    2026-11-20T19:55:36Z                      │
│  Audit sealed     2026-11-20T20:21:35Z                      │
│  Elapsed          26 minutes, review and remediation        │
│  Findings         1 medium (fixed earlier by 19a4d3a),      │
│                   3 low, 4 informational                    │
│  Remediation      the 3 low findings; commit 0970a00        │
│  Open             informational findings 5 to 8             │
│                                                             │
│  Follow-up        src/dsa.rs, src/keccak.rs and the kem.rs  │
│                   changes, at 6c1ae92: no finding above     │
│                   informational                             │
│  Follow-up sealed 2026-11-20T20:47:24Z                      │
│  Elapsed, total   52 minutes                                │
└─────────────────────────────────────────────────────────────┘
```

Operator: Daniel Thompson-Yvetot (CrabNebula Ltd), who asked for the review,
for the medium and low findings to be fixed, for the follow-up review, and
for this record. The start time is that of the review session's working
directory.

### 2026-12-03

```
┌─────────────────────────────────────────────────────────────┐
│  AUDITED BY OPUS                                            │
│  Claude Opus 5.5 · Anthropic                                │
│                                                             │
│  Reviewed commit  db09eda2327d4734dd7d6dd907899d1b430de410  │
│                   (level-5; merged to main as bee10ea)      │
│  First pass       Claude Fable 5.2, three reviewers         │
│    started        2026-12-03T04:33:56Z                      │
│  Second pass      Claude Mythos 5.2                         │
│    started        2026-12-03T04:49:22Z                      │
│  Final review     Claude Opus 5.5, three reviewers          │
│    started        2026-12-03T04:55:30Z                      │
│  Audit sealed     2026-12-03T05:03:53Z                      │
│  Elapsed          30 minutes, three passes and the record   │
│  Findings         none at medium or above;                  │
│                   2 informational, 7 observations           │
│  Remediation      both informational findings: commit       │
│                   db09eda and the commit adding this record │
│  Follow-up        observations O1 to O3, at the operator's  │
│                   request: commit cef8bae                   │
│  Follow-up sealed 2026-12-03T05:21:48Z                      │
│  Open             observations O4 to O7                     │
│                                                             │
│  Limitation       AI review only; the first two passes      │
│                   share the author's model. Not an          │
│                   independent audit                         │
└─────────────────────────────────────────────────────────────┘
```

Operator: Daniel Thompson-Yvetot (CrabNebula Ltd), who asked for the
category 5 parameter sets, for the review, for the passes by Mythos and by
Opus, for this record, and for observations O1 to O3 to be remediated
before it was published. The start times are when each pass began; the
seal time is when the record was first written, and the follow-up seal
when the remediation was added to it.
