# Compliance status of moduletto

## Statement

**moduletto is free and open-source software stewarded by CrabNebula Ltd.** CrabNebula publishes it under MIT OR Apache-2.0 and supports its development on a sustained basis. CrabNebula does not sell it, place it on the market or make it available on the market as a product. It is not monetised in any form.

Under Regulation (EU) 2024/2847 (Cyber Resilience Act), CrabNebula therefore acts for moduletto as an **open-source software steward** (Article 3(14)), not as its manufacturer. The obligations for manufacturers do not apply to moduletto: CE marking, EU declaration of conformity, conformity assessment, Annex I essential requirements, Annex II user information and Annex VII technical documentation. The lighter steward regime of Article 24 applies instead, and is set out below.

## Basis in the Regulation

Article 2(1) applies the CRA to products with digital elements **made available on the market**. Article 3(22) defines making available on the market as supply for distribution or use on the Union market **in the course of a commercial activity, whether in return for payment or free of charge**.

The operative basis for this status is therefore not that moduletto is free of charge. Free supply in the course of a commercial activity is still making available on the market. The basis is that CrabNebula supplies moduletto **outside any commercial activity**: it is published as free and open-source software (Article 3(48)), with no price, no paid support tied to it, and no other monetisation. Recitals 18 and 19 describe this distinction.

An open-source software steward is a legal person, other than a manufacturer, that systematically provides sustained support for the development of specific free and open-source software intended for commercial activities, and ensures its viability (Article 3(14)). That describes CrabNebula's role here: moduletto is intended to be used by others, including in commercial products, and CrabNebula maintains it.

## Obligations CrabNebula accepts as steward

Article 24 sets three obligations. CrabNebula meets them as follows.

| Article | Obligation | How it is met |
|---|---|---|
| 24(1) | Put in place and document a cybersecurity policy that fosters secure development and effective vulnerability handling, including voluntary reporting of vulnerabilities | The policy in the next section |
| 24(2) | Cooperate with market surveillance authorities, on request, to mitigate risks posed by the software | CrabNebula answers such requests through the contact below and provides the documentation it holds |
| 24(3) | Article 14(1) reporting, to the extent CrabNebula is involved in development; Article 14(3) and (8), to the extent severe incidents affect systems CrabNebula provides for development | CrabNebula notifies actively exploited vulnerabilities in moduletto and qualifying incidents through the single reporting platform, within the Article 14 deadlines |

Article 64(10)(b) excludes administrative fines against open-source software stewards. That exclusion does not reduce the obligations above.

## Cybersecurity policy (Article 24(1))

**Scope.** This policy covers the moduletto source code in this repository, its build and test configuration, and its published releases.

**Secure development.**

- Changes are merged by the maintainer. Merge commits and releases are signed; commits that arrive through pull requests may carry the contributor's signature or none.
- Security reviews and their remediation are recorded in `audits/`, each with the reviewed commit hash and a timestamp. Findings are fixed in the tree before the review is published.
- The ML-KEM implementation (`src/kem.rs`) is tested against the NIST ACVP vectors for ML-KEM-512, ML-KEM-768 and ML-KEM-1024. The tests cover key generation, encapsulation, decapsulation and the FIPS 203 input checks (`tests/kem_kat.rs`). CI runs them on every push and pull request (`.github/workflows/ci.yml`), on x86-64 Linux and on arm64 macOS, so both the scalar and the NEON code paths are tested.
- The ML-DSA implementation (`src/dsa.rs`) is tested against the NIST ACVP vectors for ML-DSA-65 and ML-DSA-87: key generation, signature generation through the pure, internal and external-μ interfaces (deterministic and hedged), and signature verification including the negative cases (`tests/dsa_kat.rs`). HashML-DSA is not implemented. CI runs these tests on both platforms as well.
- The SLH-DSA implementation (`src/slh.rs`) is tested against the NIST ACVP vectors for SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f: key generation, signature generation through the pure and internal interfaces (deterministic and hedged), and signature verification including the negative cases (`tests/slh_kat.rs`). The SHA2 parameter sets and HashSLH-DSA are not implemented. CI runs these tests on both platforms as well.
- ML-KEM-1024, ML-DSA-87 and the SLH-DSA implementation were added on 2026-12-03 and reviewed the same day (`audits/`, no finding at medium or above). The reviewers were AI models (Claude Fable 5.2, Claude Mythos 5.2 and Claude Opus 5.5), and the first two share the author's model, so that review is not an independent audit. The dudect and Valgrind checks cover ML-KEM-1024 and ML-DSA-87 but not SLH-DSA.
- Secret-dependent arithmetic uses the branch-free code paths documented in the crate. The Rocq proofs in `proofs/` establish properties of hand-written integer models of the Barrett reductions, the branchless add/sub/select/swap/less-than, and facts about the Kyber NTT parameters; the README maps each claim to its theorem. They are not proofs about the Rust code: the implementation, its NEON backend and the timing of compiled code are not formally verified. They do not cover the ML-DSA NTT or its reductions, which unit tests check against the FIPS 204 definitions instead. The fuzz targets in `fuzz/` check the NTT and the constant-time arithmetic against reference results, and ML-DSA signature and key decoding and sign-then-verify round trips.
- Secret material (seeds, noise, Keccak states, re-encryption state, internal key structs) is wiped with `zeroize`. For ML-DSA this includes the private key polynomials, μ, the mask and the rejected candidate signatures. ML-DSA verification wipes its buffers for tr, μ, w′, the w₁′ encoding and the recomputed c̃, as FIPS 204 section 3.6.3 asks for intermediates that may be sensitive. It computes μ in place rather than returning it by value. A stack scrub follows each ML-KEM operation and each ML-DSA and SLH-DSA key generation and signing, and `tests/stack_scrub.rs` checks it in the release and debug profiles. Verification is not followed by a stack scrub. Copies in callee frames, such as the Keccak permutation's locals, or in compiler spill slots can therefore remain after it returns. Decapsulation does not branch on secret data; the implicit-rejection comparison goes through `subtle` and the rounding divisions by q are fixed-point multiplications. ML-DSA key generation and signing branch only on the signing loop count, which FIPS 204 lets vary, and on the rejection of sampling candidates, which this crate treats as public (see the `dsa` module documentation). The loop count dominates signing time and its distribution depends on the private key, so the timing claim for signing holds at a given loop count. The dudect test compares two keys at the same count. `ExpandA` branches on the public seed ρ. On AArch64 the ML-KEM and ML-DSA entry points run with `PSTATE.DIT` set.
- Timing behaviour is checked in CI by a dudect statistical test and a Valgrind-based (ctgrind-style) secret-tracking check; the Rocq proofs are built in CI as well. The ML-DSA cases of the Valgrind check first passed in the CI constant-time job on 2026-10-28 (GitHub Actions run 40753126905).
- Dependencies are kept minimal: `subtle` and `zeroize`, plus `getrandom` behind an optional feature. CI runs `cargo audit` against the RustSec advisory database on every push, and Dependabot proposes dependency and GitHub Action updates weekly. Known-vulnerable dependencies are removed or updated when advisories are published.

**Vulnerability handling.**

- Report a vulnerability privately through GitHub's private vulnerability reporting on this repository (Security tab, "Report a vulnerability"), or through the channel in CrabNebula's `security.txt` (<https://crabnebula.dev/.well-known/security.txt>: `security@crabnebula.dev`, PGP key, disclosure policy). Please do not open a public issue. `SECURITY.md` in the repository repeats this.
- CrabNebula acknowledges reports within 5 working days and agrees a disclosure date with the reporter. The default is 90 days after the report, or earlier once a fix is released.
- Fixes are released as a new version with a security advisory that names the affected versions. The advisory credits the reporter unless they ask otherwise.
- CrabNebula notifies actively exploited vulnerabilities under Article 14(1), as described above.

**Voluntary reporting.** CrabNebula shares vulnerability information with users and downstream maintainers through GitHub security advisories. It encourages them to report vulnerabilities they find in moduletto through the same channel.

## Information for integrators

A manufacturer that integrates moduletto into a product it places on the market must exercise due diligence on it as a component (Article 13(5)). That manufacturer, not CrabNebula, carries the CRA obligations for its product. The following supports that due diligence.

| | |
|---|---|
| Licence | MIT OR Apache-2.0. Releases before the relicensing were published under the PolyForm Noncommercial License 1.0.0. |
| Algorithms | ML-KEM-512, ML-KEM-768 and ML-KEM-1024 per FIPS 203, in `moduletto::kem`. Pure ML-DSA-65 and ML-DSA-87 per FIPS 204, in `moduletto::dsa`, with the internal and external-μ interfaces; HashML-DSA is not provided. Pure SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f per FIPS 205, in `moduletto::slh`, with the internal interface; the SHA2 parameter sets and HashSLH-DSA are not provided. |
| Test evidence | NIST ACVP vectors for ML-KEM-512, ML-KEM-768, ML-KEM-1024, ML-DSA-65, ML-DSA-87, SLH-DSA-SHAKE-256s and SLH-DSA-SHAKE-256f in `tests/kat/`, regenerated by `tests/kat/extract.mjs` from a named ACVP-Server commit. For each ML-DSA set: 25 keyGen, 90 sigGen and 45 sigVer cases (`tests/dsa_kat.rs`). For each SLH-DSA set: 10 keyGen, 28 sigGen and 28 sigVer cases (`tests/slh_kat.rs`). |
| Validation | Not validated under FIPS 140-3 (CMVP) or any other certification scheme |
| Randomness | None built in by default. Callers supply randomness from a CSPRNG to the `*_derand` functions, ξ and `rnd` to the ML-DSA functions, and the three seeds and `addrnd` to the SLH-DSA functions. The optional `getrandom` feature adds `keygen()` and `encaps(ek)`, the ML-DSA `keygen()`, `keygen_into` and `sign_hedged()`, and the SLH-DSA `keygen()` and `sign_hedged()`, backed by the OS CSPRNG. |
| Secret handling | Wiped with `zeroize` inside the crate; returned private keys and shared secrets are plain arrays the caller must wipe |
| Security reviews | `audits/`, with reviewed commit and timestamp |
| Dependencies | `subtle` (BSD-3-Clause), `zeroize` (Apache-2.0 OR MIT), optional `getrandom` (MIT OR Apache-2.0) |
| Third-party material | XKCP Keccak (public domain); pqcrystals Kyber reference constants and pqcrystals Dilithium reference formulas (CC0-1.0 or Apache-2.0); FIPS 204 zetas; NIST ACVP vectors (US Government work). Full attributions, dependency licences and licensing history in `NOTICE`. |
| Vulnerability reports | GitHub private vulnerability reporting on this repository |

## What would change this

This status holds only while CrabNebula supplies moduletto outside any commercial activity. Re-run the assessment before any of the following.

| Change | Effect |
|---|---|
| Charging for moduletto, or for a build, a licence exception or a distribution of it | Making available on the market. CrabNebula would become its manufacturer and the full CRA regime would apply. |
| Offering paid technical support for moduletto beyond recovering actual costs, or making it a condition of a paid service | Likely a commercial activity (Recitals 18 and 19). Assess before offering. |
| Monetising moduletto in another way, for example by processing personal data for purposes other than its security, compatibility or interoperability | Likely a commercial activity. Assess before doing so. |
| Embedding moduletto in a CrabNebula product that is placed on the market | moduletto stays stewarded open-source software. The CrabNebula product is in scope, and CrabNebula as its manufacturer must exercise Article 13(5) due diligence on moduletto as a component. |
| Transferring stewardship, or ending sustained support | Update this document. Article 24 applies to whoever acts as steward. |

Treat a change of distribution or funding model as a compliance event.

## Other instruments

This statement covers the CRA only. It is not an assessment against export control rules for cryptography, the GDPR, the NIS2 Directive or any other instrument. It says nothing about products that use moduletto.

## Record

| | |
|---|---|
| Subject | moduletto: modular arithmetic, NTT, ML-KEM (FIPS 203) and ML-DSA (FIPS 204) for lattice cryptography |
| Status | Free and open-source software, stewarded by CrabNebula Ltd. Not placed or made available on the market as a product. Steward obligations under Article 24 apply. |
| Steward | CrabNebula Ltd, Malta (C 103590) |
| Assessed | 2026-09-27 |
| Owner | Denjell |
| Re-assess | On any change in the table above, or on a change to CRA scope guidance |
