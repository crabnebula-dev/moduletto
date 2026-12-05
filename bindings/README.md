# Bindings

ML-KEM-512/768/1024 (FIPS 203), ML-DSA-65/87 (FIPS 204) and
SLH-DSA-SHAKE-256s/f (FIPS 205) of moduletto, for C, WebAssembly, Go,
Python, PHP and TypeScript.

| Directory | What it is | Built with |
|-----------|------------|------------|
| [`../src/bindings.rs`](../src/bindings.rs) | Feature `bindings`: one safe dispatch layer by parameter-set id; every binding goes through it | Cargo |
| [`../src/wasm/pq.rs`](../src/wasm/pq.rs) | Feature `wasm` (the crate's existing WebAssembly build): the KEM and signature exports, next to the arithmetic demo | Cargo, wasm-bindgen |
| [`c/`](c) | Rust crate `moduletto-ffi`: the C ABI, `libmoduletto_ffi.{so,dylib,dll,a}`, and [`include/moduletto.h`](c/include/moduletto.h) | Cargo |
| [`node/`](node) | Rust crate `moduletto-node`: Node.js native addon (N-API) | Cargo |
| [`go/`](go) | Go package, cgo over the static C library | Go |
| [`python/`](python) | Python package, ctypes over the shared C library | none |
| [`php/`](php) | PHP package, FFI over the shared C library | none |
| [`typescript/`](typescript) | TypeScript package: the native addon on Node.js, WebAssembly elsewhere; also a WebCrypto interface (`Moduletto`, a stand-in for `globalThis.crypto`) | tsc |

## What is exposed

For every parameter set, the same operations, and only those of the safe
API:

- KEM: key generation (random or from a seed), encapsulation (fresh
  randomness), decapsulation, and the FIPS 203 input checks of each key.
- Signatures: key generation (random or from a seed), hedged and
  deterministic signing with a context string, and verification.

The `hazmat` interfaces (`sign_internal`, `verify_internal`) and
derandomised encapsulation are not exposed. The arithmetic modules are not
exposed either, except that the `wasm` build still carries the arithmetic
demo exports of `examples/wasm_demo`; the TypeScript package does not wrap
them.

## Conventions

- Keys, ciphertexts, shared secrets, seeds and signatures must have exactly
  the size of their set; anything else is a length error, never truncated or
  padded. Context strings are at most 255 bytes.
- A signature that does not verify is `false` (Python, PHP, TypeScript) or
  `ErrVerify` (Go) or `MODULETTO_ERR_VERIFY` (C). Every other failure is an
  error carrying the C ABI's code (`-1` to `-8`, in
  [`moduletto.h`](c/include/moduletto.h)).
- An invalid ML-KEM ciphertext is not an error: decapsulation returns the
  implicit-rejection secret, as FIPS 203 requires.
- The library wipes every secret it holds before it returns. Secrets handed
  to the caller are the caller's to wipe: in C and Go, its own buffers; in
  Python, the returned `bytearray` (`moduletto.wipe`); in TypeScript, the
  returned `Uint8Array` (`wipe`); in PHP, `sodium_memzero`. Secrets are
  never returned as a view that shares memory with a public value.
- The native builds keep the core library's AArch64 DIT protection (see
  `src/dit.rs`). WebAssembly runs on whatever the JavaScript engine does, so
  prefer the native addon on Node.js; the TypeScript package does so by
  default.

## Building and testing

From the repository root:

```sh
cargo test --release --features bindings --lib bindings::     # dispatch layer
cargo test --release -p moduletto-ffi                          # C ABI
bindings/c/tests/run.sh                                        # C
(cd bindings/python && PYTHONPATH=src python3 -m unittest discover -s tests)
(cd bindings/go && go test ./...)
(cd bindings/php && php -d ffi.enable=1 tests/run.php)
(cd bindings/typescript && npm install && npm run build && npm test)
```

Each package has its own README. CI (`bindings` job) runs all of the above on
Linux, and all but Go and PHP (which its macOS image lacks) on macOS arm64.

## Generated files

[`generate.py`](generate.py) holds the one table of parameter sets, sizes and
error codes, and writes from it the C header, the PHP FFI declarations, and
the per-set tables of Go, Python, PHP and TypeScript. After changing it:

```sh
python3 bindings/generate.py          # write
python3 bindings/generate.py --check  # CI: fail if anything is stale
```

The Rust test `header_matches_the_library` checks the header against the
library's own constants.

## Known answers

[`kat.json`](kat.json) holds SHA-256 digests of seeded key pairs and of
deterministic signatures for every set. Every language's tests check them,
and the Rust test `seeded_outputs_are_the_core_librarys` shows the outputs
are the core library's own. The core library itself is checked against the
NIST ACVP vectors (see the main README).

## Publishing

The packages are prepared but not published: the Rust crates have
`publish = false` and the npm package is `private`. Wheels, Composer and Go
module releases would bundle or locate the shared library per platform;
that is not set up yet.
