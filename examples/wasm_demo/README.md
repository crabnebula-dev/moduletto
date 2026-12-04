# Moduletto WebAssembly demo

A browser page that runs the crate's `wasm` feature: ML-KEM (FIPS 203),
ML-DSA (FIPS 204) and SLH-DSA (FIPS 205), plus the modular arithmetic and NTT
underneath ML-KEM. Everything on the page is computed by the Rust library
compiled to `wasm32-unknown-unknown`.

`examples/wasm_usage.rs` makes the same calls natively, section by section:

```sh
cargo run --release --example wasm_usage --features getrandom
```

## Run it

```sh
rustup target add wasm32-unknown-unknown
cargo install wasm-bindgen-cli --version <the wasm-bindgen version in Cargo.lock> --locked
./build.sh
./serve.sh          # http://localhost:8080; ./serve.sh 9000 for another port
```

`build.sh` uses the wasm-bindgen CLI when its version matches `Cargo.lock`,
which is the pairing CI uses for the TypeScript package. Otherwise it falls
back to `wasm-pack`. It writes `pkg/` at the repository root; `pkg` in this
folder is a link to it.

`./build.sh --small` builds with `opt-level = "z"`. The module is smaller and
the cryptography slower.

The page must be served over HTTP. It loads ES modules, a module worker and
WebAssembly, and browsers refuse all three from `file://` URLs. WebCrypto,
which two sections use, needs a secure context; `localhost` counts as one.

## Files

| File | Purpose |
|---|---|
| `index.html` | Markup and styles |
| `demo.js` | Page logic; calls the arithmetic exports on the main thread |
| `worker.js` | Runs the KEM and signature exports in a module worker |
| `kat.json` | Link to `bindings/kat.json`, the known answers of every binding |
| `pkg` | Link to the build output (not in git) |
| `build.sh`, `serve.sh` | Build the module; serve this folder |

## What the page shows

| Section | Exports used | What it demonstrates |
|---|---|---|
| Parameter sets | `sizes`, `version`, `backend` | The seven sets and their sizes |
| Key encapsulation | `kemKeygen`, `kemEncaps`, `kemDecaps`, `kemCheckEncapsulationKey`, `kemCheckDecapsulationKey` | ML-KEM-512, -768 and -1024; implicit rejection of a tampered ciphertext |
| Signatures | `sigKeygen`, `sigSign`, `sigVerify` | ML-DSA-65 and -87, SLH-DSA-SHAKE-256s and -256f; hedged and deterministic signing; context strings; rejection after any change |
| KEM/DEM encryption | `kemKeygen`, `kemEncaps`, `kemDecaps` | ML-KEM-768 with AES-256-GCM from WebCrypto, as in `examples/hybrid_pq_aes.rs` |
| Known answers | `kemKeygenFromSeed`, `sigKeygenFromSeed`, `sigSign` | The module's output matches the native library's for every set |
| Arithmetic and NTT | `mod_*`, `poly_*`, `perf_test_*` | Arithmetic mod 3329; NTT round trip; NTT multiplication checked against a schoolbook product computed in JavaScript |
| Benchmark | all of the KEM and signature exports | Mean time per call in this browser |

## Calling the exports from your own page

For applications, prefer the TypeScript package in `bindings/typescript`. It
wraps these exports with typed parameter sets and splits the results. The raw
exports look like this:

```js
import init, * as moduletto from "./pkg/moduletto.js";

await init();

const ML_KEM_768 = 1; // ids: see "Parameter sets" below
const [ekLen, dkLen, ctLen] = moduletto.sizes(ML_KEM_768);

const pair = moduletto.kemKeygen(ML_KEM_768);            // ek ‖ dk
const ek = pair.slice(0, ekLen);
const dk = pair.slice(ekLen);

const sent = moduletto.kemEncaps(ML_KEM_768, ek);        // ct ‖ ss
const ct = sent.slice(0, ctLen);
const senderSecret = sent.slice(ctLen);

const receiverSecret = moduletto.kemDecaps(ML_KEM_768, dk, ct);
```

Signatures follow the same pattern:

```js
const ML_DSA_65 = 3;
const [pkLen] = moduletto.sizes(ML_DSA_65);
const keys = moduletto.sigKeygen(ML_DSA_65);             // pk ‖ sk
const pk = keys.slice(0, pkLen);
const sk = keys.slice(pkLen);

const msg = new TextEncoder().encode("message");
const ctx = new TextEncoder().encode("app");
const sig = moduletto.sigSign(ML_DSA_65, sk, msg, ctx, false); // false: hedged
moduletto.sigVerify(ML_DSA_65, pk, msg, ctx, sig);             // true
```

Errors are thrown as `Error("moduletto error <code>: <message>")`, with the
codes of the C ABI. `sigVerify` returns `false` for a signature that does not
verify and throws only for malformed input.

### Parameter sets

| Id | Set | Standard | `sizes(id)`: public key, secret key, ciphertext or signature, shared secret, seed |
|---:|---|---|---|
| 0 | ML-KEM-512 | FIPS 203 | 800, 1632, 768, 32, 64 |
| 1 | ML-KEM-768 | FIPS 203 | 1184, 2400, 1088, 32, 64 |
| 2 | ML-KEM-1024 | FIPS 203 | 1568, 3168, 1568, 32, 64 |
| 3 | ML-DSA-65 | FIPS 204 | 1952, 4032, 3309, 0, 32 |
| 4 | ML-DSA-87 | FIPS 204 | 2592, 4896, 4627, 0, 32 |
| 5 | SLH-DSA-SHAKE-256s | FIPS 205 | 64, 128, 29792, 0, 96 |
| 6 | SLH-DSA-SHAKE-256f | FIPS 205 | 64, 128, 49856, 0, 96 |

## Limits of this build

- **Portable backend only.** `wasm32` has no NEON and no FEAT_SHA3, so the
  module uses the scalar i64 kernel and the scalar Keccak. The AArch64
  `PSTATE.DIT` guard of the native library does not exist on this target.
- **No timing evidence for WebAssembly.** The source is branchless on
  secrets, but the repository's dudect, Valgrind and DIT code-generation
  checks run on native builds. What a JavaScript engine's compiler does with
  the module is outside them.
- **Secrets in JavaScript memory.** The module wipes its own buffers. The
  `Uint8Array` copies it returns belong to the caller, and `fill(0)` is the
  only tool JavaScript offers. The demo also passes keys between the page and
  its worker by structured clone, which makes further copies it cannot wipe.
- **Timings are local.** The benchmark section describes one browser on one
  machine. Browsers round `performance.now()`, so single calls under a
  millisecond are coarse; the benchmark averages over many calls. The native
  figures in the repository README were measured differently and are not
  comparable.
- **A demonstration.** The page has had no security review as an application.
  Do not put real keys into it.

## Troubleshooting

| Symptom | Cause and fix |
|---|---|
| "The WebAssembly module did not load" | `pkg/` is missing or stale. Run `./build.sh`. |
| Nothing loads, console shows CORS errors | The page was opened from the file system. Use `./serve.sh`. |
| `build.sh` reports a wasm-bindgen version mismatch | Install the CLI at the version it prints, or install `wasm-pack`. |
| `pkg` or `kat.json` is a small text file | The checkout did not create symbolic links (common on Windows). `build.sh` restores `pkg`; copy `bindings/kat.json` here by hand. |

## License

MIT or Apache-2.0, as the rest of the repository.
