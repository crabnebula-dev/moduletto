# moduletto for TypeScript and JavaScript

ML-KEM (FIPS 203), ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) from
[moduletto](../../README.md). On Node.js the package loads the native addon
(`native/moduletto.node`, built from `bindings/node`), which keeps the core
library's AArch64 DIT protection, and falls back to WebAssembly if it is
missing. Browsers and bundlers get WebAssembly.

```sh
npm install
npm run build     # native addon, WebAssembly (needs wasm-bindgen), tsc
npm test          # MODULETTO_BACKEND=native or =wasm forces a backend
```

```ts
import { init, mlKem768, mlDsa65, wipe } from "@crabnebula/moduletto";

await init(); // loads WebAssembly in browsers; nothing to do on Node.js

const { encapsulationKey, decapsulationKey } = mlKem768.keygen();
const { ciphertext, sharedSecret } = mlKem768.encaps(encapsulationKey);
const secret = mlKem768.decaps(decapsulationKey, ciphertext);

const { publicKey, secretKey } = mlDsa65.keygen();
const msg = new TextEncoder().encode("message");
const ctx = new TextEncoder().encode("app");
const sig = mlDsa65.sign(secretKey, msg, ctx);
mlDsa65.verify(publicKey, msg, sig, ctx); // true
wipe(secretKey);
```

The parameter sets are `mlKem512`, `mlKem768`, `mlKem1024`, `mlDsa65`,
`mlDsa87`, `slhDsaShake256s` and `slhDsaShake256f`. Pass
`{ deterministic: true }` as the fourth argument of `sign` for deterministic
signing. Errors throw `ModulettoError`, whose `code` is one of `ErrorCode`;
`verify` returns `false` for a signature that does not verify. `backend()`
says which backend is in use.

In a browser, if the bundler does not serve `moduletto_bg.wasm` next to
the JavaScript, pass its URL or bytes: `await init(new URL("…/moduletto_bg.wasm", import.meta.url))`.

## WebCrypto interface

`@crabnebula/moduletto/webcrypto` (Node.js and browsers) exports `Moduletto`, an object
with the members of the platform's `Crypto`: `subtle`, `getRandomValues` and
`randomUUID`. Its `subtle` serves ML-KEM, ML-DSA and SLH-DSA from moduletto
and passes every other algorithm to the platform's own WebCrypto, so it can
stand wherever `globalThis.crypto` does.

```ts
import { Moduletto } from "@crabnebula/moduletto/webcrypto";

const crypto = new Moduletto();              // or new Moduletto({ global: true })

// ML-KEM, with the shared secret as an AES key of the platform
const kem = await crypto.subtle.generateKey("ML-KEM-768", true, ["encapsulateKey", "decapsulateKey"]);
const { sharedKey, ciphertext } = await crypto.subtle.encapsulateKey(
  "ML-KEM-768", kem.publicKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
const received = await crypto.subtle.decapsulateKey(
  "ML-KEM-768", kem.privateKey, ciphertext, "AES-GCM", false, ["decrypt"]);

// ML-DSA, with a context string
const dsa = await crypto.subtle.generateKey("ML-DSA-65", false, ["sign", "verify"]);
const algorithm = { name: "ML-DSA-65", context: new TextEncoder().encode("app") } as const;
const signature = await crypto.subtle.sign(algorithm, dsa.privateKey, data);
await crypto.subtle.verify(algorithm, dsa.publicKey, signature, data);   // true

// Everything else is the platform's
await crypto.subtle.digest("SHA-256", data);
```

In a browser, a worker or a bundle the same import gives the WebAssembly
build over `globalThis.crypto`, with one more step: `await init()` before the
first `new Moduletto()`. On Node.js `init()` does nothing, so code that calls
it runs on both.

```ts
import { init, Moduletto } from "@crabnebula/moduletto/webcrypto";

await init();                                // or init(url | Response | bytes of moduletto_bg.wasm)
new Moduletto({ global: true });             // crypto.subtle now has ML-KEM, ML-DSA and SLH-DSA
```

`@crabnebula/moduletto/webcrypto/web` names the browser build on any
platform. Its typings take the platform's types from `node:crypto`, so a
browser project that type-checks them needs `@types/node`; the DOM types of
`Crypto` and `CryptoKey` match these in structure.

Method names, parameter names, key formats, key usages and error names are
those of the WICG draft
[Modern Algorithms in the Web Cryptography API](https://wicg.github.io/webcrypto-modern-algos/),
which Node.js also implements for ML-KEM and ML-DSA from version 24.7.

| | ML-KEM-512, -768, -1024 | ML-DSA-65, -87 | SLH-DSA-SHAKE-256s, -256f |
|---|---|---|---|
| Methods | `generateKey`, `importKey`, `exportKey`, `getPublicKey`, `encapsulateKey`, `encapsulateBits`, `decapsulateKey`, `decapsulateBits` | `generateKey`, `importKey`, `exportKey`, `getPublicKey`, `sign`, `verify` | as ML-DSA |
| Key usages | `encapsulateKey`, `encapsulateBits` (public); `decapsulateKey`, `decapsulateBits` (private) | `verify` (public); `sign` (private) | as ML-DSA |
| Public key formats | `raw-public`, `spki`, `jwk` | `raw-public`, `spki`, `jwk` | `raw-public`, `spki`, `jwk` |
| Private key formats | `raw-seed` (64 bytes), `pkcs8`, `jwk` | `raw-seed` (32 bytes), `pkcs8`, `jwk` | `raw-private` (128 bytes), `pkcs8`, `jwk` |

`new Moduletto(config)` takes these options, all optional:

| Option | Meaning | Default |
|---|---|---|
| `backend` | `"native"` or `"wasm"` | `MODULETTO_BACKEND`, else native, else WebAssembly |
| `algorithms` | The algorithm names moduletto serves; the rest go to the platform | all seven |
| `platform` | The WebCrypto implementation behind this one, also the source of randomness | `webcrypto` of `node:crypto`; in a browser, `globalThis.crypto` as it was at import |
| `global` | Install as `globalThis.crypto` at once | `false` |

`install()` and `uninstall()` do the same later. `supports(operation,
algorithm, lengthOrAdditionalAlgorithm)` is the draft's
`SubtleCrypto.supports` for the instance.

The typings are strict where WebCrypto's are loose. Algorithm names are
literal types, a key carries its algorithm and whether it is public or
private, and the compiler rejects an ML-KEM key with the usage `"sign"`,
signing with a public key, or a key of another parameter set.

What differs from a native implementation:

- **Keys are `ModulettoCryptoKey` objects.** The platform gives no way to
  construct its `CryptoKey`. They have the same four properties, but
  `instanceof CryptoKey` is false, `structuredClone` does not copy them, and
  `wrapKey` and `unwrapKey` reject them with `NotSupportedError`. The shared
  key of `encapsulateKey` and `decapsulateKey` is a real `CryptoKey`.
- **Only this object is replaced.** `install()` sets `globalThis.crypto`.
  The global classes `CryptoKey` and `SubtleCrypto`, and so the static
  `SubtleCrypto.supports`, stay the platform's.
- **PKCS #8** is exported in the seed-only form and imported from the seed
  or seed-and-key forms. A private key without its seed is rejected with
  `NotSupportedError`, as the draft has it.
- **Stricter in two places.** `importKey` rejects a public key of the wrong
  length with `DataError`, where the draft lets it fail at use. `verify`
  returns `false` for a signature of the wrong length.
- **Signing is hedged.** WebCrypto has no parameter for the deterministic
  variant; use the package's own API (`mlDsa65.sign` with
  `{ deterministic: true }`) for that.
- **Key material lives in JavaScript memory.** `wipeKey(key)` overwrites
  what a key holds and ends its use; that is best effort, as any wiping in
  JavaScript is.
- **ML-DSA-44 and the other SLH-DSA sets** are not in moduletto. Their names
  go to the platform, which may or may not have them.

