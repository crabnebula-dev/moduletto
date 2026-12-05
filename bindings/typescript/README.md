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

await init();                                // or init(url | Response | bytes | WebAssembly.Module)
new Moduletto({ global: true });             // crypto.subtle now has ML-KEM, ML-DSA and SLH-DSA
```

`@crabnebula/moduletto/webcrypto/web` names the browser build on any
platform. Both builds can be loaded in one program: each has its own
backend, and a key of one is a key of the other.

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
| `platform` | The WebCrypto implementation behind this one; its `getRandomValues` gives the seeds of `generateKey` | `webcrypto` of `node:crypto`; in a browser, `globalThis.crypto` as it was at import |
| `preferPlatform` | Leave to the platform every algorithm its `SubtleCrypto.supports` reports, so that moduletto serves only what is missing | `false` |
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
  `instanceof CryptoKey` is false, and `structuredClone`, `postMessage` and
  IndexedDB do not carry them: what arrives is an empty object, with no
  error. See "Keeping and moving keys" below. The shared key of
  `encapsulateKey` and `decapsulateKey` is a real `CryptoKey`.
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
  JavaScript is. A key that is not extractable is so by this interface
  only: there is no boundary under it as there is under the platform's.
- **Two sources of randomness.** The seed of `generateKey` comes from the
  platform's `getRandomValues`. Encapsulation and hedged signing draw
  inside the backend: from the operating system in the native addon, from
  `globalThis.crypto.getRandomValues` in WebAssembly.

### In production

**Loading.** In a browser, `init()` fetches and compiles
`moduletto_bg.wasm` (about 300 kB, less compressed), found next to the
JavaScript through `new URL(..., import.meta.url)`, which Vite and webpack 5
resolve. With another bundler, serve the file and pass its URL. A rejected
`init()` (the network, the policy below) may be called again.
`initSync(module)` loads at once from the bytes or a compiled
`WebAssembly.Module`, for code that cannot await; it compiles where it is
called, so prefer `init()` on a page. `initialized()` tells whether either
has run. Cloudflare Workers and the
like do not compile bytes at run time: import the `.wasm` file as a module
there and pass it to `init`.

**Content-Security-Policy.** A page with a `script-src` policy needs
`'wasm-unsafe-eval'` in it, or `init()` rejects. Nothing else is needed:
there is no `eval` and no inline script.

**Secure contexts.** Browsers have `crypto.subtle` on HTTPS and localhost
only. Elsewhere the moduletto algorithms still work, except
`encapsulateKey` and `decapsulateKey`, whose shared key the platform must
import; those, and every classical algorithm, reject with
`NotSupportedError`.

**The main thread.** Every operation runs to its end where it is called;
the promise only delivers the result. ML-KEM and ML-DSA take a few
milliseconds at most. SLH-DSA-SHAKE-256s takes seconds to sign, and -256f
tenths of a second: run those in a worker (`node
examples/wasm_demo/bench.mjs --slow` measures all of them). The interface
works the same there.

**Keeping and moving keys.** To keep a private key, wrap it under a key of
the platform that is not extractable, which IndexedDB stores as it is:

```ts
const wrapping = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
const wrapped = await crypto.subtle.wrapKey("pkcs8", pair.privateKey, wrapping, { name: "AES-GCM", iv });
// store { wrapping, wrapped, iv }; later:
const key = await crypto.subtle.unwrapKey("pkcs8", wrapped, wrapping, { name: "AES-GCM", iv }, "ML-DSA-65", false, ["sign"]);
```

`wrapKey` needs an extractable key, as it does on any platform; unwrap it as
not extractable. To move a key to a worker, export it and import it there.
All formats are the standard ones, so a key made here is read by a platform
that has the algorithm, and the other way round.

**When platforms have the algorithms.** Node.js 24.7 and current Chromium
have `SubtleCrypto.supports`, and some have ML-KEM and ML-DSA. With
`preferPlatform: true` moduletto serves only the algorithms the platform
lacks, and `moduletto.algorithms` lists which. Without it moduletto serves
all seven everywhere, which keeps one implementation across platforms.

**Server-side rendering and bundled servers.** On Node.js the package loads
`native/moduletto.node` or `wasm/node/moduletto.js` with `require`. A
bundler cannot follow that: list the package as external for the server
build (`serverExternalPackages` in Next.js, `ssr.external` in Vite).

**TypeScript.** The typings need TypeScript 5.4 or later and no type
package: the platform's side is typed as whatever `globalThis.crypto` is in
the project, the DOM's `Crypto` or that of `@types/node`. Installing the
object does not change the type of the global `crypto.subtle`; for typed
calls keep the instance (`const crypto = new Moduletto({ global: true })`).
The object is typed to pass as the platform's `Crypto` in `getRandomValues`
and `randomUUID`; its `subtle` is wider than `SubtleCrypto` and is not
assignable to it.

**Constant time.** The native addon keeps the library's constant-time
measures, including DIT on AArch64. WebAssembly runs under a JIT compiler
that promises none: where timing side channels are in scope, on a server,
use the native backend (`backend: "native"` fails rather than fall back).

**Tested with** Node.js 22 and 24, and Chrome and Chromium in a page and a
worker. Firefox and Safari are not tested.
- **ML-DSA-44 and the other SLH-DSA sets** are not in moduletto. Their names
  go to the platform, which may or may not have them.

