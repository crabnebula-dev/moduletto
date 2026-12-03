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

In a browser, if the bundler does not serve `moduletto_wasm_bg.wasm` next to
the JavaScript, pass its URL or bytes: `await init(new URL("…/moduletto_wasm_bg.wasm", import.meta.url))`.
