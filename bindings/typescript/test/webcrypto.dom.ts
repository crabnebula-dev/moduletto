// Compile-time checks of the package's declarations as a browser project
// sees them: the DOM types and no Node.js types (`tsc -p tsconfig.dom.json`,
// which reads the built `dist/*.d.ts` and checks those files too). Never run.

import { init as initCore, kems } from "../dist/web.js";
import {
  init,
  initSync,
  initialized,
  Moduletto,
  type ModulettoCryptoKey,
  type ModulettoCryptoKeyPair,
} from "../dist/webcrypto-web.js";

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
function same<A, B>(_proof: Equal<A, B>): void {}

export async function checks(data: Uint8Array<ArrayBuffer>, compiled: WebAssembly.Module): Promise<void> {
  await init();
  await init(new URL("moduletto_bg.wasm", location.href));
  await init(fetch("/moduletto_bg.wasm"));
  await initCore(compiled);
  initSync(compiled);
  const loaded: boolean = initialized();

  // The platform is the DOM's Crypto, and so are its keys.
  const moduletto = new Moduletto({ platform: globalThis.crypto, preferPlatform: true, backend: "wasm", global: true });
  const subtle = moduletto.subtle;
  const asCrypto: Pick<Crypto, "getRandomValues" | "randomUUID"> = moduletto;

  const kem = await subtle.generateKey("ML-KEM-768", true, ["encapsulateKey", "decapsulateKey"]);
  same<typeof kem, ModulettoCryptoKeyPair<"ML-KEM-768">>(true);
  const { sharedKey, ciphertext } = await subtle.encapsulateKey(
    "ML-KEM-768",
    kem.publicKey,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt"],
  );
  same<typeof sharedKey, CryptoKey>(true);
  same<typeof ciphertext, ArrayBuffer>(true);
  // The shared key goes to the browser's own SubtleCrypto.
  const sealed = await globalThis.crypto.subtle.encrypt({ name: "AES-GCM", iv: data }, sharedKey, data);
  const mine = await subtle.decapsulateKey("ML-KEM-768", kem.privateKey, ciphertext, "AES-GCM", false, ["decrypt"]);
  same<typeof mine, CryptoKey>(true);
  await subtle.decrypt({ name: "AES-GCM", iv: data }, mine, sealed);

  // Classical algorithms keep the DOM's types, in and out.
  const ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const ecKey: CryptoKey = ec.privateKey;
  const native = await globalThis.crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const ecdsa: ArrayBuffer = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, native.privateKey, data);
  const hmac: CryptoKey = await subtle.importKey("raw", data, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const jwk: JsonWebKey = await subtle.exportKey("jwk", hmac);
  await subtle.importKey("jwk", jwk, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const digest: ArrayBuffer = await subtle.digest("SHA-256", data);
  const bits: ArrayBuffer = await subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: data, info: data }, hmac, 256);

  // Signatures, and a private key at rest under a key of the browser.
  const dsa = await subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
  const signature = await subtle.sign({ name: "ML-DSA-65", context: data }, dsa.privateKey, data);
  const valid: boolean = await subtle.verify("ML-DSA-65", dsa.publicKey, signature, data);
  const wrapping = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  const wrapped: ArrayBuffer = await subtle.wrapKey("pkcs8", dsa.privateKey, wrapping, { name: "AES-GCM", iv: data });
  const unwrapped = await subtle.unwrapKey("pkcs8", wrapped, wrapping, { name: "AES-GCM", iv: data }, "ML-DSA-65", false, ["sign"]);
  same<typeof unwrapped, ModulettoCryptoKey<"ML-DSA-65">>(true);
  // The browser's own wrapKey is still there.
  await subtle.wrapKey("raw", hmac, wrapping, { name: "AES-GCM", iv: data });

  // @ts-expect-error an ML-KEM key does not sign
  await subtle.generateKey("ML-KEM-768", true, ["sign"]);
  // @ts-expect-error the key is of another parameter set
  await subtle.verify("ML-DSA-87", dsa.publicKey, signature, data);
  // @ts-expect-error a private key does not verify
  await subtle.verify("ML-DSA-65", dsa.privateKey, signature, data);
  // @ts-expect-error not a backend
  new Moduletto({ backend: "openssl" });

  const random: Uint8Array = moduletto.getRandomValues(new Uint8Array(16));
  void [loaded, asCrypto, kems, ecKey, ecdsa, digest, bits, valid, random];
}
