// Compile-time checks of the WebCrypto typings (src/webcrypto.ts). Never
// run: `tsc -p tsconfig.types.json` must accept this file, and every
// `@ts-expect-error` line must be an error.

import type { webcrypto } from "node:crypto";
import {
  Moduletto,
  type EncapsulatedBits,
  type EncapsulatedKey,
  type ModulettoCryptoKey,
  type ModulettoCryptoKeyPair,
  type ModulettoJsonWebKey,
  init,
} from "../src/webcrypto.js";
import { Moduletto as WebModuletto, init as initWeb } from "../src/webcrypto-web.js";

type Equal<A, B> = (<T>() => T extends A ? 1 : 2) extends <T>() => T extends B ? 1 : 2 ? true : false;
function same<A, B>(_proof: Equal<A, B>): void {}

export async function checks(): Promise<void> {
  const crypto = new Moduletto({ backend: "native", algorithms: ["ML-KEM-768", "ML-DSA-65"], global: false });
  const subtle = crypto.subtle;

  // generateKey: the pair carries the algorithm name, and usages are those of the family.
  const kem = await subtle.generateKey("ML-KEM-768", true, ["encapsulateKey", "decapsulateBits"]);
  same<typeof kem, ModulettoCryptoKeyPair<"ML-KEM-768">>(true);
  same<typeof kem.publicKey, ModulettoCryptoKey<"ML-KEM-768", "public">>(true);
  same<typeof kem.privateKey.usages, ("encapsulateKey" | "encapsulateBits" | "decapsulateKey" | "decapsulateBits")[]>(true);
  const dsa = await subtle.generateKey({ name: "ML-DSA-65" }, false, ["sign", "verify"]);
  same<typeof dsa.privateKey.algorithm.name, "ML-DSA-65">(true);
  // @ts-expect-error a KEM key cannot sign
  await subtle.generateKey("ML-KEM-768", true, ["sign"]);
  // @ts-expect-error a signature key cannot encapsulate
  await subtle.generateKey("ML-DSA-65", true, ["encapsulateBits"]);

  // Other algorithms keep the platform's types.
  const aes = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  same<typeof aes, webcrypto.CryptoKey>(true);
  same<Awaited<ReturnType<typeof subtle.digest>>, ArrayBuffer>(true);

  // sign and verify: the key must be of the algorithm and of the right half.
  const signature = await subtle.sign({ name: "ML-DSA-65", context: new Uint8Array(4) }, dsa.privateKey, new Uint8Array(1));
  same<typeof signature, ArrayBuffer>(true);
  const valid: boolean = await subtle.verify("ML-DSA-65", dsa.publicKey, signature, new Uint8Array(1));
  // @ts-expect-error signing takes the private key
  await subtle.sign("ML-DSA-65", dsa.publicKey, new Uint8Array(1));
  // @ts-expect-error verifying takes the public key
  await subtle.verify("ML-DSA-65", dsa.privateKey, signature, new Uint8Array(1));
  // @ts-expect-error the key is of another parameter set
  await subtle.sign("ML-DSA-87", dsa.privateKey, new Uint8Array(1));
  // @ts-expect-error the context is bytes
  await subtle.sign({ name: "ML-DSA-65", context: "text" }, dsa.privateKey, new Uint8Array(1));

  // Encapsulation.
  const bits = await subtle.encapsulateBits("ML-KEM-768", kem.publicKey);
  same<typeof bits, EncapsulatedBits>(true);
  const sent = await subtle.encapsulateKey("ML-KEM-768", kem.publicKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  same<typeof sent, EncapsulatedKey>(true);
  same<typeof sent.sharedKey, webcrypto.CryptoKey>(true);
  const secret: ArrayBuffer = await subtle.decapsulateBits("ML-KEM-768", kem.privateKey, bits.ciphertext);
  const received: webcrypto.CryptoKey = await subtle.decapsulateKey("ML-KEM-768", kem.privateKey, sent.ciphertext, "AES-GCM", false, ["decrypt"]);
  await subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12) }, sent.sharedKey, secret);
  // @ts-expect-error encapsulation takes the public key
  await subtle.encapsulateBits("ML-KEM-768", kem.privateKey);
  // @ts-expect-error decapsulation takes the private key
  await subtle.decapsulateBits("ML-KEM-768", kem.publicKey, bits.ciphertext);
  // @ts-expect-error a signature key cannot encapsulate
  await subtle.encapsulateBits("ML-DSA-65", dsa.publicKey);

  // Key formats.
  const jwk = await subtle.exportKey("jwk", dsa.privateKey);
  same<typeof jwk, ModulettoJsonWebKey<"ML-DSA-65">>(true);
  const spki: ArrayBuffer = await subtle.exportKey("spki", dsa.publicKey);
  const imported = await subtle.importKey("spki", spki, "ML-DSA-65", true, ["verify"]);
  same<typeof imported, ModulettoCryptoKey<"ML-DSA-65", "public">>(true);
  const seeded = await subtle.importKey("raw-seed", new Uint8Array(32), { name: "ML-DSA-65" }, false, ["sign"]);
  same<typeof seeded, ModulettoCryptoKey<"ML-DSA-65", "private">>(true);
  await subtle.importKey("jwk", jwk, "ML-DSA-65", true, ["sign"]);
  // @ts-expect-error the JWK is of another algorithm
  await subtle.importKey("jwk", jwk, "ML-DSA-87", true, ["sign"]);
  const derived = await subtle.getPublicKey(seeded, ["verify"]);
  same<typeof derived, ModulettoCryptoKey<"ML-DSA-65", "public">>(true);
  // @ts-expect-error getPublicKey takes the private key
  await subtle.getPublicKey(imported, ["verify"]);

  // The object itself.
  const random: Uint8Array = crypto.getRandomValues(new Uint8Array(16));
  const uuid: string = crypto.randomUUID();
  const supported: boolean = crypto.supports("encapsulateKey", "ML-KEM-768", "AES-GCM");
  // @ts-expect-error not an algorithm of moduletto
  new Moduletto({ algorithms: ["ML-DSA-44"] });
  // @ts-expect-error not a backend
  new Moduletto({ backend: "openssl" });
  void [valid, received, random, uuid, supported];

  // The browser entry point is the same interface, plus a real `init`.
  same<typeof WebModuletto, typeof Moduletto>(true);
  await init();
  await initWeb(new Uint8Array(0));
  // @ts-expect-error on Node.js there is nothing to pass
  await init(new Uint8Array(0));
}
