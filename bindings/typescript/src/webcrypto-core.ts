/**
 * A WebCrypto interface over moduletto. This file is the whole of it and
 * runs anywhere; the entry points `webcrypto.ts` (Node.js) and
 * `webcrypto-web.ts` (browsers) say where the backend and the platform's
 * own WebCrypto come from.
 *
 * ```ts
 * import { Moduletto } from "@crabnebula/moduletto/webcrypto";
 *
 * const crypto = new Moduletto();
 * const pair = await crypto.subtle.generateKey("ML-KEM-768", true, ["encapsulateKey", "decapsulateKey"]);
 * ```
 *
 * A `Moduletto` has the members of the platform's `Crypto` object: `subtle`,
 * `getRandomValues` and `randomUUID`. Its `subtle` serves ML-KEM, ML-DSA and
 * SLH-DSA from moduletto and passes every other algorithm to the platform's
 * own WebCrypto, so the object can stand wherever `globalThis.crypto` does;
 * `install()` puts it there.
 *
 * Method names, parameter names, key formats, key usages and error names
 * follow the WICG draft "Modern Algorithms in the Web Cryptography API",
 * which is also what Node.js implements for ML-KEM and ML-DSA. The types
 * of the platform's side are the project's own (see `webcrypto-platform.ts`). Where the
 * draft leaves a choice, the comments below say which one was taken.
 *
 * Keys of the moduletto algorithms are `ModulettoCryptoKey` objects, not the
 * platform's `CryptoKey`: the platform offers no way to construct one. They
 * have the same four properties, but `instanceof CryptoKey` is false and
 * they cannot be structured-cloned or wrapped.
 */

import type * as webcrypto from "./webcrypto-platform.js";
import type { Backend } from "./core.js";
import type { BackendName, Environment } from "./webcrypto-env.js";
import { kems, signatures } from "./sets.js";

// ── Names and types ─────────────────────────────────────────────────────────

/** The ML-KEM parameter sets (FIPS 203). */
export type KemAlgorithmName = "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024";
/** The ML-DSA (FIPS 204) and SLH-DSA (FIPS 205) parameter sets. */
export type SignatureAlgorithmName = "ML-DSA-65" | "ML-DSA-87" | "SLH-DSA-SHAKE-256s" | "SLH-DSA-SHAKE-256f";
/** Every algorithm moduletto serves. */
export type ModulettoAlgorithmName = KemAlgorithmName | SignatureAlgorithmName;

/** `Algorithm` of WebCrypto, with the name narrowed. */
export interface ModulettoAlgorithm<N extends ModulettoAlgorithmName = ModulettoAlgorithmName> {
  name: N;
}

/** `ContextParams` of the draft: the algorithm of `sign` and `verify`. */
export interface ContextParams<N extends SignatureAlgorithmName = SignatureAlgorithmName>
  extends ModulettoAlgorithm<N> {
  /** The context string, at most 255 bytes. Absent means empty. */
  context?: webcrypto.BufferSource;
}

/** `AlgorithmIdentifier` of WebCrypto, narrowed to one algorithm. */
export type ModulettoAlgorithmIdentifier<N extends ModulettoAlgorithmName> = N | ModulettoAlgorithm<N>;

/** The key usages of a KEM key pair. */
export type KemKeyUsage = "encapsulateKey" | "encapsulateBits" | "decapsulateKey" | "decapsulateBits";
/** The key usages of a signature key pair. */
export type SignatureKeyUsage = "sign" | "verify";
/** The key usages of the keys of `N`. */
export type ModulettoKeyUsage<N extends ModulettoAlgorithmName = ModulettoAlgorithmName> = N extends KemAlgorithmName
  ? KemKeyUsage
  : SignatureKeyUsage;

/** The key formats of `importKey` and `exportKey` that hold bytes. */
export type ModulettoBinaryKeyFormat = "raw-public" | "raw-seed" | "raw-private" | "spki" | "pkcs8";
/** The key formats of `importKey` and `exportKey`. */
export type ModulettoKeyFormat = ModulettoBinaryKeyFormat | "jwk";

/**
 * A key as a JSON Web Key: `kty` "AKP", `alg` the algorithm name, `pub` the
 * public key and `priv`, for a private key, the seed (ML-KEM, ML-DSA) or the
 * private key (SLH-DSA), all base64url.
 */
export interface ModulettoJsonWebKey<N extends ModulettoAlgorithmName = ModulettoAlgorithmName> {
  kty: "AKP";
  alg: N;
  pub: string;
  priv?: string;
  use?: string;
  key_ops?: string[];
  ext?: boolean;
}

/** `EncapsulatedBits` of the draft. */
export interface EncapsulatedBits {
  sharedKey: ArrayBuffer;
  ciphertext: ArrayBuffer;
}

/** `EncapsulatedKey` of the draft. `sharedKey` is a key of the platform. */
export interface EncapsulatedKey {
  sharedKey: webcrypto.CryptoKey;
  ciphertext: ArrayBuffer;
}

/** `CryptoKeyPair` of WebCrypto, for a moduletto algorithm. */
export interface ModulettoCryptoKeyPair<N extends ModulettoAlgorithmName = ModulettoAlgorithmName> {
  publicKey: ModulettoCryptoKey<N, "public">;
  privateKey: ModulettoCryptoKey<N, "private">;
}

/** What the shared key of `encapsulateKey` and `decapsulateKey` may become. */
export type SharedKeyAlgorithm =
  | webcrypto.AlgorithmIdentifier
  | webcrypto.AesKeyAlgorithm
  | webcrypto.HmacImportParams;

interface ParameterSet {
  readonly id: number;
  readonly name: ModulettoAlgorithmName;
  readonly kind: "kem" | "ml-dsa" | "slh-dsa";
  readonly publicKeySize: number;
  readonly secretKeySize: number;
  /** Ciphertext for a KEM, signature for a signature scheme. */
  readonly outputSize: number;
  readonly seedSize: number;
  /** The last two arcs of 2.16.840.1.101.3.4.x.y (NIST CSOR). */
  readonly oid: readonly [number, number];
}

const OIDS: Record<ModulettoAlgorithmName, readonly [number, number]> = {
  "ML-KEM-512": [4, 1],
  "ML-KEM-768": [4, 2],
  "ML-KEM-1024": [4, 3],
  "ML-DSA-65": [3, 18],
  "ML-DSA-87": [3, 19],
  "SLH-DSA-SHAKE-256s": [3, 30],
  "SLH-DSA-SHAKE-256f": [3, 31],
};

const SETS: readonly ParameterSet[] = [
  ...kems.map((k) => ({
    id: k.id,
    name: k.name as ModulettoAlgorithmName,
    kind: "kem" as const,
    publicKeySize: k.encapsulationKeySize,
    secretKeySize: k.decapsulationKeySize,
    outputSize: k.ciphertextSize,
    seedSize: k.seedSize,
    oid: OIDS[k.name as ModulettoAlgorithmName],
  })),
  ...signatures.map((s) => ({
    id: s.id,
    name: s.name as ModulettoAlgorithmName,
    kind: s.name.startsWith("ML-DSA") ? ("ml-dsa" as const) : ("slh-dsa" as const),
    publicKeySize: s.publicKeySize,
    secretKeySize: s.secretKeySize,
    outputSize: s.signatureSize,
    seedSize: s.seedSize,
    oid: OIDS[s.name as ModulettoAlgorithmName],
  })),
];

for (const set of SETS) {
  if (set.oid === undefined) {
    throw new Error(`moduletto: no object identifier for ${set.name}`);
  }
}

/** The names of every algorithm moduletto serves. */
export const algorithmNames: readonly ModulettoAlgorithmName[] = SETS.map((s) => s.name);

const PUBLIC_USAGES = { kem: ["encapsulateKey", "encapsulateBits"], sig: ["verify"] } as const;
const PRIVATE_USAGES = { kem: ["decapsulateKey", "decapsulateBits"], sig: ["sign"] } as const;

function usagesFor(set: ParameterSet, type: "public" | "private"): readonly string[] {
  const table = type === "public" ? PUBLIC_USAGES : PRIVATE_USAGES;
  return set.kind === "kem" ? table.kem : table.sig;
}

// ── Errors and bytes ────────────────────────────────────────────────────────

function fail(name: string, message: string): never {
  throw new DOMException(message, name);
}

const BACKEND_ERROR = /^moduletto error (-?\d+): (.*)$/s;

/** Runs a backend call; a failure of the library becomes an OperationError. */
function operation<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    const m = e instanceof Error ? BACKEND_ERROR.exec(e.message) : null;
    if (m) {
      fail("OperationError", m[2] ?? "the operation failed");
    }
    throw e;
  }
}

/** A copy of a BufferSource: the caller may change theirs while we work. */
function bytes(source: unknown, what: string): Uint8Array {
  // A page that is not cross-origin isolated has no SharedArrayBuffer at all.
  if (source instanceof ArrayBuffer || (typeof SharedArrayBuffer !== "undefined" && source instanceof SharedArrayBuffer)) {
    return new Uint8Array(source.slice(0));
  }
  if (ArrayBuffer.isView(source)) {
    return new Uint8Array(source.buffer, source.byteOffset, source.byteLength).slice();
  }
  throw new TypeError(`${what} must be an ArrayBuffer or an ArrayBuffer view`);
}

function toArrayBuffer(b: Uint8Array): ArrayBuffer {
  const out = new ArrayBuffer(b.length);
  new Uint8Array(out).set(b);
  return out;
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// base64url with `btoa` and `atob`, which browsers and Node.js both have.
function base64url(b: Uint8Array): string {
  let binary = "";
  for (let at = 0; at < b.length; at += 0x8000) {
    binary += String.fromCharCode(...b.subarray(at, at + 0x8000));
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function fromBase64url(text: unknown, member: string): Uint8Array {
  if (typeof text !== "string" || !/^[A-Za-z0-9_-]*$/.test(text) || text.length % 4 === 1) {
    fail("DataError", `the "${member}" member of the JWK is not base64url`);
  }
  const binary = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

// ── DER: SubjectPublicKeyInfo and PrivateKeyInfo ────────────────────────────

function derLength(n: number): Uint8Array {
  if (n < 0x80) return Uint8Array.of(n);
  if (n < 0x100) return Uint8Array.of(0x81, n);
  return Uint8Array.of(0x82, n >> 8, n & 0xff);
}

function der(tag: number, ...content: Uint8Array[]): Uint8Array {
  const body = concat(...content);
  return concat(Uint8Array.of(tag), derLength(body.length), body);
}

/** AlgorithmIdentifier: SEQUENCE { OID 2.16.840.1.101.3.4.x.y }, no parameters. */
function algorithmIdentifier(set: ParameterSet): Uint8Array {
  return der(0x30, der(0x06, Uint8Array.of(0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, ...set.oid)));
}

interface Tlv {
  tag: number;
  value: Uint8Array;
  /** The offset after this element. */
  end: number;
}

/** One definite-length element at `at`, in its shortest encoding (DER). */
function readTlv(buf: Uint8Array, at: number): Tlv {
  const bad = (): never => fail("DataError", "the key is not valid DER");
  if (at + 2 > buf.length) bad();
  const tag = buf[at] as number;
  let length = buf[at + 1] as number;
  let start = at + 2;
  if (length >= 0x80) {
    const count = length & 0x7f;
    if (count === 0 || count > 3 || start + count > buf.length) bad();
    length = 0;
    for (let i = 0; i < count; i++) length = (length << 8) | (buf[start + i] as number);
    start += count;
    if (length < 0x80 || (count > 1 && length < 1 << (8 * (count - 1)))) bad();
  }
  if (start + length > buf.length) bad();
  return { tag, value: buf.subarray(start, start + length), end: start + length };
}

/** The elements of a constructed value, which must be exactly `tags`. */
function readSequence(buf: Uint8Array, tags: readonly number[]): Uint8Array[] {
  const out: Uint8Array[] = [];
  let at = 0;
  for (const tag of tags) {
    const tlv = readTlv(buf, at);
    if (tlv.tag !== tag) fail("DataError", "the key does not have the expected structure");
    out.push(tlv.value);
    at = tlv.end;
  }
  if (at !== buf.length) fail("DataError", "the key has trailing data");
  return out;
}

function whole(buf: Uint8Array, tag: number): Uint8Array {
  return readSequence(buf, [tag])[0] as Uint8Array;
}

function checkAlgorithmIdentifier(found: Uint8Array, set: ParameterSet): void {
  // Compared without its own tag and length; parameters must be absent.
  const expected = algorithmIdentifier(set).subarray(2);
  if (!equal(found, expected)) {
    fail("DataError", `the key is not an ${set.name} key`);
  }
}

function encodeSpki(set: ParameterSet, publicKey: Uint8Array): Uint8Array {
  return der(0x30, algorithmIdentifier(set), der(0x03, Uint8Array.of(0), publicKey));
}

function decodeSpki(set: ParameterSet, data: Uint8Array): Uint8Array {
  const [algorithm, bits] = readSequence(whole(data, 0x30), [0x30, 0x03]) as [Uint8Array, Uint8Array];
  checkAlgorithmIdentifier(algorithm, set);
  if (bits.length === 0 || bits[0] !== 0) fail("DataError", "the public key is not a whole number of bytes");
  return bits.slice(1);
}

/**
 * PrivateKeyInfo, version 0. For ML-KEM and ML-DSA the private key is the
 * seed-only form of RFC 9935 and RFC 9881, `[0] IMPLICIT OCTET STRING`; for
 * SLH-DSA it is the private key itself (RFC 9909).
 */
function encodePkcs8(set: ParameterSet, seedOrKey: Uint8Array): Uint8Array {
  const inner = set.kind === "slh-dsa" ? seedOrKey : der(0x80, seedOrKey);
  return der(0x30, der(0x02, Uint8Array.of(0)), algorithmIdentifier(set), der(0x04, inner));
}

/** The seed (ML-KEM, ML-DSA) or private key (SLH-DSA), and for the "both" form the expanded key to compare. */
function decodePkcs8(set: ParameterSet, data: Uint8Array): { secret: Uint8Array; expanded?: Uint8Array } {
  const [version, algorithm, inner] = readSequence(whole(data, 0x30), [0x02, 0x30, 0x04]) as [
    Uint8Array,
    Uint8Array,
    Uint8Array,
  ];
  if (version.length !== 1 || version[0] !== 0) fail("DataError", "the private key is not PKCS #8 version 0");
  checkAlgorithmIdentifier(algorithm, set);
  if (set.kind === "slh-dsa") {
    return { secret: inner.slice() };
  }
  const choice = readTlv(inner, 0);
  if (choice.end !== inner.length) fail("DataError", "the private key has trailing data");
  if (choice.tag === 0x80) {
    return { secret: choice.value.slice() };
  }
  if (choice.tag === 0x30) {
    const [seed, expanded] = readSequence(choice.value, [0x04, 0x04]) as [Uint8Array, Uint8Array];
    return { secret: seed.slice(), expanded: expanded.slice() };
  }
  if (choice.tag === 0x04) {
    fail("NotSupportedError", `an ${set.name} private key without its seed cannot be imported`);
  }
  return fail("DataError", "the private key does not have the expected structure");
}

// ── Keys ────────────────────────────────────────────────────────────────────

interface Material {
  readonly set: ParameterSet;
  readonly publicKey: Uint8Array;
  /** The expanded private key, as the library takes it. */
  readonly secretKey?: Uint8Array;
  /** The seed of an ML-KEM or ML-DSA private key. */
  readonly seed?: Uint8Array;
  wiped: boolean;
}

const materials = new WeakMap<object, Material>();
const INTERNAL = Symbol("moduletto key");

/**
 * A key of a moduletto algorithm, with the properties of `CryptoKey`.
 * Created by `generateKey`, `importKey` and `getPublicKey` only.
 */
export class ModulettoCryptoKey<
  N extends ModulettoAlgorithmName = ModulettoAlgorithmName,
  T extends "public" | "private" = "public" | "private",
> {
  readonly #type: T;
  readonly #extractable: boolean;
  readonly #algorithm: ModulettoAlgorithm<N>;
  readonly #usages: ModulettoKeyUsage<N>[];

  /** @internal */
  constructor(token: symbol, type: T, extractable: boolean, name: N, usages: readonly string[]) {
    if (token !== INTERNAL) {
      throw new TypeError("Illegal constructor");
    }
    this.#type = type;
    this.#extractable = extractable;
    this.#algorithm = Object.freeze({ name });
    this.#usages = usages as ModulettoKeyUsage<N>[];
  }

  /** "public" or "private". */
  get type(): T {
    return this.#type;
  }

  /** Whether `exportKey` may export the key. Always true for a public key. */
  get extractable(): boolean {
    return this.#extractable;
  }

  /** The algorithm of the key: its name only. */
  get algorithm(): ModulettoAlgorithm<N> {
    return this.#algorithm;
  }

  /** The operations the key may be used for. */
  get usages(): ModulettoKeyUsage<N>[] {
    return [...this.#usages];
  }

  get [Symbol.toStringTag](): string {
    return "CryptoKey";
  }
}

function makeKey(
  material: Omit<Material, "wiped">,
  type: "public" | "private",
  extractable: boolean,
  usages: readonly string[],
): ModulettoCryptoKey {
  // The usages of this type of key among those asked for, in WebCrypto's
  // order and without duplicates.
  const ordered = usagesFor(material.set, type).filter((u) => usages.includes(u));
  const key = new ModulettoCryptoKey(INTERNAL, type, extractable, material.set.name, ordered);
  materials.set(key, { ...material, wiped: false });
  return key;
}

function isModulettoKey(key: unknown): key is ModulettoCryptoKey {
  return typeof key === "object" && key !== null && materials.has(key);
}

function materialOf(key: ModulettoCryptoKey): Material {
  const material = materials.get(key) as Material;
  if (material.wiped) {
    fail("InvalidStateError", "the key has been wiped");
  }
  return material;
}

/**
 * Overwrites the key material a `ModulettoCryptoKey` holds, after which the
 * key cannot be used. Not part of WebCrypto, which has no way to end the
 * life of a key. Best effort, as any wiping in JavaScript is: copies the
 * engine made are out of reach. The public key of a pair holds no secret.
 */
export function wipeKey(key: ModulettoCryptoKey): void {
  const material = materials.get(key);
  if (material === undefined) {
    throw new TypeError("not a ModulettoCryptoKey");
  }
  material.secretKey?.fill(0);
  material.seed?.fill(0);
  material.wiped = true;
}

// ── The SubtleCrypto of moduletto ───────────────────────────────────────────

/** The methods of `SubtleCrypto` that take a key or keys of the platform. */
const DELEGATED = ["encrypt", "decrypt", "digest", "deriveBits", "deriveKey"] as const;

const OPERATIONS = {
  kem: ["generateKey", "importKey", "exportKey", "getPublicKey", "encapsulateKey", "encapsulateBits", "decapsulateKey", "decapsulateBits"],
  sig: ["generateKey", "importKey", "exportKey", "getPublicKey", "sign", "verify"],
} as const;

/** The platform's SubtleCrypto, with whatever methods it has. */
type PlatformSubtle = Record<string, ((...args: unknown[]) => Promise<unknown>) | undefined>;

/**
 * The post-quantum methods and overloads of `Moduletto#subtle`, typed by
 * algorithm name. Every method the platform's `SubtleCrypto` has is there
 * too: see `ModulettoSubtleCrypto`.
 */
export interface PostQuantumSubtleCrypto {
  // Where a method takes a key, the key decides the parameter set and the
  // algorithm must name the same one: `NoInfer` keeps the compiler from
  // widening the set to fit both.
  generateKey<N extends ModulettoAlgorithmName>(
    algorithm: ModulettoAlgorithmIdentifier<N>,
    extractable: boolean,
    keyUsages: readonly ModulettoKeyUsage<N>[],
  ): Promise<ModulettoCryptoKeyPair<N>>;

  importKey<N extends ModulettoAlgorithmName>(
    format: "jwk",
    keyData: ModulettoJsonWebKey<NoInfer<N>>,
    algorithm: ModulettoAlgorithmIdentifier<N>,
    extractable: boolean,
    keyUsages: readonly ModulettoKeyUsage<N>[],
  ): Promise<ModulettoCryptoKey<N>>;
  importKey<N extends ModulettoAlgorithmName>(
    format: "raw-public" | "spki",
    keyData: webcrypto.BufferSource,
    algorithm: ModulettoAlgorithmIdentifier<N>,
    extractable: boolean,
    keyUsages: readonly ModulettoKeyUsage<N>[],
  ): Promise<ModulettoCryptoKey<N, "public">>;
  importKey<N extends ModulettoAlgorithmName>(
    format: "raw-seed" | "raw-private" | "pkcs8",
    keyData: webcrypto.BufferSource,
    algorithm: ModulettoAlgorithmIdentifier<N>,
    extractable: boolean,
    keyUsages: readonly ModulettoKeyUsage<N>[],
  ): Promise<ModulettoCryptoKey<N, "private">>;

  exportKey<N extends ModulettoAlgorithmName>(format: "jwk", key: ModulettoCryptoKey<N>): Promise<ModulettoJsonWebKey<N>>;
  exportKey(format: ModulettoBinaryKeyFormat, key: ModulettoCryptoKey): Promise<ArrayBuffer>;

  sign<N extends SignatureAlgorithmName>(
    algorithm: NoInfer<N> | ContextParams<NoInfer<N>>,
    key: ModulettoCryptoKey<N, "private">,
    data: webcrypto.BufferSource,
  ): Promise<ArrayBuffer>;

  verify<N extends SignatureAlgorithmName>(
    algorithm: NoInfer<N> | ContextParams<NoInfer<N>>,
    key: ModulettoCryptoKey<N, "public">,
    signature: webcrypto.BufferSource,
    data: webcrypto.BufferSource,
  ): Promise<boolean>;

  encapsulateBits<N extends KemAlgorithmName>(
    encapsulationAlgorithm: ModulettoAlgorithmIdentifier<NoInfer<N>>,
    encapsulationKey: ModulettoCryptoKey<N, "public">,
  ): Promise<EncapsulatedBits>;

  encapsulateKey<N extends KemAlgorithmName>(
    encapsulationAlgorithm: ModulettoAlgorithmIdentifier<NoInfer<N>>,
    encapsulationKey: ModulettoCryptoKey<N, "public">,
    sharedKeyAlgorithm: SharedKeyAlgorithm,
    extractable: boolean,
    keyUsages: readonly webcrypto.KeyUsage[],
  ): Promise<EncapsulatedKey>;

  decapsulateBits<N extends KemAlgorithmName>(
    decapsulationAlgorithm: ModulettoAlgorithmIdentifier<NoInfer<N>>,
    decapsulationKey: ModulettoCryptoKey<N, "private">,
    ciphertext: webcrypto.BufferSource,
  ): Promise<ArrayBuffer>;

  decapsulateKey<N extends KemAlgorithmName>(
    decapsulationAlgorithm: ModulettoAlgorithmIdentifier<NoInfer<N>>,
    decapsulationKey: ModulettoCryptoKey<N, "private">,
    ciphertext: webcrypto.BufferSource,
    sharedKeyAlgorithm: SharedKeyAlgorithm,
    extractable: boolean,
    keyUsages: readonly webcrypto.KeyUsage[],
  ): Promise<webcrypto.CryptoKey>;

  getPublicKey<N extends ModulettoAlgorithmName>(
    key: ModulettoCryptoKey<N, "private">,
    keyUsages: readonly ModulettoKeyUsage<N>[],
  ): Promise<ModulettoCryptoKey<N, "public">>;

  /** `exportKey` in `format`, encrypted under a key of the platform. */
  wrapKey(
    format: ModulettoKeyFormat,
    key: ModulettoCryptoKey,
    wrappingKey: webcrypto.CryptoKey,
    wrapAlgorithm: webcrypto.WrapAlgorithm,
  ): Promise<ArrayBuffer>;

  unwrapKey<N extends ModulettoAlgorithmName>(
    format: ModulettoKeyFormat,
    wrappedKey: webcrypto.BufferSource,
    unwrappingKey: webcrypto.CryptoKey,
    unwrapAlgorithm: webcrypto.WrapAlgorithm,
    unwrappedKeyAlgorithm: ModulettoAlgorithmIdentifier<N>,
    extractable: boolean,
    keyUsages: readonly ModulettoKeyUsage<N>[],
  ): Promise<ModulettoCryptoKey<N>>;
}

/** `A`, unless it names an algorithm of moduletto. */
type PlatformAlgorithm<A> = A extends ModulettoAlgorithmName | { name: ModulettoAlgorithmName } ? never : A;
/** `K`, unless it is a key of moduletto. */
type PlatformKey<K> = K extends ModulettoCryptoKey ? never : K;

type PlatformImportAlgorithm =
  | webcrypto.AlgorithmIdentifier
  | webcrypto.RsaHashedImportParams
  | webcrypto.EcKeyImportParams
  | webcrypto.HmacImportParams
  | webcrypto.AesKeyAlgorithm;
type PlatformSignAlgorithm =
  | webcrypto.AlgorithmIdentifier
  | webcrypto.RsaPssParams
  | webcrypto.EcdsaParams
  | webcrypto.Ed448Params;

/**
 * The platform's own overloads of the methods that `PostQuantumSubtleCrypto`
 * also has, as `@types/node` declares them, except that they do not accept
 * an algorithm or a key of moduletto. Without that, a call the post-quantum
 * overloads reject, such as an ML-KEM key with the usage "sign", would be
 * accepted here as an algorithm the compiler knows nothing about.
 */
export interface PlatformSubtleCrypto {
  generateKey(
    algorithm: webcrypto.RsaHashedKeyGenParams | webcrypto.EcKeyGenParams,
    extractable: boolean,
    keyUsages: readonly webcrypto.KeyUsage[],
  ): Promise<webcrypto.CryptoKeyPair>;
  generateKey(
    algorithm: webcrypto.AesKeyGenParams | webcrypto.HmacKeyGenParams | webcrypto.Pbkdf2Params,
    extractable: boolean,
    keyUsages: readonly webcrypto.KeyUsage[],
  ): Promise<webcrypto.CryptoKey>;
  generateKey<A extends webcrypto.AlgorithmIdentifier>(
    algorithm: PlatformAlgorithm<A>,
    extractable: boolean,
    keyUsages: readonly webcrypto.KeyUsage[],
  ): Promise<webcrypto.CryptoKeyPair | webcrypto.CryptoKey>;

  importKey<A extends PlatformImportAlgorithm>(
    format: "jwk",
    keyData: webcrypto.JsonWebKey,
    algorithm: PlatformAlgorithm<A>,
    extractable: boolean,
    keyUsages: readonly webcrypto.KeyUsage[],
  ): Promise<webcrypto.CryptoKey>;
  importKey<A extends PlatformImportAlgorithm>(
    format: Exclude<webcrypto.KeyFormat, "jwk">,
    keyData: webcrypto.BufferSource,
    algorithm: PlatformAlgorithm<A>,
    extractable: boolean,
    keyUsages: readonly webcrypto.KeyUsage[],
  ): Promise<webcrypto.CryptoKey>;

  exportKey<K extends webcrypto.CryptoKey>(format: "jwk", key: PlatformKey<K>): Promise<webcrypto.JsonWebKey>;
  exportKey<K extends webcrypto.CryptoKey>(
    format: Exclude<webcrypto.KeyFormat, "jwk">,
    key: PlatformKey<K>,
  ): Promise<ArrayBuffer>;

  sign<K extends webcrypto.CryptoKey>(
    algorithm: PlatformSignAlgorithm,
    key: PlatformKey<K>,
    data: webcrypto.BufferSource,
  ): Promise<ArrayBuffer>;

  verify<K extends webcrypto.CryptoKey>(
    algorithm: PlatformSignAlgorithm,
    key: PlatformKey<K>,
    signature: webcrypto.BufferSource,
    data: webcrypto.BufferSource,
  ): Promise<boolean>;
}

/**
 * The type of `Moduletto#subtle`: the post-quantum overloads first, then
 * everything the platform's `SubtleCrypto` declares.
 */
export type ModulettoSubtleCrypto = PostQuantumSubtleCrypto &
  PlatformSubtleCrypto &
  Omit<webcrypto.SubtleCrypto, keyof PlatformSubtleCrypto>;

/** The implementation behind `ModulettoSubtleCrypto`. */
class Subtle {
  readonly #backend: Backend;
  readonly #platform: webcrypto.Crypto;
  readonly #enabled: ReadonlyMap<string, ParameterSet>;

  constructor(backend: Backend, platform: webcrypto.Crypto, enabled: readonly ParameterSet[]) {
    this.#backend = backend;
    this.#platform = platform;
    this.#enabled = new Map(enabled.map((s) => [s.name.toLowerCase(), s]));
    for (const method of DELEGATED) {
      Object.defineProperty(this, method, {
        value: async (...args: unknown[]) => this.#delegate(method, args),
        writable: true,
        configurable: true,
      });
    }
  }

  get [Symbol.toStringTag](): string {
    return "SubtleCrypto";
  }

  /** The parameter set an AlgorithmIdentifier names, if moduletto serves it here. */
  #setOf(algorithm: unknown): ParameterSet | undefined {
    const name = typeof algorithm === "string" ? algorithm : (algorithm as { name?: unknown } | null)?.name;
    return typeof name === "string" ? this.#enabled.get(name.toLowerCase()) : undefined;
  }

  /** The set of `key`, which `algorithm` must name. */
  #setForKey(algorithm: unknown, key: ModulettoCryptoKey): Material {
    const material = materialOf(key);
    if (this.#setOf(algorithm) !== material.set) {
      fail("InvalidAccessError", `the algorithm is not the key's, which is ${material.set.name}`);
    }
    return material;
  }

  async #delegate(method: string, args: readonly unknown[]): Promise<unknown> {
    if (args.some(isModulettoKey)) {
      fail("NotSupportedError", `${method} does not take a key of a moduletto algorithm`);
    }
    const subtle = this.#platformSubtle();
    const f = subtle[method];
    if (typeof f !== "function") {
      fail("NotSupportedError", `this platform's SubtleCrypto has no ${method}`);
    }
    return f.apply(subtle, args as unknown[]);
  }

  /** The platform's SubtleCrypto, which a page in an insecure context lacks. */
  #platformSubtle(): PlatformSubtle {
    const subtle = this.#platform.subtle as unknown as PlatformSubtle | undefined;
    if (subtle === undefined || subtle === null) {
      fail("NotSupportedError", "the platform has no SubtleCrypto here: a web page needs a secure context (HTTPS or localhost)");
    }
    return subtle;
  }

  // wrapKey is exportKey and then encryption under the wrapping key, which
  // only the platform can do, and only to a key of its own. The exported
  // bytes therefore travel as an HMAC key, the one kind of key that holds
  // any bytes and exports them unchanged.
  static readonly #CARRIER = { name: "HMAC", hash: "SHA-256" };

  async wrapKey(format: string, key: unknown, wrappingKey: unknown, wrapAlgorithm: unknown): Promise<unknown> {
    if (isModulettoKey(wrappingKey)) {
      fail("InvalidAccessError", "a key of a moduletto algorithm cannot wrap a key");
    }
    if (!isModulettoKey(key)) {
      return this.#delegate("wrapKey", [format, key, wrappingKey, wrapAlgorithm]);
    }
    const exported = await this.exportKey(format, key);
    const data = format === "jwk" ? new TextEncoder().encode(JSON.stringify(exported)) : new Uint8Array(exported as ArrayBuffer);
    const subtle = this.#platformSubtle();
    try {
      const carrier = await subtle["importKey"]!.call(subtle, "raw", data, Subtle.#CARRIER, true, ["sign"]);
      return await subtle["wrapKey"]!.call(subtle, "raw", carrier, wrappingKey, wrapAlgorithm);
    } finally {
      data.fill(0);
    }
  }

  async unwrapKey(
    format: string,
    wrappedKey: unknown,
    unwrappingKey: unknown,
    unwrapAlgorithm: unknown,
    unwrappedKeyAlgorithm: unknown,
    extractable: boolean,
    keyUsages: readonly string[],
  ): Promise<unknown> {
    const args = [format, wrappedKey, unwrappingKey, unwrapAlgorithm, unwrappedKeyAlgorithm, extractable, keyUsages];
    if (isModulettoKey(unwrappingKey)) {
      fail("InvalidAccessError", "a key of a moduletto algorithm cannot unwrap a key");
    }
    if (this.#setOf(unwrappedKeyAlgorithm) === undefined) {
      return this.#delegate("unwrapKey", args);
    }
    const subtle = this.#platformSubtle();
    const carrier = await subtle["unwrapKey"]!.call(subtle, "raw", wrappedKey, unwrappingKey, unwrapAlgorithm, Subtle.#CARRIER, true, ["sign"]);
    const data = new Uint8Array((await subtle["exportKey"]!.call(subtle, "raw", carrier)) as ArrayBuffer);
    try {
      let keyData: unknown = data;
      if (format === "jwk") {
        try {
          keyData = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(data));
        } catch {
          fail("DataError", "the wrapped key is not a JWK");
        }
      }
      return await this.importKey(format, keyData, unwrappedKeyAlgorithm, extractable, keyUsages);
    } finally {
      data.fill(0);
    }
  }

  #random(length: number): Uint8Array {
    return this.#platform.getRandomValues(new Uint8Array(length));
  }

  /** The key pair of a seed, as fresh arrays; the concatenation is wiped. */
  #expand(set: ParameterSet, seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array } {
    const pair = operation(() =>
      set.kind === "kem" ? this.#backend.kemKeygenFromSeed(set.id, seed) : this.#backend.sigKeygenFromSeed(set.id, seed),
    );
    const publicKey = pair.slice(0, set.publicKeySize);
    const secretKey = pair.slice(set.publicKeySize);
    pair.fill(0);
    return { publicKey, secretKey };
  }

  /** The material of a private key from its seed (ML-KEM, ML-DSA) or itself (SLH-DSA). */
  #privateMaterial(set: ParameterSet, secret: Uint8Array): Omit<Material, "wiped"> {
    if (set.kind === "slh-dsa") {
      // SK.seed ‖ SK.prf ‖ PK.seed ‖ PK.root: the first three are the seed
      // of key generation, which must give PK.root again.
      if (secret.length !== set.secretKeySize) {
        fail("DataError", `an ${set.name} private key is ${set.secretKeySize} bytes`);
      }
      const { publicKey, secretKey } = this.#expand(set, secret.subarray(0, set.seedSize));
      if (!equal(secretKey, secret)) {
        secretKey.fill(0);
        fail("DataError", "the private key is not consistent");
      }
      return { set, publicKey, secretKey };
    }
    if (secret.length !== set.seedSize) {
      fail("DataError", `an ${set.name} seed is ${set.seedSize} bytes`);
    }
    return { set, ...this.#expand(set, secret), seed: secret.slice() };
  }

  #checkUsages(set: ParameterSet, type: "public" | "private", usages: readonly string[]): void {
    const allowed = usagesFor(set, type);
    const wrong = usages.find((u) => !allowed.includes(u));
    if (wrong !== undefined) {
      fail("SyntaxError", `"${wrong}" is not a usage of an ${set.name} ${type} key`);
    }
    if (type === "private" && usages.length === 0) {
      fail("SyntaxError", "a private key needs at least one usage");
    }
  }

  async generateKey(algorithm: unknown, extractable: boolean, keyUsages: readonly string[]): Promise<unknown> {
    const set = this.#setOf(algorithm);
    if (set === undefined) {
      return this.#delegate("generateKey", [algorithm, extractable, keyUsages]);
    }
    const usages = [...keyUsages];
    const all = [...usagesFor(set, "public"), ...usagesFor(set, "private")];
    const wrong = usages.find((u) => !all.includes(u));
    if (wrong !== undefined) {
      fail("SyntaxError", `"${wrong}" is not a usage of an ${set.name} key`);
    }
    const privateUsages = usages.filter((u) => usagesFor(set, "private").includes(u));
    if (privateUsages.length === 0) {
      fail("SyntaxError", "a private key needs at least one usage");
    }
    // FIPS 203, 204 and 205 key generation is: draw a seed, then derive
    // the key pair from it. Drawing the seed here keeps it for export.
    const seed = this.#random(set.seedSize);
    const { publicKey, secretKey } = this.#expand(set, seed);
    const privateMaterial = set.kind === "slh-dsa" ? { set, publicKey, secretKey } : { set, publicKey, secretKey, seed };
    if (set.kind === "slh-dsa") {
      seed.fill(0);
    }
    return {
      publicKey: makeKey({ set, publicKey }, "public", true, usages),
      privateKey: makeKey(privateMaterial, "private", Boolean(extractable), privateUsages),
    };
  }

  async importKey(
    format: string,
    keyData: unknown,
    algorithm: unknown,
    extractable: boolean,
    keyUsages: readonly string[],
  ): Promise<unknown> {
    const set = this.#setOf(algorithm);
    if (set === undefined) {
      return this.#delegate("importKey", [format, keyData, algorithm, extractable, keyUsages]);
    }
    const usages = [...keyUsages];
    const importPublic = (publicKey: Uint8Array): ModulettoCryptoKey => {
      this.#checkUsages(set, "public", usages);
      // Stricter than the draft, which leaves a wrong length to fail at use.
      if (publicKey.length !== set.publicKeySize) {
        fail("DataError", `an ${set.name} public key is ${set.publicKeySize} bytes`);
      }
      return makeKey({ set, publicKey }, "public", true, usages);
    };
    const importPrivate = (secret: Uint8Array, check?: (m: Omit<Material, "wiped">) => void): ModulettoCryptoKey => {
      this.#checkUsages(set, "private", usages);
      const material = this.#privateMaterial(set, secret);
      secret.fill(0);
      check?.(material);
      return makeKey(material, "private", Boolean(extractable), usages);
    };
    const mismatch = (material: Omit<Material, "wiped">): never => {
      material.secretKey?.fill(0);
      material.seed?.fill(0);
      return fail("DataError", "the parts of the private key do not belong together");
    };

    switch (format) {
      case "raw-public":
        return importPublic(bytes(keyData, "keyData"));
      case "spki":
        return importPublic(decodeSpki(set, bytes(keyData, "keyData")));
      case "raw-seed":
        if (set.kind === "slh-dsa") break;
        return importPrivate(bytes(keyData, "keyData"));
      case "raw-private":
        if (set.kind !== "slh-dsa") break;
        return importPrivate(bytes(keyData, "keyData"));
      case "pkcs8": {
        const { secret, expanded } = decodePkcs8(set, bytes(keyData, "keyData"));
        return importPrivate(secret, (material) => {
          if (expanded !== undefined && !equal(expanded, material.secretKey as Uint8Array)) {
            expanded.fill(0);
            mismatch(material);
          }
          expanded?.fill(0);
        });
      }
      case "jwk": {
        if (typeof keyData !== "object" || keyData === null || ArrayBuffer.isView(keyData)) {
          throw new TypeError("keyData must be a JSON Web Key object");
        }
        const jwk = keyData as Record<string, unknown>;
        const isPrivate = jwk["priv"] !== undefined;
        this.#checkUsages(set, isPrivate ? "private" : "public", usages);
        if (jwk["kty"] !== "AKP") fail("DataError", 'the "kty" member of the JWK must be "AKP"');
        if (jwk["alg"] !== set.name) fail("DataError", `the "alg" member of the JWK must be "${set.name}"`);
        const use = set.kind === "kem" ? "enc" : "sig";
        if (usages.length > 0 && jwk["use"] !== undefined && jwk["use"] !== use) {
          fail("DataError", `the "use" member of the JWK must be "${use}"`);
        }
        const ops = jwk["key_ops"];
        if (ops !== undefined) {
          if (!Array.isArray(ops) || new Set(ops).size !== ops.length || usages.some((u) => !ops.includes(u))) {
            fail("DataError", 'the "key_ops" member of the JWK does not allow the requested usages');
          }
        }
        if (jwk["ext"] === false && extractable) {
          fail("DataError", "the JWK is not extractable");
        }
        const publicKey = fromBase64url(jwk["pub"], "pub");
        if (!isPrivate) {
          return importPublic(publicKey);
        }
        return importPrivate(fromBase64url(jwk["priv"], "priv"), (material) => {
          if (!equal(publicKey, material.publicKey)) mismatch(material);
        });
      }
    }
    return fail("NotSupportedError", `${set.name} keys cannot be imported from "${format}"`);
  }

  async exportKey(format: string, key: unknown): Promise<unknown> {
    if (!isModulettoKey(key)) {
      return this.#delegate("exportKey", [format, key]);
    }
    const material = materialOf(key);
    const { set } = material;
    if (!key.extractable) {
      fail("InvalidAccessError", "the key is not extractable");
    }
    const need = (type: "public" | "private"): void => {
      if (key.type !== type) fail("InvalidAccessError", `"${format}" exports a ${type} key`);
    };
    // What the private formats hold: the seed, or for SLH-DSA the key.
    const secret = (): Uint8Array => (set.kind === "slh-dsa" ? material.secretKey : material.seed) as Uint8Array;

    switch (format) {
      case "raw-public":
        need("public");
        return toArrayBuffer(material.publicKey);
      case "spki":
        need("public");
        return toArrayBuffer(encodeSpki(set, material.publicKey));
      case "raw-seed":
        if (set.kind === "slh-dsa") break;
        need("private");
        return toArrayBuffer(secret());
      case "raw-private":
        if (set.kind !== "slh-dsa") break;
        need("private");
        return toArrayBuffer(secret());
      case "pkcs8":
        need("private");
        return toArrayBuffer(encodePkcs8(set, secret()));
      case "jwk": {
        const jwk: ModulettoJsonWebKey = { kty: "AKP", alg: set.name, pub: base64url(material.publicKey) };
        if (key.type === "private") {
          jwk.priv = base64url(secret());
        }
        jwk.key_ops = key.usages;
        jwk.ext = true;
        return jwk;
      }
    }
    return fail("NotSupportedError", `${set.name} keys cannot be exported as "${format}"`);
  }

  async getPublicKey(key: unknown, keyUsages: readonly string[]): Promise<unknown> {
    if (!isModulettoKey(key)) {
      return this.#delegate("getPublicKey", [key, keyUsages]);
    }
    const material = materialOf(key);
    if (key.type !== "private") {
      fail("InvalidAccessError", "getPublicKey takes a private key");
    }
    const usages = [...keyUsages];
    this.#checkUsages(material.set, "public", usages);
    return makeKey({ set: material.set, publicKey: material.publicKey.slice() }, "public", true, usages);
  }

  #context(algorithm: unknown): Uint8Array {
    const context = typeof algorithm === "object" && algorithm !== null ? (algorithm as ContextParams).context : undefined;
    const ctx = context === undefined ? new Uint8Array(0) : bytes(context, "context");
    if (ctx.length > 255) {
      fail("OperationError", "the context is longer than 255 bytes");
    }
    return ctx;
  }

  /** Checks type and usage of a moduletto key for an operation named like the usage. */
  #use(algorithm: unknown, key: ModulettoCryptoKey, type: "public" | "private", usage: string): Material {
    const material = this.#setForKey(algorithm, key);
    if (key.type !== type) {
      fail("InvalidAccessError", `${usage} takes a ${type} key`);
    }
    if (!(key.usages as string[]).includes(usage)) {
      fail("InvalidAccessError", `the key does not have the "${usage}" usage`);
    }
    return material;
  }

  async sign(algorithm: unknown, key: unknown, data: unknown): Promise<unknown> {
    if (!isModulettoKey(key)) {
      return this.#delegate("sign", [algorithm, key, data]);
    }
    const ctx = this.#context(algorithm);
    const material = this.#use(algorithm, key, "private", "sign");
    const message = bytes(data, "data");
    // Hedged: FIPS 204 and FIPS 205 make that the default, and WebCrypto
    // has no parameter to ask for the deterministic variant.
    const signature = operation(() =>
      this.#backend.sigSign(material.set.id, material.secretKey as Uint8Array, message, ctx, false),
    );
    return toArrayBuffer(signature);
  }

  async verify(algorithm: unknown, key: unknown, signature: unknown, data: unknown): Promise<unknown> {
    if (!isModulettoKey(key)) {
      return this.#delegate("verify", [algorithm, key, signature, data]);
    }
    const ctx = this.#context(algorithm);
    const material = this.#use(algorithm, key, "public", "verify");
    const sig = bytes(signature, "signature");
    const message = bytes(data, "data");
    if (sig.length !== material.set.outputSize) {
      // No signature of another length verifies; the library would call
      // the length an error.
      return false;
    }
    return operation(() => this.#backend.sigVerify(material.set.id, material.publicKey, message, ctx, sig));
  }

  #encapsulate(material: Material): { ciphertext: Uint8Array; secret: Uint8Array } {
    // The library checks the encapsulation key first (FIPS 203 section 7.2).
    const out = operation(() => this.#backend.kemEncaps(material.set.id, material.publicKey));
    const ciphertext = out.slice(0, material.set.outputSize);
    const secret = out.slice(material.set.outputSize);
    out.fill(0);
    return { ciphertext, secret };
  }

  #decapsulate(material: Material, ciphertext: unknown): Uint8Array {
    const ct = bytes(ciphertext, "ciphertext");
    return operation(() => this.#backend.kemDecaps(material.set.id, material.secretKey as Uint8Array, ct));
  }

  /** The shared secret as a key of the platform, and wiped here. */
  async #sharedKey(
    secret: Uint8Array,
    sharedKeyAlgorithm: unknown,
    extractable: boolean,
    keyUsages: readonly string[],
  ): Promise<webcrypto.CryptoKey> {
    const subtle = this.#platformSubtle();
    const importAs = (format: string): Promise<unknown> =>
      subtle["importKey"]!.call(subtle, format, secret, sharedKeyAlgorithm, extractable, keyUsages);
    try {
      // The draft imports with "raw-secret". Platforms older than the
      // draft know that format as "raw".
      return (await importAs("raw-secret").catch((e: unknown) => {
        const name = (e as { name?: string } | null)?.name;
        if (name === "NotSupportedError" || name === "TypeError") {
          return importAs("raw");
        }
        throw e;
      })) as webcrypto.CryptoKey;
    } finally {
      secret.fill(0);
    }
  }

  async encapsulateBits(encapsulationAlgorithm: unknown, encapsulationKey: unknown): Promise<unknown> {
    if (!isModulettoKey(encapsulationKey)) {
      return this.#delegate("encapsulateBits", [encapsulationAlgorithm, encapsulationKey]);
    }
    const material = this.#use(encapsulationAlgorithm, encapsulationKey, "public", "encapsulateBits");
    const { ciphertext, secret } = this.#encapsulate(material);
    const sharedKey = toArrayBuffer(secret);
    secret.fill(0);
    return { sharedKey, ciphertext: toArrayBuffer(ciphertext) };
  }

  async encapsulateKey(
    encapsulationAlgorithm: unknown,
    encapsulationKey: unknown,
    sharedKeyAlgorithm: unknown,
    extractable: boolean,
    keyUsages: readonly string[],
  ): Promise<unknown> {
    if (!isModulettoKey(encapsulationKey)) {
      return this.#delegate("encapsulateKey", [encapsulationAlgorithm, encapsulationKey, sharedKeyAlgorithm, extractable, keyUsages]);
    }
    const material = this.#use(encapsulationAlgorithm, encapsulationKey, "public", "encapsulateKey");
    const { ciphertext, secret } = this.#encapsulate(material);
    const sharedKey = await this.#sharedKey(secret, sharedKeyAlgorithm, extractable, keyUsages);
    return { sharedKey, ciphertext: toArrayBuffer(ciphertext) };
  }

  async decapsulateBits(decapsulationAlgorithm: unknown, decapsulationKey: unknown, ciphertext: unknown): Promise<unknown> {
    if (!isModulettoKey(decapsulationKey)) {
      return this.#delegate("decapsulateBits", [decapsulationAlgorithm, decapsulationKey, ciphertext]);
    }
    const material = this.#use(decapsulationAlgorithm, decapsulationKey, "private", "decapsulateBits");
    const secret = this.#decapsulate(material, ciphertext);
    const sharedKey = toArrayBuffer(secret);
    secret.fill(0);
    return sharedKey;
  }

  async decapsulateKey(
    decapsulationAlgorithm: unknown,
    decapsulationKey: unknown,
    ciphertext: unknown,
    sharedKeyAlgorithm: unknown,
    extractable: boolean,
    keyUsages: readonly string[],
  ): Promise<unknown> {
    if (!isModulettoKey(decapsulationKey)) {
      return this.#delegate("decapsulateKey", [decapsulationAlgorithm, decapsulationKey, ciphertext, sharedKeyAlgorithm, extractable, keyUsages]);
    }
    const material = this.#use(decapsulationAlgorithm, decapsulationKey, "private", "decapsulateKey");
    return this.#sharedKey(this.#decapsulate(material, ciphertext), sharedKeyAlgorithm, extractable, keyUsages);
  }
}

// ── The Crypto of moduletto ─────────────────────────────────────────────────

/** The options of `new Moduletto(config)`. All are optional. */
export interface ModulettoConfig {
  /**
   * The backend: the native addon or WebAssembly. Default on Node.js:
   * MODULETTO_BACKEND if set, else the native addon, else WebAssembly. A
   * browser has WebAssembly only.
   */
  backend?: BackendName;
  /**
   * The algorithms moduletto serves. The others, like every algorithm
   * moduletto does not have, go to `platform`. Default: all of them.
   */
  algorithms?: readonly ModulettoAlgorithmName[];
  /**
   * The WebCrypto implementation behind this one: it serves every other
   * algorithm, and its `getRandomValues` gives the seeds of `generateKey`.
   * (Encapsulation and hedged signing draw inside the backend: from the
   * operating system, or in WebAssembly from `globalThis.crypto`.) Default: that of Node.js
   * (`webcrypto` of `node:crypto`), or `globalThis.crypto` in a browser.
   */
  platform?: webcrypto.Crypto;
  /**
   * Leave to `platform` every algorithm it has itself, as its static
   * `SubtleCrypto.supports("generateKey", name)` reports: moduletto then
   * serves only what is missing, and steps aside as platforms catch up. A
   * platform without `supports` has none of them. Default: false.
   */
  preferPlatform?: boolean;
  /** Install the instance as `globalThis.crypto` at once. Default: false. */
  global?: boolean;
}

/**
 * A `Crypto` object that serves ML-KEM, ML-DSA and SLH-DSA from moduletto
 * and everything else from the platform. The entry points export it as
 * `Moduletto`, each with its own backend and platform.
 */
export abstract class ModulettoCrypto {
  /** The `SubtleCrypto` of this object. */
  readonly subtle: ModulettoSubtleCrypto;
  /** The algorithms this instance serves from moduletto. */
  readonly algorithms: readonly ModulettoAlgorithmName[];
  /**
   * As `Crypto#getRandomValues`: from the platform, and with its type, so
   * that the object passes where the platform's is expected.
   */
  readonly getRandomValues: webcrypto.Crypto["getRandomValues"];

  readonly #backend: Backend;
  readonly #platform: webcrypto.Crypto;
  #replaced: PropertyDescriptor | undefined;
  #installed = false;

  protected constructor(config: ModulettoConfig, env: Environment) {
    const names = config.algorithms ?? algorithmNames;
    let enabled = names.map((name) => {
      const set = SETS.find((s) => s.name === name);
      if (set === undefined) {
        throw new TypeError(`moduletto: "${name}" is not one of ${algorithmNames.join(", ")}`);
      }
      return set;
    });
    this.#backend = env.backend(config.backend);
    this.#platform = config.platform ?? env.platform();
    const platform = this.#platform;
    this.getRandomValues = ((array: never) => platform.getRandomValues(array)) as webcrypto.Crypto["getRandomValues"];
    if (config.preferPlatform === true) {
      enabled = enabled.filter((set) => !this.#platformSupports("generateKey", set.name));
    }
    this.algorithms = Object.freeze(enabled.map((s) => s.name));
    this.subtle = new Subtle(this.#backend, this.#platform, enabled) as unknown as ModulettoSubtleCrypto;
    if (config.global === true) {
      this.install();
    }
  }

  /** The backend in use: "native" or "wasm". */
  get backend(): string {
    return this.#backend.backend();
  }

  /** The version of the moduletto library. */
  get version(): string {
    return this.#backend.version();
  }

  /** As `Crypto#randomUUID`: from the platform. */
  randomUUID(): ReturnType<webcrypto.Crypto["randomUUID"]> {
    if (typeof this.#platform.randomUUID !== "function") {
      // Browsers have it in secure contexts only.
      fail("NotSupportedError", "the platform has no randomUUID here: a web page needs a secure context (HTTPS or localhost)");
    }
    return this.#platform.randomUUID();
  }

  /**
   * Makes this object `globalThis.crypto`. The classes `CryptoKey` and
   * `SubtleCrypto` of the global scope are left as they are.
   */
  install(): this {
    if (!this.#installed) {
      this.#replaced = Object.getOwnPropertyDescriptor(globalThis, "crypto");
      Object.defineProperty(globalThis, "crypto", {
        value: this,
        writable: true,
        configurable: true,
        enumerable: this.#replaced?.enumerable ?? false,
      });
      this.#installed = true;
    }
    return this;
  }

  /** Puts back what `install()` replaced, if this object is still installed. */
  uninstall(): this {
    if (this.#installed) {
      if ((globalThis as { crypto?: unknown }).crypto === this) {
        if (this.#replaced === undefined) {
          delete (globalThis as { crypto?: unknown }).crypto;
        } else {
          Object.defineProperty(globalThis, "crypto", this.#replaced);
        }
      }
      this.#replaced = undefined;
      this.#installed = false;
    }
    return this;
  }

  /**
   * As the static `SubtleCrypto.supports` of the draft, for this instance:
   * whether `operation` works with `algorithm`. For "encapsulateKey" and
   * "decapsulateKey", `lengthOrAdditionalAlgorithm` is the algorithm of
   * the shared key.
   */
  supports(
    operation: string,
    algorithm: webcrypto.AlgorithmIdentifier,
    lengthOrAdditionalAlgorithm?: number | null | webcrypto.AlgorithmIdentifier,
  ): boolean {
    const platformSupports = this.#platformSupports.bind(this);
    const name = (typeof algorithm === "string" ? algorithm : algorithm?.name)?.toLowerCase();
    const set = SETS.find((s) => s.name.toLowerCase() === name && this.algorithms.includes(s.name));
    if (set === undefined) {
      return platformSupports(operation, algorithm, lengthOrAdditionalAlgorithm) ?? false;
    }
    if (!(OPERATIONS[set.kind === "kem" ? "kem" : "sig"] as readonly string[]).includes(operation)) {
      return false;
    }
    if ((operation === "encapsulateKey" || operation === "decapsulateKey") && lengthOrAdditionalAlgorithm != null) {
      // The shared key is the platform's to import. Without `supports`
      // there, only importing can tell.
      return platformSupports("importKey", lengthOrAdditionalAlgorithm) ?? true;
    }
    return true;
  }

  /**
   * The answer of the platform's static `SubtleCrypto.supports`, or
   * undefined if it has none. The method checks its receiver, so it is
   * called on the constructor it came from.
   */
  #platformSupports(...args: unknown[]): boolean | undefined {
    const ctor = (this.#platform.subtle as { constructor?: { supports?: unknown } } | undefined)?.constructor;
    if (typeof ctor?.supports !== "function") {
      return undefined;
    }
    return Boolean(ctor.supports(...args));
  }

  get [Symbol.toStringTag](): string {
    return "Crypto";
  }
}
