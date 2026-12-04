/**
 * The types of the platform's own WebCrypto, without naming a platform.
 *
 * `typeof globalThis.crypto` is the DOM's `Crypto` in a browser project and
 * `webcrypto.Crypto` of `node:crypto` in a Node.js project, and the types
 * its methods take are read off it. A project therefore sees its own
 * `CryptoKey`, `BufferSource` and so on, and needs the type declarations of
 * no platform but its own.
 *
 * The parameter dictionaries below are declared here because nothing on the
 * global object leads to them. They are those of the Web Cryptography API.
 */

/** The platform's `Crypto`. */
export type Crypto = typeof globalThis.crypto;
/** The platform's `SubtleCrypto`. */
export type SubtleCrypto = Crypto["subtle"];

type WrapKey = Parameters<SubtleCrypto["wrapKey"]>;
type Digest = Parameters<SubtleCrypto["digest"]>;
type UnwrapKey = Parameters<SubtleCrypto["unwrapKey"]>;

/** The platform's `KeyFormat`. */
export type KeyFormat = WrapKey[0];
/** The platform's `CryptoKey`. */
export type CryptoKey = WrapKey[1];
/** The platform's `AlgorithmIdentifier`. */
export type AlgorithmIdentifier = Digest[0];
/** The platform's `BufferSource`. */
export type BufferSource = Digest[1];
/** What the platform's `wrapKey` and `unwrapKey` take as the algorithm. */
export type WrapAlgorithm = WrapKey[3];
/** The platform's `KeyUsage`. */
export type KeyUsage = UnwrapKey[6] extends Iterable<infer U> ? U : never;

export interface CryptoKeyPair {
  publicKey: CryptoKey;
  privateKey: CryptoKey;
}

export interface RsaOtherPrimesInfo {
  d?: string;
  r?: string;
  t?: string;
}

export interface JsonWebKey {
  alg?: string;
  crv?: string;
  d?: string;
  dp?: string;
  dq?: string;
  e?: string;
  ext?: boolean;
  k?: string;
  key_ops?: string[];
  kty?: string;
  n?: string;
  oth?: RsaOtherPrimesInfo[];
  p?: string;
  q?: string;
  qi?: string;
  use?: string;
  x?: string;
  y?: string;
}

export interface Algorithm {
  name: string;
}
export type HashAlgorithmIdentifier = AlgorithmIdentifier;

export interface AesKeyAlgorithm extends Algorithm {
  length: number;
}
export interface AesKeyGenParams extends Algorithm {
  length: number;
}
export interface HmacImportParams extends Algorithm {
  hash: HashAlgorithmIdentifier;
  length?: number;
}
export interface HmacKeyGenParams extends Algorithm {
  hash: HashAlgorithmIdentifier;
  length?: number;
}
export interface RsaHashedImportParams extends Algorithm {
  hash: HashAlgorithmIdentifier;
}
export interface RsaHashedKeyGenParams extends Algorithm {
  hash: HashAlgorithmIdentifier;
  modulusLength: number;
  publicExponent: Uint8Array;
}
export interface RsaPssParams extends Algorithm {
  saltLength: number;
}
export interface EcKeyImportParams extends Algorithm {
  namedCurve: string;
}
export interface EcKeyGenParams extends Algorithm {
  namedCurve: string;
}
export interface EcdsaParams extends Algorithm {
  hash: HashAlgorithmIdentifier;
}
export interface Ed448Params extends Algorithm {
  context?: BufferSource;
}
export interface Pbkdf2Params extends Algorithm {
  hash: HashAlgorithmIdentifier;
  iterations: number;
  salt: BufferSource;
}
