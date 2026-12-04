/**
 * The parameter-set classes, over a backend: the native Node.js addon
 * (`bindings/node`) or the crate's `wasm` build (`src/wasm/pq.rs`). Both export
 * the same functions; results of several values come back concatenated and
 * are split here by the set's sizes.
 *
 * Secrets (decapsulation and secret keys, shared secrets) are returned in
 * their own `Uint8Array`, never as a view sharing a buffer with a public
 * value; `wipe()` overwrites one. The library wipes its own copies.
 */

/** The functions both backends export. Parameter sets are numeric ids. */
export interface Backend {
  sizes(id: number): ArrayLike<number>;
  version(): string;
  backend(): string;
  kemKeygen(id: number): Uint8Array;
  kemKeygenFromSeed(id: number, seed: Uint8Array): Uint8Array;
  kemEncaps(id: number, ek: Uint8Array): Uint8Array;
  kemDecaps(id: number, dk: Uint8Array, ct: Uint8Array): Uint8Array;
  kemCheckEncapsulationKey(id: number, ek: Uint8Array): void;
  kemCheckDecapsulationKey(id: number, dk: Uint8Array): void;
  sigKeygen(id: number): Uint8Array;
  sigKeygenFromSeed(id: number, seed: Uint8Array): Uint8Array;
  sigSign(id: number, sk: Uint8Array, msg: Uint8Array, ctx: Uint8Array, deterministic: boolean): Uint8Array;
  sigVerify(id: number, pk: Uint8Array, msg: Uint8Array, ctx: Uint8Array, sig: Uint8Array): boolean;
}

let current: Backend | undefined;

/** @internal Set by the entry point (`node` or `web`). */
export function setBackend(b: Backend): void {
  current = b;
}

function backendOrThrow(): Backend {
  if (current === undefined) {
    throw new Error("moduletto: not initialised; await init() first");
  }
  return current;
}

/** The name of the backend in use: "native" or "wasm". */
export function backend(): string {
  return backendOrThrow().backend();
}

/** The version of the library. */
export function version(): string {
  return backendOrThrow().version();
}

/** @internal The sizes the backend reports for a set id. */
export function backendSizes(id: number): number[] {
  return Array.from(backendOrThrow().sizes(id));
}

/** An error of the library; `code` is one of `ErrorCode`. */
export class ModulettoError extends Error {
  readonly code: number;

  constructor(code: number, message: string) {
    super(`moduletto error ${code}: ${message}`);
    this.name = "ModulettoError";
    this.code = code;
  }
}

const ERROR = /^moduletto error (-?\d+): (.*)$/s;

function call<T>(f: (b: Backend) => T): T {
  const b = backendOrThrow();
  try {
    return f(b);
  } catch (e) {
    const m = e instanceof Error ? ERROR.exec(e.message) : null;
    if (m) {
      throw new ModulettoError(Number(m[1]), m[2] ?? "");
    }
    throw e;
  }
}

/** Overwrite a buffer (a returned secret) with zeros. */
export function wipe(buf: Uint8Array): void {
  buf.fill(0);
}

/** Split a concatenation into two fresh arrays and wipe it. */
function split(buf: Uint8Array, at: number): [Uint8Array, Uint8Array] {
  const parts: [Uint8Array, Uint8Array] = [buf.slice(0, at), buf.slice(at)];
  buf.fill(0);
  return parts;
}

const EMPTY = new Uint8Array(0);

export interface KemKeyPair {
  encapsulationKey: Uint8Array;
  decapsulationKey: Uint8Array;
}

export interface Encapsulation {
  ciphertext: Uint8Array;
  sharedSecret: Uint8Array;
}

/** An ML-KEM parameter set (FIPS 203). */
export class Kem {
  /** @internal Use the exported instances, such as `mlKem768`. */
  constructor(
    readonly id: number,
    readonly name: string,
    readonly encapsulationKeySize: number,
    readonly decapsulationKeySize: number,
    readonly ciphertextSize: number,
    readonly sharedSecretSize: number,
    readonly seedSize: number,
  ) {}

  private pair(buf: Uint8Array): KemKeyPair {
    const [encapsulationKey, decapsulationKey] = split(buf, this.encapsulationKeySize);
    return { encapsulationKey, decapsulationKey };
  }

  /** A fresh key pair. */
  keygen(): KemKeyPair {
    return this.pair(call((b) => b.kemKeygen(this.id)));
  }

  /** The key pair of a 64-byte seed d || z (FIPS 203 ML-KEM.KeyGen_internal). */
  keygenFromSeed(seed: Uint8Array): KemKeyPair {
    return this.pair(call((b) => b.kemKeygenFromSeed(this.id, seed)));
  }

  /** Encapsulate a fresh shared secret to `ek`. */
  encaps(ek: Uint8Array): Encapsulation {
    const [ciphertext, sharedSecret] = split(
      call((b) => b.kemEncaps(this.id, ek)),
      this.ciphertextSize,
    );
    return { ciphertext, sharedSecret };
  }

  /** The shared secret of `ct`; an invalid ciphertext gives the implicit-rejection secret. */
  decaps(dk: Uint8Array, ct: Uint8Array): Uint8Array {
    return call((b) => b.kemDecaps(this.id, dk, ct));
  }

  /** Throws ModulettoError unless `ek` passes the FIPS 203 7.2 check. */
  checkEncapsulationKey(ek: Uint8Array): void {
    call((b) => b.kemCheckEncapsulationKey(this.id, ek));
  }

  /** Throws ModulettoError unless `dk` passes the FIPS 203 7.3 check. */
  checkDecapsulationKey(dk: Uint8Array): void {
    call((b) => b.kemCheckDecapsulationKey(this.id, dk));
  }
}

export interface SignatureKeyPair {
  publicKey: Uint8Array;
  secretKey: Uint8Array;
}

export interface SignOptions {
  /** The same key, message and context always give the same signature. */
  deterministic?: boolean;
}

/** An ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) parameter set. */
export class Signature {
  /** @internal Use the exported instances, such as `mlDsa65`. */
  constructor(
    readonly id: number,
    readonly name: string,
    readonly publicKeySize: number,
    readonly secretKeySize: number,
    readonly signatureSize: number,
    readonly seedSize: number,
  ) {}

  private pair(buf: Uint8Array): SignatureKeyPair {
    const [publicKey, secretKey] = split(buf, this.publicKeySize);
    return { publicKey, secretKey };
  }

  /** A fresh key pair. */
  keygen(): SignatureKeyPair {
    return this.pair(call((b) => b.sigKeygen(this.id)));
  }

  /**
   * The key pair of a seed: 32 bytes xi for ML-DSA, 96 bytes
   * SK.seed || SK.prf || PK.seed for SLH-DSA.
   */
  keygenFromSeed(seed: Uint8Array): SignatureKeyPair {
    return this.pair(call((b) => b.sigKeygenFromSeed(this.id, seed)));
  }

  /** Sign `msg` under the context string `ctx` (at most 255 bytes); hedged unless deterministic. */
  sign(sk: Uint8Array, msg: Uint8Array, ctx: Uint8Array = EMPTY, options: SignOptions = {}): Uint8Array {
    return call((b) => b.sigSign(this.id, sk, msg, ctx, options.deterministic === true));
  }

  /**
   * True if `sig` is a valid signature of `msg` under `ctx` and `pk`. Throws
   * ModulettoError for a key or signature of the wrong size or a context
   * string over 255 bytes.
   */
  verify(pk: Uint8Array, msg: Uint8Array, sig: Uint8Array, ctx: Uint8Array = EMPTY): boolean {
    return call((b) => b.sigVerify(this.id, pk, msg, ctx, sig));
  }
}
