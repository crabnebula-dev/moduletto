/**
 * The WebCrypto interface on Node.js (see `webcrypto-core.ts`): the native
 * addon or WebAssembly, loaded synchronously, over `webcrypto` of
 * `node:crypto`.
 */

import { webcrypto } from "node:crypto";
import { loadBackend } from "./load.js";
import { ModulettoCrypto, type ModulettoConfig } from "./webcrypto-core.js";
import type { Environment } from "./webcrypto-env.js";
import type { Crypto } from "./webcrypto-platform.js";

const environment: Environment = {
  backend: loadBackend,
  // The same object as `globalThis.crypto`, whichever of the two a
  // project's types describe.
  platform: () => webcrypto as unknown as Crypto,
};

/**
 * A `Crypto` object that serves ML-KEM, ML-DSA and SLH-DSA from moduletto
 * and everything else from the platform.
 */
export class Moduletto extends ModulettoCrypto {
  constructor(config: ModulettoConfig = {}) {
    super(config, environment);
  }
}

/** Nothing to do on Node.js; here so that code can call it on every platform. */
export async function init(): Promise<void> {}

export * from "./webcrypto-core.js";
export type { BackendName } from "./webcrypto-env.js";
