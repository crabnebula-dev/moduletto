/**
 * Where a `Moduletto` gets its backend and the platform's WebCrypto. Each
 * entry point (`webcrypto.ts`, `webcrypto-web.ts`) sets this once, when it
 * is imported. Not part of the public interface.
 */

import type { webcrypto } from "node:crypto";
import type { Backend } from "./core.js";

/** The backends: a browser has "wasm" only. */
export type BackendName = "native" | "wasm";

export interface Environment {
  /** The backend `want` names, or the default one. Throws if there is none. */
  backend(want?: BackendName): Backend;
  /** The platform's own `Crypto`. */
  platform(): webcrypto.Crypto;
}

let current: Environment | undefined;

export function setEnvironment(env: Environment): void {
  current = env;
}

export function environment(): Environment {
  if (current === undefined) {
    throw new Error("moduletto: import the WebCrypto interface from its entry point, not from webcrypto-core");
  }
  return current;
}
