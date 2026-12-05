/**
 * Where a `Moduletto` gets its backend and the platform's WebCrypto. Each
 * entry point (`webcrypto.ts`, `webcrypto-web.ts`) has its own and hands it
 * to the constructor, so that both can be loaded in one program.
 */

import type { Backend } from "./core.js";
import type * as webcrypto from "./webcrypto-platform.js";

/** The backends: a browser has "wasm" only. */
export type BackendName = "native" | "wasm";

export interface Environment {
  /** The backend `want` names, or the default one. Throws if there is none. */
  backend(want?: BackendName): Backend;
  /** The platform's own `Crypto`. Throws if there is none. */
  platform(): webcrypto.Crypto;
}
