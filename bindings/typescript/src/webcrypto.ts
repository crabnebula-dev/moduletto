/**
 * The WebCrypto interface on Node.js (see `webcrypto-core.ts`): the native
 * addon or WebAssembly, loaded synchronously, over `webcrypto` of
 * `node:crypto`.
 */

import { webcrypto } from "node:crypto";
import { loadBackend } from "./load.js";
import { setEnvironment } from "./webcrypto-env.js";

setEnvironment({ backend: loadBackend, platform: () => webcrypto });

/** Nothing to do on Node.js; here so that code can call it on every platform. */
export async function init(): Promise<void> {}

export * from "./webcrypto-core.js";
export type { BackendName } from "./webcrypto-env.js";
