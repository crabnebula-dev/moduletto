/**
 * The WebCrypto interface in a browser, a worker or a bundle (see
 * `webcrypto-core.ts`): WebAssembly over `globalThis.crypto`.
 *
 * ```ts
 * import { init, Moduletto } from "@crabnebula/moduletto/webcrypto";
 *
 * await init();
 * const moduletto = new Moduletto({ global: true });
 * ```
 *
 * `await init()` once before the first `new Moduletto()`; pass the URL,
 * Response, bytes or `WebAssembly.Module` of `moduletto_bg.wasm` if the
 * bundler does not serve it next to the JavaScript.
 */

import * as wasm from "../wasm/web/moduletto.js";
import type { Backend } from "./core.js";
import { initialized } from "./web.js";
import { ModulettoCrypto, type ModulettoConfig } from "./webcrypto-core.js";
import type { Environment } from "./webcrypto-env.js";
import type { Crypto } from "./webcrypto-platform.js";

// The platform's own Crypto, taken now: after `install()`, `globalThis.crypto`
// is a Moduletto, and later instances must not stand over that one.
const platform: Crypto | undefined = globalThis.crypto;

const environment: Environment = {
  backend(want) {
    if (want !== undefined && want !== "wasm") {
      throw new Error(`moduletto: the backend in a browser is "wasm", not "${want}"`);
    }
    if (!initialized()) {
      throw new Error("moduletto: `await init()` before `new Moduletto()`");
    }
    return wasm as unknown as Backend;
  },
  platform() {
    if (platform === undefined || typeof platform.getRandomValues !== "function") {
      throw new Error("moduletto: there is no `globalThis.crypto` here; pass `platform` in the config");
    }
    return platform;
  },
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

export { init, initSync, initialized } from "./web.js";
export * from "./webcrypto-core.js";
export type { BackendName } from "./webcrypto-env.js";
