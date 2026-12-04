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
 * Response or bytes of `moduletto_bg.wasm` if the bundler does not serve it
 * next to the JavaScript.
 */

import type { webcrypto } from "node:crypto";
import * as wasm from "../wasm/web/moduletto.js";
import type { InitInput } from "../wasm/web/moduletto.js";
import type { Backend } from "./core.js";
import { init as initWeb } from "./web.js";
import { setEnvironment } from "./webcrypto-env.js";

let loaded = false;

// The browser's own Crypto, taken now: after `install()`, `globalThis.crypto`
// is a Moduletto, and later instances must not stand over that one.
const platform = globalThis.crypto as unknown as webcrypto.Crypto;

setEnvironment({
  backend(want) {
    if (want !== undefined && want !== "wasm") {
      throw new Error(`moduletto: the backend in a browser is "wasm", not "${want}"`);
    }
    if (!loaded) {
      throw new Error("moduletto: `await init()` before `new Moduletto()`");
    }
    return wasm as unknown as Backend;
  },
  platform: () => platform,
});

/** Load the WebAssembly module; later calls return the same promise. */
export function init(module?: InitInput | Promise<InitInput>): Promise<void> {
  return initWeb(module).then(() => {
    loaded = true;
  });
}

export * from "./webcrypto-core.js";
export type { BackendName } from "./webcrypto-env.js";
