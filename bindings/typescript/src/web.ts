/**
 * Browser and bundler entry point: WebAssembly only. Call `await init()`
 * once before anything else; pass the URL, Response or bytes of
 * `moduletto_bg.wasm` if the bundler does not serve it next to the
 * JavaScript.
 */

import initWasm, * as wasm from "../wasm/web/moduletto.js";
import { initSync as initWasmSync } from "../wasm/web/moduletto.js";
import type { InitInput, SyncInitInput } from "../wasm/web/moduletto.js";
import { setBackend, type Backend } from "./core.js";

let ready: Promise<void> | undefined;
let done = false;

function loaded(): void {
  done = true;
  setBackend(wasm as unknown as Backend);
}

/**
 * Load the WebAssembly module; later calls return the same promise. A
 * failed load (the network, a Content-Security-Policy without
 * 'wasm-unsafe-eval') rejects and is forgotten, so that `init` can be
 * called again.
 */
export function init(module?: InitInput | Promise<InitInput>): Promise<void> {
  if (done) {
    return Promise.resolve();
  }
  const p =
    ready ??
    initWasm(module === undefined ? undefined : { module_or_path: module }).then(loaded, (e: unknown) => {
      ready = undefined;
      throw e;
    });
  ready = p;
  return p;
}

/**
 * As `init`, at once, from the bytes of `moduletto_bg.wasm` or a compiled
 * `WebAssembly.Module`: for a bundle that carries the module, and where
 * nothing can be awaited. It compiles where it is called, so on a page
 * prefer `init`.
 */
export function initSync(module: SyncInitInput): void {
  if (!done) {
    initWasmSync({ module });
    loaded();
  }
}

/** Whether `init` or `initSync` has loaded the WebAssembly module. */
export function initialized(): boolean {
  return done;
}

export * from "./core.js";
export * from "./sets.js";
