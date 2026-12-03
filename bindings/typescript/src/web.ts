/**
 * Browser and bundler entry point: WebAssembly only. Call `await init()`
 * once before anything else; pass the URL, Response or bytes of
 * `moduletto_wasm_bg.wasm` if the bundler does not serve it next to the
 * JavaScript.
 */

import initWasm, * as wasm from "../wasm/web/moduletto_wasm.js";
import type { InitInput } from "../wasm/web/moduletto_wasm.js";
import { setBackend, type Backend } from "./core.js";

let ready: Promise<void> | undefined;

/** Load the WebAssembly module; later calls return the same promise. */
export function init(module?: InitInput | Promise<InitInput>): Promise<void> {
  const p =
    ready ??
    initWasm(module === undefined ? undefined : { module_or_path: module }).then(() => {
      setBackend(wasm as unknown as Backend);
    });
  ready = p;
  return p;
}

export * from "./core.js";
export * from "./sets.js";
