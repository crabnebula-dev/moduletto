/**
 * Node.js entry point. Loads the native addon (`native/moduletto.node`),
 * which keeps the core library's AArch64 DIT protection, and falls back to
 * WebAssembly if there is none. MODULETTO_BACKEND=native or =wasm forces one.
 */

import { createRequire } from "node:module";
import { setBackend, type Backend } from "./core.js";

const require = createRequire(import.meta.url);

function load(): Backend {
  const want = process.env["MODULETTO_BACKEND"];
  if (want !== undefined && want !== "native" && want !== "wasm") {
    throw new Error(`moduletto: MODULETTO_BACKEND must be "native" or "wasm", not "${want}"`);
  }
  if (want !== "wasm") {
    try {
      return require("../native/moduletto.node") as Backend;
    } catch (e) {
      if (want === "native") {
        throw e;
      }
    }
  }
  return require("../wasm/node/moduletto_wasm.js") as Backend;
}

setBackend(load());

/** Nothing to do on Node.js; here so that code can call it on every platform. */
export async function init(): Promise<void> {}

export * from "./core.js";
export * from "./sets.js";
