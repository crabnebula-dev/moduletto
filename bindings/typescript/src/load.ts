/**
 * Loads a backend on Node.js, synchronously: the native addon
 * (`native/moduletto.node`), which keeps the core library's AArch64 DIT
 * protection, or the WebAssembly build if there is none.
 */

import { createRequire } from "node:module";
import type { Backend } from "./core.js";

const require = createRequire(import.meta.url);

/** The backends of the Node.js entry points. */
export type BackendName = "native" | "wasm";

/**
 * The backend `want` names. Without `want`, MODULETTO_BACKEND decides, and
 * without that the native addon is tried first and WebAssembly second.
 */
export function loadBackend(want?: BackendName): Backend {
  const choice = want ?? process.env["MODULETTO_BACKEND"];
  if (choice !== undefined && choice !== "native" && choice !== "wasm") {
    throw new Error(`moduletto: the backend must be "native" or "wasm", not "${choice}"`);
  }
  if (choice !== "wasm") {
    try {
      return require("../native/moduletto.node") as Backend;
    } catch (e) {
      if (choice === "native") {
        throw e;
      }
    }
  }
  return require("../wasm/node/moduletto.js") as Backend;
}
