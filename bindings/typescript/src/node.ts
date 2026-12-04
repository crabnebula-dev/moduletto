/**
 * Node.js entry point. Loads the native addon (`native/moduletto.node`),
 * which keeps the core library's AArch64 DIT protection, and falls back to
 * WebAssembly if there is none. MODULETTO_BACKEND=native or =wasm forces one.
 */

import { setBackend } from "./core.js";
import { loadBackend } from "./load.js";

setBackend(loadBackend());

/** Nothing to do on Node.js; here so that code can call it on every platform. */
export async function init(): Promise<void> {}

export * from "./core.js";
export * from "./sets.js";
