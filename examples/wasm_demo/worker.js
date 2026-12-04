// Runs the ML-KEM, ML-DSA and SLH-DSA exports (src/wasm/pq.rs) off the main
// thread: an SLH-DSA-SHAKE-256s signature takes seconds in WebAssembly, and
// the page should stay responsive meanwhile.
//
// Protocol: the page posts { id, fn, args, reps } and gets back
// { id, ok: true, value, ms } or { id, ok: false, error }. `ms` is the mean
// time of one call over `reps` calls, measured here so that it excludes the
// message passing; `value` is the result of the last call.
//
// Values cross the boundary by structured clone, so every key and shared
// secret exists once here and once in the page. The demo wipes neither copy
// reliably: JavaScript gives no way to.

import init, * as moduletto from "./pkg/moduletto.js";

const EXPORTS = new Set([
  "sizes",
  "version",
  "backend",
  "kemKeygen",
  "kemKeygenFromSeed",
  "kemEncaps",
  "kemDecaps",
  "kemCheckEncapsulationKey",
  "kemCheckDecapsulationKey",
  "sigKeygen",
  "sigKeygenFromSeed",
  "sigSign",
  "sigVerify",
]);

const ready = init().then(
  () => postMessage({ ready: true }),
  (e) => {
    postMessage({ ready: false, error: String(e?.message ?? e) });
    throw e;
  },
);

onmessage = async ({ data: { id, fn, args = [], reps = 1 } }) => {
  try {
    await ready;
    if (!EXPORTS.has(fn)) throw new Error(`not an export of this worker: ${fn}`);
    let value;
    const start = performance.now();
    for (let i = 0; i < reps; i++) value = moduletto[fn](...args);
    const ms = (performance.now() - start) / reps;
    postMessage({ id, ok: true, value, ms });
  } catch (e) {
    postMessage({ id, ok: false, error: String(e?.message ?? e) });
  }
};
