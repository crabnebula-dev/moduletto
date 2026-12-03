// The native addon and the WebAssembly build give the same seeded keys and
// deterministic signatures, and accept each other's outputs. Skipped unless
// both are built.

import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { createRequire } from "node:module";
import { test } from "node:test";

const require = createRequire(import.meta.url);
const nativePath = new URL("../native/moduletto.node", import.meta.url);
const wasmPath = new URL("../wasm/node/moduletto_wasm.js", import.meta.url);
const both = existsSync(nativePath) && existsSync(wasmPath);

test("native and wasm agree", { skip: !both && "needs both backends built" }, () => {
  const native = require(nativePath.pathname);
  const wasm = require(wasmPath.pathname);
  assert.equal(native.backend(), "native");
  assert.equal(wasm.backend(), "wasm");
  const seed = (n) => Uint8Array.from({ length: n }, (_, i) => (i * 7) & 0xff);
  const msg = new TextEncoder().encode("cross-backend");
  const ctx = new TextEncoder().encode("ctx");
  for (const id of [0, 1, 2]) {
    const sizes = Array.from(native.sizes(id));
    assert.deepEqual(Array.from(wasm.sizes(id)), sizes);
    const a = native.kemKeygenFromSeed(id, seed(64));
    assert.deepEqual(wasm.kemKeygenFromSeed(id, seed(64)), a);
    const ek = a.subarray(0, sizes[0]);
    const dk = a.subarray(sizes[0]);
    const enc = wasm.kemEncaps(id, ek);
    const ct = enc.subarray(0, sizes[2]);
    assert.deepEqual(native.kemDecaps(id, dk, ct), enc.subarray(sizes[2]));
  }
  for (const id of [3, 4, 6]) {
    const sizes = Array.from(native.sizes(id));
    const a = native.sigKeygenFromSeed(id, seed(sizes[4]));
    assert.deepEqual(wasm.sigKeygenFromSeed(id, seed(sizes[4])), a);
    const pk = a.subarray(0, sizes[0]);
    const sk = a.subarray(sizes[0]);
    const sig = native.sigSign(id, sk, msg, ctx, true);
    assert.deepEqual(wasm.sigSign(id, sk, msg, ctx, true), sig);
    assert.equal(wasm.sigVerify(id, pk, msg, ctx, native.sigSign(id, sk, msg, ctx, false)), true);
    assert.equal(native.sigVerify(id, pk, msg, ctx, wasm.sigSign(id, sk, msg, ctx, false)), true);
  }
});

test("errors have the same form on both backends", { skip: !both && "needs both backends built" }, () => {
  const native = require(nativePath.pathname);
  const wasm = require(wasmPath.pathname);
  for (const b of [native, wasm]) {
    assert.throws(() => b.kemEncaps(0, new Uint8Array(3)), { message: /^moduletto error -2: / });
    assert.throws(() => b.kemKeygen(9), { message: /^moduletto error -8: / });
    assert.throws(() => b.sigKeygen(0), { message: /^moduletto error -8: / });
  }
});
