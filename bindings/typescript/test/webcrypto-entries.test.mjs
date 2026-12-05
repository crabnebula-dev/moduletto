// Both entry points of the WebCrypto interface in one program: each keeps
// its own backend and platform, and they share one kind of key.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import * as web from "../dist/webcrypto-web.js";
import * as node from "../dist/webcrypto.js";

test("the Node.js and browser entry points side by side", async () => {
  const before = new node.Moduletto().backend;
  assert.throws(() => new web.Moduletto(), /await init\(\)/);
  // initSync: from the bytes, with nothing to await.
  web.initSync(readFileSync(new URL("../wasm/web/moduletto_bg.wasm", import.meta.url)));
  assert.equal(web.initialized(), true);
  web.initSync(new Uint8Array(0)); // already loaded: not looked at
  await web.init();

  const inWeb = new web.Moduletto();
  const inNode = new node.Moduletto();
  assert.equal(inWeb.backend, "wasm");
  assert.equal(inNode.backend, before);
  if (process.env.MODULETTO_BACKEND) {
    assert.equal(inNode.backend, process.env.MODULETTO_BACKEND);
  }
  assert.ok(inWeb instanceof web.Moduletto && !(inWeb instanceof node.Moduletto));
  assert.ok(inWeb instanceof node.ModulettoCrypto);
  assert.equal(web.ModulettoCryptoKey, node.ModulettoCryptoKey);

  // A key of one is a key of the other.
  const pair = await inNode.subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
  const data = new TextEncoder().encode("entries");
  const signature = await inWeb.subtle.sign("ML-DSA-65", pair.privateKey, data);
  assert.equal(await inNode.subtle.verify("ML-DSA-65", pair.publicKey, signature, data), true);
});
