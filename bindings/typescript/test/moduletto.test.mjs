// Tests of the TypeScript package on Node.js, with whichever backend
// dist/node.js loads (MODULETTO_BACKEND=native or =wasm forces one).
// Build first: npm run build.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { test } from "node:test";

import * as m from "../dist/node.js";

const kat = JSON.parse(readFileSync(new URL("../../kat.json", import.meta.url), "utf8"));
const te = new TextEncoder();
const seed = (n) => Uint8Array.from({ length: n }, (_, i) => i);
const sha256 = (...parts) => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return h.digest("hex");
};
const code = (f) => {
  try {
    f();
  } catch (e) {
    assert.ok(e instanceof m.ModulettoError, `not a ModulettoError: ${e}`);
    return e.code;
  }
  assert.fail("no error");
};

test(`backend ${process.env.MODULETTO_BACKEND ?? "(default)"}`, () => {
  const want = process.env.MODULETTO_BACKEND;
  if (want) assert.equal(m.backend(), want);
  assert.match(m.version(), /^\d+\.\d+\.\d+/);
});

test("sizes agree with the backend", () => {
  for (const k of m.kems) {
    assert.deepEqual(m.backendSizes(k.id), [
      k.encapsulationKeySize, k.decapsulationKeySize, k.ciphertextSize, k.sharedSecretSize, k.seedSize,
    ]);
  }
  for (const s of m.signatures) {
    assert.deepEqual(m.backendSizes(s.id), [s.publicKeySize, s.secretKeySize, s.signatureSize, 0, s.seedSize]);
  }
});

for (const k of m.kems) {
  test(k.name, () => {
    const { encapsulationKey: ek, decapsulationKey: dk } = k.keygen();
    assert.equal(ek.length, k.encapsulationKeySize);
    assert.equal(dk.length, k.decapsulationKeySize);
    assert.notEqual(ek.buffer, dk.buffer, "secret shares a buffer with a public value");
    k.checkEncapsulationKey(ek);
    k.checkDecapsulationKey(dk);
    const { ciphertext: ct, sharedSecret: ss } = k.encaps(ek);
    assert.equal(ct.length, k.ciphertextSize);
    assert.deepEqual(k.decaps(dk, ct), ss);
    const bad = ct.slice();
    bad[0] ^= 1;
    assert.notDeepEqual(k.decaps(dk, bad), ss);

    const pair = k.keygenFromSeed(seed(k.seedSize));
    assert.equal(sha256(pair.encapsulationKey, pair.decapsulationKey), kat.sha256[k.name]);

    assert.equal(code(() => k.encaps(ek.subarray(1))), m.ErrorCode.Length);
    assert.equal(code(() => k.keygenFromSeed(seed(32))), m.ErrorCode.Length);
    assert.equal(code(() => k.checkEncapsulationKey(new Uint8Array(k.encapsulationKeySize).fill(0xff))), m.ErrorCode.InvalidKey);
    dk[dk.length - 64] ^= 1;
    assert.equal(code(() => k.decaps(dk, ct)), m.ErrorCode.InvalidKey);
    m.wipe(dk);
    assert.ok(dk.every((b) => b === 0));
  });
}

for (const s of m.signatures) {
  test(s.name, () => {
    const msg = te.encode("message");
    const ctx = te.encode("app");
    const { publicKey: pk, secretKey: sk } = s.keygen();
    assert.equal(pk.length, s.publicKeySize);
    assert.equal(sk.length, s.secretKeySize);
    const sig = s.sign(sk, msg, ctx);
    assert.equal(sig.length, s.signatureSize);
    assert.equal(s.verify(pk, msg, sig, ctx), true);
    assert.equal(s.verify(pk, msg, sig), false);
    assert.equal(s.verify(pk, te.encode("messagf"), sig, ctx), false);
    assert.equal(s.verify(pk, new Uint8Array(0), s.sign(sk, new Uint8Array(0))), true);
    // A Node.js Buffer is a Uint8Array.
    assert.equal(s.verify(Buffer.from(pk), Buffer.from("message"), Buffer.from(sig), Buffer.from("app")), true);

    const pair = s.keygenFromSeed(seed(s.seedSize));
    const kmsg = te.encode(kat.message);
    const kctx = te.encode(kat.context);
    const dsig = s.sign(pair.secretKey, kmsg, kctx, { deterministic: true });
    assert.equal(sha256(pair.publicKey, pair.secretKey, dsig), kat.sha256[s.name]);

    assert.equal(code(() => s.sign(sk, msg, new Uint8Array(256))), m.ErrorCode.Context);
    assert.equal(code(() => s.verify(pk, msg, sig.subarray(1), ctx)), m.ErrorCode.Length);
  });
}
