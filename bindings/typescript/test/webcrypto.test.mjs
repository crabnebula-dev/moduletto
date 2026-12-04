// The WebCrypto interface (src/webcrypto.ts): the post-quantum algorithms
// through `Moduletto#subtle`, everything else through the platform.

import assert from "node:assert/strict";
import { webcrypto } from "node:crypto";
import { test } from "node:test";
import { readFileSync } from "node:fs";
import { kems, signatures } from "../dist/node.js";

// MODULETTO_ENTRY=web runs the same tests on the browser entry point, here
// in Node.js: WebAssembly from wasm/web over `globalThis.crypto`.
const web = process.env.MODULETTO_ENTRY === "web";
const entry = await import(web ? "../dist/webcrypto-web.js" : "../dist/webcrypto.js");
const { Moduletto, ModulettoCryptoKey, algorithmNames, wipeKey } = entry;
if (web) {
  assert.throws(() => new Moduletto(), /await init\(\)/);
  assert.equal(entry.initialized(), false);
  // A failed load is not kept: the next call tries again.
  await assert.rejects(entry.init(new Uint8Array([0, 1, 2, 3])));
  assert.throws(() => new Moduletto(), /await init\(\)/);
  await entry.init(readFileSync(new URL("../wasm/web/moduletto_bg.wasm", import.meta.url)));
}
await entry.init();

const moduletto = new Moduletto();
const subtle = moduletto.subtle;
const KEMS = kems.map((k) => k.name);
const SIGNATURES = signatures.map((s) => s.name);
const hex = (b) => Buffer.from(b).toString("hex");
const utf8 = (s) => new TextEncoder().encode(s);
const seedOf = (n) => Uint8Array.from({ length: n }, (_, i) => i);
const rejects = (promise, name) => assert.rejects(promise, (e) => e.name === name, `expected ${name}`);

test("the object has the shape of Crypto", () => {
  assert.equal(Object.prototype.toString.call(moduletto), "[object Crypto]");
  assert.equal(Object.prototype.toString.call(subtle), "[object SubtleCrypto]");
  assert.deepEqual([...moduletto.algorithms].sort(), [...KEMS, ...SIGNATURES].sort());
  assert.deepEqual(moduletto.algorithms, algorithmNames);
  assert.ok(["native", "wasm"].includes(moduletto.backend));
  assert.equal(moduletto.getRandomValues(new Uint8Array(32)).length, 32);
  assert.match(moduletto.randomUUID(), /^[0-9a-f-]{36}$/);
  if (web) {
    assert.equal(moduletto.backend, "wasm");
    assert.equal(new Moduletto({ backend: "wasm" }).backend, "wasm");
    assert.throws(() => new Moduletto({ backend: "native" }), /backend in a browser/);
  } else if (process.env.MODULETTO_BACKEND) {
    assert.equal(moduletto.backend, process.env.MODULETTO_BACKEND);
  }
});

for (const name of KEMS) {
  test(`${name}: generateKey, encapsulateBits, decapsulateBits`, async () => {
    const pair = await subtle.generateKey(name, false, ["encapsulateBits", "decapsulateBits"]);
    assert.ok(pair.publicKey instanceof ModulettoCryptoKey);
    assert.equal(Object.prototype.toString.call(pair.publicKey), "[object CryptoKey]");
    assert.deepEqual(pair.publicKey.algorithm, { name });
    assert.equal(pair.publicKey.type, "public");
    assert.equal(pair.publicKey.extractable, true);
    assert.deepEqual(pair.publicKey.usages, ["encapsulateBits"]);
    assert.equal(pair.privateKey.type, "private");
    assert.equal(pair.privateKey.extractable, false);
    assert.deepEqual(pair.privateKey.usages, ["decapsulateBits"]);

    const { sharedKey, ciphertext } = await subtle.encapsulateBits({ name }, pair.publicKey);
    assert.ok(sharedKey instanceof ArrayBuffer && ciphertext instanceof ArrayBuffer);
    assert.equal(sharedKey.byteLength, 32);
    const secret = await subtle.decapsulateBits(name.toLowerCase(), pair.privateKey, ciphertext);
    assert.equal(hex(secret), hex(sharedKey));

    // Implicit rejection: a tampered ciphertext gives another secret.
    const tampered = new Uint8Array(ciphertext);
    tampered[0] ^= 1;
    assert.notEqual(hex(await subtle.decapsulateBits(name, pair.privateKey, tampered)), hex(sharedKey));
    await rejects(subtle.decapsulateBits(name, pair.privateKey, tampered.subarray(1)), "OperationError");

    // Type, usage and algorithm are checked.
    await rejects(subtle.encapsulateBits(name, pair.privateKey), "InvalidAccessError");
    await rejects(subtle.decapsulateBits(name, pair.publicKey, ciphertext), "InvalidAccessError");
    await rejects(subtle.encapsulateKey(name, pair.publicKey, "AES-GCM", false, ["encrypt"]), "InvalidAccessError");
    const other = KEMS.find((n) => n !== name);
    await rejects(subtle.encapsulateBits(other, pair.publicKey), "InvalidAccessError");
  });
}

test("encapsulateKey and decapsulateKey give keys of the platform", async () => {
  const pair = await subtle.generateKey("ML-KEM-768", true, ["encapsulateKey", "decapsulateKey"]);
  const sent = await subtle.encapsulateKey("ML-KEM-768", pair.publicKey, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  assert.ok(sent.sharedKey instanceof CryptoKey);
  assert.equal(sent.sharedKey.algorithm.name, "AES-GCM");
  assert.equal(sent.sharedKey.algorithm.length, 256);
  assert.equal(sent.sharedKey.extractable, false);
  assert.deepEqual(sent.sharedKey.usages, ["encrypt"]);

  const iv = moduletto.getRandomValues(new Uint8Array(12));
  const sealed = await subtle.encrypt({ name: "AES-GCM", iv }, sent.sharedKey, utf8("post-quantum"));
  const received = await subtle.decapsulateKey("ML-KEM-768", pair.privateKey, sent.ciphertext, "AES-GCM", false, ["decrypt"]);
  const opened = await subtle.decrypt({ name: "AES-GCM", iv }, received, sealed);
  assert.equal(new TextDecoder().decode(opened), "post-quantum");

  // An HMAC key and an HKDF key work as well; no usages do not.
  const hmac = await subtle.encapsulateKey("ML-KEM-768", pair.publicKey, { name: "HMAC", hash: "SHA-256" }, true, ["sign"]);
  assert.equal(hmac.sharedKey.algorithm.name, "HMAC");
  const hkdf = await subtle.decapsulateKey("ML-KEM-768", pair.privateKey, hmac.ciphertext, "HKDF", false, ["deriveBits"]);
  assert.equal(hkdf.algorithm.name, "HKDF");
  await assert.rejects(subtle.encapsulateKey("ML-KEM-768", pair.publicKey, "AES-GCM", false, []));
});

for (const name of SIGNATURES) {
  test(`${name}: generateKey, sign, verify`, async () => {
    const pair = await subtle.generateKey({ name }, true, ["sign", "verify"]);
    assert.deepEqual(pair.publicKey.usages, ["verify"]);
    assert.deepEqual(pair.privateKey.usages, ["sign"]);
    const data = utf8("message");
    const context = utf8("context");

    const plain = await subtle.sign(name, pair.privateKey, data);
    assert.ok(plain instanceof ArrayBuffer);
    assert.equal(plain.byteLength, signatures.find((s) => s.name === name).signatureSize);
    assert.equal(await subtle.verify(name, pair.publicKey, plain, data), true);
    assert.equal(await subtle.verify({ name, context: new Uint8Array(0) }, pair.publicKey, plain, data), true);
    assert.equal(await subtle.verify({ name, context }, pair.publicKey, plain, data), false);
    assert.equal(await subtle.verify(name, pair.publicKey, plain, utf8("another")), false);

    const withContext = await subtle.sign({ name, context }, pair.privateKey, data);
    assert.equal(await subtle.verify({ name, context }, pair.publicKey, withContext, data), true);
    assert.equal(await subtle.verify(name, pair.publicKey, withContext, data), false);

    const altered = new Uint8Array(plain);
    altered[altered.length >> 1] ^= 1;
    assert.equal(await subtle.verify(name, pair.publicKey, altered, data), false);
    assert.equal(await subtle.verify(name, pair.publicKey, altered.subarray(1), data), false);

    await rejects(subtle.sign({ name, context: new Uint8Array(256) }, pair.privateKey, data), "OperationError");
    await rejects(subtle.sign(name, pair.publicKey, data), "InvalidAccessError");
    await rejects(subtle.verify(name, pair.privateKey, plain, data), "InvalidAccessError");
    const other = SIGNATURES.find((n) => n !== name);
    await rejects(subtle.sign(other, pair.privateKey, data), "InvalidAccessError");
  });
}

test("key usages are checked", async () => {
  await rejects(subtle.generateKey("ML-KEM-768", true, ["sign"]), "SyntaxError");
  await rejects(subtle.generateKey("ML-KEM-768", true, ["encapsulateBits"]), "SyntaxError");
  await rejects(subtle.generateKey("ML-DSA-65", true, ["verify"]), "SyntaxError");
  await rejects(subtle.generateKey("ML-DSA-65", true, ["sign", "encrypt"]), "SyntaxError");
  const pair = await subtle.generateKey("ML-DSA-65", true, ["sign"]);
  assert.deepEqual(pair.publicKey.usages, []);
  await rejects(subtle.verify("ML-DSA-65", pair.publicKey, new Uint8Array(3309), utf8("m")), "InvalidAccessError");
  const raw = await subtle.exportKey("raw-public", pair.publicKey);
  await rejects(subtle.importKey("raw-public", raw, "ML-DSA-65", true, ["sign"]), "SyntaxError");
  const seed = await subtle.exportKey("raw-seed", pair.privateKey);
  await rejects(subtle.importKey("raw-seed", seed, "ML-DSA-65", true, ["verify"]), "SyntaxError");
  await rejects(subtle.importKey("raw-seed", seed, "ML-DSA-65", true, []), "SyntaxError");
});

for (const name of [...KEMS, ...SIGNATURES]) {
  test(`${name}: every key format round-trips`, async () => {
    const isKem = KEMS.includes(name);
    const isSlh = name.startsWith("SLH-DSA");
    const publicUsages = isKem ? ["encapsulateKey", "encapsulateBits"] : ["verify"];
    const privateUsages = isKem ? ["decapsulateKey", "decapsulateBits"] : ["sign"];
    const pair = await subtle.generateKey(name, true, [...publicUsages, ...privateUsages]);
    const rawPrivate = isSlh ? "raw-private" : "raw-seed";
    const publicBytes = hex(await subtle.exportKey("raw-public", pair.publicKey));
    const privateBytes = hex(await subtle.exportKey(rawPrivate, pair.privateKey));

    for (const format of ["raw-public", "spki", "jwk"]) {
      const exported = await subtle.exportKey(format, pair.publicKey);
      const key = await subtle.importKey(format, exported, name, true, publicUsages);
      assert.equal(key.type, "public");
      assert.deepEqual(key.usages, publicUsages);
      assert.equal(hex(await subtle.exportKey("raw-public", key)), publicBytes, format);
    }
    for (const format of [rawPrivate, "pkcs8", "jwk"]) {
      const exported = await subtle.exportKey(format, pair.privateKey);
      const key = await subtle.importKey(format, exported, { name }, true, privateUsages);
      assert.equal(key.type, "private");
      assert.equal(hex(await subtle.exportKey(rawPrivate, key)), privateBytes, format);
      const derived = await subtle.getPublicKey(key, publicUsages);
      assert.equal(hex(await subtle.exportKey("raw-public", derived)), publicBytes, `${format}, getPublicKey`);
    }

    const jwk = await subtle.exportKey("jwk", pair.privateKey);
    assert.deepEqual(Object.keys(jwk).sort(), ["alg", "ext", "key_ops", "kty", "priv", "pub"]);
    assert.equal(jwk.kty, "AKP");
    assert.equal(jwk.alg, name);
    assert.equal(jwk.ext, true);
    assert.deepEqual(jwk.key_ops, privateUsages);
    assert.equal(hex(Buffer.from(jwk.priv, "base64url")), privateBytes);
    assert.equal(hex(Buffer.from(jwk.pub, "base64url")), publicBytes);
    assert.equal("priv" in (await subtle.exportKey("jwk", pair.publicKey)), false);

    // The wrong kind of key, and the format of the other family.
    await rejects(subtle.exportKey("spki", pair.privateKey), "InvalidAccessError");
    await rejects(subtle.exportKey("pkcs8", pair.publicKey), "InvalidAccessError");
    await rejects(subtle.exportKey(isSlh ? "raw-seed" : "raw-private", pair.privateKey), "NotSupportedError");
    await rejects(subtle.exportKey("raw", pair.publicKey), "NotSupportedError");

    // A private key that is not extractable stays inside.
    const locked = await subtle.importKey("pkcs8", await subtle.exportKey("pkcs8", pair.privateKey), name, false, privateUsages);
    assert.equal(locked.extractable, false);
    await rejects(subtle.exportKey("pkcs8", locked), "InvalidAccessError");
  });
}

test("seeded keys are the core library's, and the DER is that of the RFCs", async () => {
  // AlgorithmIdentifier of 2.16.840.1.101.3.4.x.y.
  const oid = { "ML-KEM-512": "0401", "ML-KEM-768": "0402", "ML-KEM-1024": "0403", "ML-DSA-65": "0312", "ML-DSA-87": "0313", "SLH-DSA-SHAKE-256s": "031e", "SLH-DSA-SHAKE-256f": "031f" };
  const length = (n) => (n < 0x80 ? n.toString(16).padStart(2, "0") : n < 0x100 ? `81${n.toString(16)}` : `82${n.toString(16).padStart(4, "0")}`);
  for (const set of [...kems, ...signatures]) {
    const isKem = KEMS.includes(set.name);
    const isSlh = set.name.startsWith("SLH-DSA");
    const seed = seedOf(set.seedSize);
    const expected = set.keygenFromSeed(seed);
    const publicKey = expected.encapsulationKey ?? expected.publicKey;
    const secretKey = expected.decapsulationKey ?? expected.secretKey;
    const privateUsages = isKem ? ["decapsulateBits"] : ["sign"];
    const key = isSlh
      ? await subtle.importKey("raw-private", secretKey, set.name, true, privateUsages)
      : await subtle.importKey("raw-seed", seed, set.name, true, privateUsages);
    const derived = await subtle.getPublicKey(key, []);
    assert.equal(hex(await subtle.exportKey("raw-public", derived)), hex(publicKey), set.name);

    const algorithm = `300b0609608648016503${"04"}${oid[set.name]}`;
    const spki = hex(await subtle.exportKey("spki", derived));
    const bitString = `03${length(publicKey.length + 1)}00${hex(publicKey)}`;
    assert.equal(spki, `30${length((algorithm.length + bitString.length) / 2)}${algorithm}${bitString}`, set.name);

    const pkcs8 = hex(await subtle.exportKey("pkcs8", key));
    const inner = isSlh ? hex(secretKey) : `80${length(seed.length)}${hex(seed)}`;
    const octets = `04${length(inner.length / 2)}${inner}`;
    assert.equal(pkcs8, `30${length((6 + algorithm.length + octets.length) / 2)}020100${algorithm}${octets}`, set.name);

    // The library's own key signs or decapsulates what the WebCrypto key made, and the reverse.
    if (isKem) {
      const { ciphertext, sharedSecret } = set.encaps(publicKey);
      assert.equal(hex(await subtle.decapsulateBits(set.name, key, ciphertext)), hex(sharedSecret));
    } else if (!set.name.endsWith("256s")) {
      const signature = set.sign(secretKey, utf8("m"), utf8("c"));
      const verifyKey = await subtle.getPublicKey(key, ["verify"]);
      assert.equal(await subtle.verify({ name: set.name, context: utf8("c") }, verifyKey, signature, utf8("m")), true);
      const ours = new Uint8Array(await subtle.sign({ name: set.name, context: utf8("c") }, key, utf8("m")));
      assert.equal(set.verify(publicKey, utf8("m"), ours, utf8("c")), true);
    }
  }
  // The seed-only PrivateKeyInfo of RFC 9935 (ML-KEM-768) and RFC 9881 (ML-DSA-65) start like this.
  const kem = await subtle.importKey("raw-seed", seedOf(64), "ML-KEM-768", true, ["decapsulateBits"]);
  assert.ok(hex(await subtle.exportKey("pkcs8", kem)).startsWith("3054020100300b060960864801650304040204428040000102"));
  const dsa = await subtle.importKey("raw-seed", seedOf(32), "ML-DSA-65", true, ["sign"]);
  assert.ok(hex(await subtle.exportKey("pkcs8", dsa)).startsWith("3034020100300b060960864801650304031204228020000102"));
});

test("PKCS #8: the three forms of an ML-KEM and ML-DSA private key", async () => {
  const der = (tag, ...parts) => {
    const body = Buffer.concat(parts);
    const len = body.length < 0x80 ? [body.length] : body.length < 0x100 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
    return Buffer.concat([Buffer.from([tag, ...len]), body]);
  };
  for (const set of [kems[1], signatures[0]]) {
    const isKem = KEMS.includes(set.name);
    const usages = isKem ? ["decapsulateBits"] : ["sign"];
    const seed = seedOf(set.seedSize);
    const pair = set.keygenFromSeed(seed);
    const expanded = pair.decapsulationKey ?? pair.secretKey;
    const algorithm = der(0x30, Buffer.from(`0609608648016503040${isKem ? "402" : "312"}`, "hex"));
    const info = (inner) => der(0x30, Buffer.from("020100", "hex"), algorithm, der(0x04, inner));

    const both = await subtle.importKey("pkcs8", info(der(0x30, der(0x04, seed), der(0x04, expanded))), set.name, true, usages);
    assert.equal(hex(await subtle.exportKey("raw-seed", both)), hex(seed));

    const wrong = Buffer.from(expanded);
    wrong[10] ^= 1;
    await rejects(subtle.importKey("pkcs8", info(der(0x30, der(0x04, seed), der(0x04, wrong))), set.name, true, usages), "DataError");
    await rejects(subtle.importKey("pkcs8", info(der(0x04, expanded)), set.name, true, usages), "NotSupportedError");

    // Malformed input is a DataError: truncated, trailing data, another algorithm, a short seed.
    const good = info(der(0x80, seed));
    assert.equal(hex(await subtle.exportKey("raw-seed", await subtle.importKey("pkcs8", good, set.name, true, usages))), hex(seed));
    await rejects(subtle.importKey("pkcs8", good.subarray(0, good.length - 1), set.name, true, usages), "DataError");
    await rejects(subtle.importKey("pkcs8", Buffer.concat([good, Buffer.from([0])]), set.name, true, usages), "DataError");
    await rejects(subtle.importKey("pkcs8", good, isKem ? "ML-KEM-1024" : "ML-DSA-87", true, usages), "DataError");
    await rejects(subtle.importKey("pkcs8", info(der(0x80, seed.subarray(1))), set.name, true, usages), "DataError");
    await rejects(subtle.importKey("pkcs8", new Uint8Array(0), set.name, true, usages), "DataError");
  }
});

test("importKey rejects wrong lengths, inconsistent keys and bad JWKs", async () => {
  await rejects(subtle.importKey("raw-public", new Uint8Array(10), "ML-KEM-768", true, ["encapsulateBits"]), "DataError");
  await rejects(subtle.importKey("raw-seed", new Uint8Array(63), "ML-KEM-768", true, ["decapsulateBits"]), "DataError");
  await rejects(subtle.importKey("raw-seed", new Uint8Array(96), "SLH-DSA-SHAKE-256f", true, ["sign"]), "NotSupportedError");
  await rejects(subtle.importKey("raw-private", new Uint8Array(32), "ML-DSA-65", true, ["sign"]), "NotSupportedError");
  await rejects(subtle.importKey("raw", new Uint8Array(32), "ML-DSA-65", true, ["sign"]), "NotSupportedError");
  await assert.rejects(subtle.importKey("raw-public", "text", "ML-DSA-65", true, ["verify"]), TypeError);

  // An SLH-DSA private key whose PK.root is not that of its seeds.
  const slh = await subtle.generateKey("SLH-DSA-SHAKE-256f", true, ["sign"]);
  const raw = new Uint8Array(await subtle.exportKey("raw-private", slh.privateKey));
  raw[127] ^= 1;
  await rejects(subtle.importKey("raw-private", raw, "SLH-DSA-SHAKE-256f", true, ["sign"]), "DataError");

  // An ML-KEM encapsulation key that fails the FIPS 203 check is refused at use.
  const bad = await subtle.importKey("raw-public", new Uint8Array(1184).fill(0xff), "ML-KEM-768", true, ["encapsulateBits"]);
  await rejects(subtle.encapsulateBits("ML-KEM-768", bad), "OperationError");

  const pair = await subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
  const jwk = await subtle.exportKey("jwk", pair.privateKey);
  const tryJwk = (change, usages = ["sign"], extractable = true) => subtle.importKey("jwk", { ...jwk, ...change }, "ML-DSA-65", extractable, usages);
  await tryJwk({});
  await tryJwk({ use: "sig" });
  await tryJwk({ ext: false }, ["sign"], false);
  await rejects(tryJwk({ kty: "OKP" }), "DataError");
  await rejects(tryJwk({ alg: "ML-DSA-87" }), "DataError");
  await rejects(tryJwk({ use: "enc" }), "DataError");
  await rejects(tryJwk({ key_ops: ["verify"] }), "DataError");
  await rejects(tryJwk({ ext: false }), "DataError");
  await rejects(tryJwk({ priv: "!!" }), "DataError");
  await rejects(tryJwk({ priv: jwk.priv.slice(4) }), "DataError");
  await rejects(tryJwk({ pub: (await subtle.exportKey("jwk", (await subtle.generateKey("ML-DSA-65", true, ["sign"])).publicKey)).pub }), "DataError");
  await rejects(tryJwk({}, ["verify"]), "SyntaxError");
  await assert.rejects(subtle.importKey("jwk", new Uint8Array(4), "ML-DSA-65", true, ["verify"]), TypeError);
});

test("every other algorithm goes to the platform", async () => {
  const data = utf8("moduletto");
  assert.equal(hex(await subtle.digest("SHA-256", data)), hex(await webcrypto.subtle.digest("SHA-256", data)));

  const aes = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt", "decrypt"]);
  assert.ok(aes instanceof CryptoKey);
  assert.equal((await subtle.exportKey("raw", aes)).byteLength, 32);

  const ed = await subtle.generateKey("Ed25519", true, ["sign", "verify"]);
  const signature = await subtle.sign("Ed25519", ed.privateKey, data);
  assert.equal(await subtle.verify("Ed25519", ed.publicKey, signature, data), true);
  assert.equal(await webcrypto.subtle.verify("Ed25519", ed.publicKey, signature, data), true);

  const hmac = await subtle.importKey("raw", new Uint8Array(32), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  assert.equal((await subtle.sign("HMAC", hmac, data)).byteLength, 32);

  const hkdf = await subtle.importKey("raw", new Uint8Array(32), "HKDF", false, ["deriveBits", "deriveKey"]);
  const params = { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new Uint8Array(0) };
  assert.equal((await subtle.deriveBits(params, hkdf, 256)).byteLength, 32);
  const derived = await subtle.deriveKey(params, hkdf, { name: "AES-GCM", length: 128 }, false, ["encrypt"]);
  assert.equal(derived.algorithm.length, 128);

  const kw = await subtle.generateKey({ name: "AES-KW", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  const wrapped = await subtle.wrapKey("raw", aes, kw, "AES-KW");
  const unwrapped = await subtle.unwrapKey("raw", wrapped, kw, "AES-KW", "AES-GCM", true, ["encrypt"]);
  assert.equal(hex(await subtle.exportKey("raw", unwrapped)), hex(await subtle.exportKey("raw", aes)));

  // A moduletto key is not one the platform can take.
  const pair = await subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
  await rejects(subtle.encrypt({ name: "AES-GCM", iv: new Uint8Array(12) }, pair.publicKey, data), "NotSupportedError");
  await rejects(subtle.wrapKey("raw", aes, pair.publicKey, "AES-KW"), "InvalidAccessError");
  await assert.rejects(webcrypto.subtle.exportKey("raw-public", pair.publicKey));
});

test("config: algorithms, platform and backend", async () => {
  const only = new Moduletto({ algorithms: ["ML-KEM-768"] });
  assert.deepEqual(only.algorithms, ["ML-KEM-768"]);
  assert.ok((await only.subtle.generateKey("ML-KEM-768", true, ["decapsulateBits"])).privateKey instanceof ModulettoCryptoKey);
  // ML-DSA-65 is now the platform's: its key, or its refusal, but not ours.
  const result = await only.subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]).catch((e) => e);
  assert.ok(result instanceof Error || !(result.privateKey instanceof ModulettoCryptoKey));
  assert.equal(only.supports("generateKey", "ML-KEM-768"), true);
  assert.equal(only.supports("sign", "ML-KEM-768"), false);

  assert.throws(() => new Moduletto({ algorithms: ["ML-DSA-44"] }), TypeError);
  assert.throws(() => new Moduletto({ backend: "other" }), /backend/);

  // The platform is the source of randomness and of every other algorithm.
  const calls = [];
  const platform = {
    subtle: { digest: async (...args) => (calls.push(["digest", ...args]), new ArrayBuffer(1)) },
    getRandomValues: (array) => (calls.push(["random", array.length]), array.fill(7)),
    randomUUID: () => "uuid",
  };
  const custom = new Moduletto({ platform });
  assert.equal(custom.randomUUID(), "uuid");
  assert.equal((await custom.subtle.digest("SHA-256", new Uint8Array(1))).byteLength, 1);
  const a = await custom.subtle.generateKey("ML-KEM-768", true, ["decapsulateBits"]);
  const b = await custom.subtle.generateKey("ML-KEM-768", true, ["decapsulateBits"]);
  assert.equal(hex(await custom.subtle.exportKey("raw-seed", a.privateKey)), "07".repeat(64));
  assert.equal(hex(await custom.subtle.exportKey("raw-public", a.publicKey)), hex(await custom.subtle.exportKey("raw-public", b.publicKey)));
  assert.deepEqual(calls.map((c) => c[0]), ["digest", "random", "random"]);
  await rejects(custom.subtle.encrypt({ name: "AES-GCM" }, {}, new Uint8Array(1)), "NotSupportedError");
});

test("supports", () => {
  for (const name of KEMS) {
    for (const op of ["generateKey", "importKey", "exportKey", "getPublicKey", "encapsulateKey", "encapsulateBits", "decapsulateKey", "decapsulateBits"]) {
      assert.equal(moduletto.supports(op, name), true, `${op} ${name}`);
    }
    assert.equal(moduletto.supports("sign", name), false);
    assert.equal(moduletto.supports("encapsulateKey", { name }, "AES-GCM"), true);
  }
  for (const name of SIGNATURES) {
    for (const op of ["generateKey", "importKey", "exportKey", "getPublicKey", "sign", "verify"]) {
      assert.equal(moduletto.supports(op, name.toLowerCase()), true, `${op} ${name}`);
    }
    assert.equal(moduletto.supports("encapsulateBits", name), false);
    assert.equal(moduletto.supports("encrypt", name), false);
  }
  assert.equal(moduletto.supports("generateKey", "No-Such-Algorithm"), false);

  // The platform's `supports` is static and checks its receiver, as Node's does.
  class Checked {
    static supports(operation, algorithm) {
      if (this !== Checked) throw new TypeError("Illegal invocation");
      return operation === "importKey" && algorithm === "AES-GCM";
    }
  }
  const checked = new Moduletto({ platform: { subtle: new Checked(), getRandomValues: (a) => a } });
  assert.equal(checked.supports("encapsulateKey", "ML-KEM-768", "AES-GCM"), true);
  assert.equal(checked.supports("encapsulateKey", "ML-KEM-768", "HMAC"), false);
  assert.equal(checked.supports("digest", "SHA-256"), false);
});

test("wrapKey and unwrapKey: a moduletto key under a key of the platform", async () => {
  // How a private key is kept at rest: wrapped under a key that cannot be
  // extracted, which the platform can store.
  const gcm = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  const kw = await subtle.generateKey({ name: "AES-KW", length: 256 }, false, ["wrapKey", "unwrapKey"]);
  const iv = new Uint8Array(12);
  for (const name of [...KEMS, ...SIGNATURES]) {
    const isKem = KEMS.includes(name);
    const usages = isKem ? ["decapsulateBits"] : ["sign"];
    const pair = await subtle.generateKey(name, true, isKem ? ["encapsulateBits", "decapsulateBits"] : ["sign", "verify"]);
    const raw = name.startsWith("SLH-") ? "raw-private" : "raw-seed";
    for (const format of [raw, "pkcs8", "jwk"]) {
      const wrapped = await subtle.wrapKey(format, pair.privateKey, gcm, { name: "AES-GCM", iv });
      assert.ok(wrapped instanceof ArrayBuffer);
      const back = await subtle.unwrapKey(format, wrapped, gcm, { name: "AES-GCM", iv }, name, true, usages);
      assert.ok(back instanceof ModulettoCryptoKey);
      assert.equal(back.type, "private");
      assert.deepEqual(back.usages, usages);
      assert.equal(hex(await subtle.exportKey(raw, back)), hex(await subtle.exportKey(raw, pair.privateKey)), `${name} ${format}`);
      // It is the export that is encrypted, and nothing else.
      const plain = await webcrypto.subtle.decrypt({ name: "AES-GCM", iv }, await webcrypto.subtle.importKey("raw", new Uint8Array(32), "AES-GCM", false, ["decrypt"]), wrapped).catch(() => null);
      assert.equal(plain, null);
    }
    // AES-KW takes whole blocks of eight bytes: the raw formats are.
    const viaKw = await subtle.wrapKey(raw, pair.privateKey, kw, "AES-KW");
    const fromKw = await subtle.unwrapKey(raw, viaKw, kw, "AES-KW", { name }, false, usages);
    assert.equal(fromKw.extractable, false);
    // A public key wraps too.
    const spki = await subtle.wrapKey("spki", pair.publicKey, gcm, { name: "AES-GCM", iv });
    const pub = await subtle.unwrapKey("spki", spki, gcm, { name: "AES-GCM", iv }, name, true, isKem ? ["encapsulateBits"] : ["verify"]);
    assert.equal(hex(await subtle.exportKey("raw-public", pub)), hex(await subtle.exportKey("raw-public", pair.publicKey)));
  }

  // The wrapped bytes are those the platform makes of the same export.
  const pair = await subtle.generateKey("ML-KEM-768", true, ["decapsulateBits"]);
  const seed = await subtle.exportKey("raw-seed", pair.privateKey);
  const wrapped = await subtle.wrapKey("raw-seed", pair.privateKey, kw, "AES-KW");
  const carrier = await webcrypto.subtle.importKey("raw", seed, { name: "HMAC", hash: "SHA-512" }, true, ["sign"]);
  assert.equal(hex(wrapped), hex(await webcrypto.subtle.wrapKey("raw", carrier, kw, "AES-KW")));

  const sealed = await subtle.generateKey("ML-DSA-65", false, ["sign"]);
  await rejects(subtle.wrapKey("pkcs8", sealed.privateKey, gcm, { name: "AES-GCM", iv }), "InvalidAccessError");
  await rejects(subtle.wrapKey("spki", pair.privateKey, gcm, { name: "AES-GCM", iv }), "InvalidAccessError");
  await rejects(subtle.unwrapKey("raw-seed", wrapped, kw, "AES-KW", "ML-KEM-768", true, ["sign"]), "SyntaxError");
  await rejects(subtle.unwrapKey("raw-seed", wrapped, kw, "AES-KW", "ML-KEM-768", true, ["decapsulateBits"]).then(() => subtle.unwrapKey("jwk", wrapped, kw, "AES-KW", "ML-KEM-768", true, ["decapsulateBits"])), "DataError");
  await rejects(subtle.unwrapKey("raw-seed", wrapped, gcm, { name: "AES-GCM", iv }, "ML-KEM-768", true, ["decapsulateBits"]), "OperationError");
  await rejects(subtle.unwrapKey("raw-seed", wrapped, pair.privateKey, "AES-KW", "ML-KEM-768", true, ["decapsulateBits"]), "InvalidAccessError");
});

test("preferPlatform leaves to the platform what it has", async () => {
  class Has {
    static supports(operation, algorithm) {
      return this === Has && operation === "generateKey" && ["ML-KEM-768", "ML-DSA-65"].includes(algorithm);
    }
    async generateKey(algorithm) {
      return { platform: algorithm };
    }
  }
  const platform = { subtle: new Has(), getRandomValues: (a) => webcrypto.getRandomValues(a) };
  const some = new Moduletto({ platform, preferPlatform: true });
  assert.deepEqual(some.algorithms, algorithmNames.filter((n) => n !== "ML-KEM-768" && n !== "ML-DSA-65"));
  assert.deepEqual(await some.subtle.generateKey("ML-KEM-768", true, ["decapsulateBits"]), { platform: "ML-KEM-768" });
  assert.ok((await some.subtle.generateKey("ML-KEM-1024", true, ["decapsulateBits"])).privateKey instanceof ModulettoCryptoKey);
  assert.deepEqual(new Moduletto({ platform }).algorithms, algorithmNames);
  // A platform without `supports` has none of them.
  const old = { subtle: {}, getRandomValues: platform.getRandomValues };
  assert.deepEqual(new Moduletto({ platform: old, preferPlatform: true }).algorithms, algorithmNames);
  // With the real platform, each algorithm is served by exactly one side.
  const real = new Moduletto({ preferPlatform: true });
  for (const name of algorithmNames) {
    const native = typeof SubtleCrypto.supports === "function" && SubtleCrypto.supports("generateKey", name);
    assert.equal(real.algorithms.includes(name), !native, name);
    assert.equal(real.supports("generateKey", name), true, name);
  }
});

test("a platform without SubtleCrypto: an insecure context", async () => {
  const insecure = new Moduletto({ platform: { getRandomValues: (a) => webcrypto.getRandomValues(a) } });
  const pair = await insecure.subtle.generateKey("ML-KEM-768", true, ["encapsulateBits", "encapsulateKey", "decapsulateBits"]);
  const { sharedKey, ciphertext } = await insecure.subtle.encapsulateBits("ML-KEM-768", pair.publicKey);
  assert.equal(hex(await insecure.subtle.decapsulateBits("ML-KEM-768", pair.privateKey, ciphertext)), hex(sharedKey));
  const e = await insecure.subtle.digest("SHA-256", new Uint8Array(1)).catch((e) => e);
  assert.equal(e.name, "NotSupportedError");
  assert.match(e.message, /secure context/);
  await rejects(insecure.subtle.encapsulateKey("ML-KEM-768", pair.publicKey, "AES-GCM", false, ["encrypt"]), "NotSupportedError");
  assert.equal(insecure.supports("generateKey", "ML-KEM-768"), true);
  assert.equal(insecure.supports("digest", "SHA-256"), false);
});

test("works where there is no SharedArrayBuffer", async () => {
  // As on a web page that is not cross-origin isolated.
  const saved = globalThis.SharedArrayBuffer;
  delete globalThis.SharedArrayBuffer;
  try {
    const pair = await subtle.generateKey("ML-DSA-65", false, ["sign", "verify"]);
    const algorithm = { name: "ML-DSA-65", context: utf8("ctx") };
    const signature = await subtle.sign(algorithm, pair.privateKey, utf8("m").buffer);
    assert.equal(await subtle.verify(algorithm, pair.publicKey, signature, utf8("m")), true);
  } finally {
    globalThis.SharedArrayBuffer = saved;
  }
});

test("install and uninstall replace globalThis.crypto", async () => {
  const before = globalThis.crypto;
  const descriptor = Object.getOwnPropertyDescriptor(globalThis, "crypto");
  const installed = new Moduletto({ global: true });
  try {
    assert.equal(globalThis.crypto, installed);
    assert.equal(crypto.subtle, installed.subtle);
    const pair = await crypto.subtle.generateKey("ML-DSA-65", false, ["sign", "verify"]);
    const signature = await crypto.subtle.sign("ML-DSA-65", pair.privateKey, utf8("global"));
    assert.equal(await crypto.subtle.verify("ML-DSA-65", pair.publicKey, signature, utf8("global")), true);
    assert.equal(crypto.getRandomValues(new Uint8Array(8)).length, 8);
    assert.equal(installed.install(), installed);
  } finally {
    installed.uninstall();
  }
  assert.equal(globalThis.crypto, before);
  assert.deepEqual(Object.getOwnPropertyDescriptor(globalThis, "crypto"), descriptor);

  // Uninstalling out of order leaves a later object in place.
  const first = new Moduletto().install();
  const second = new Moduletto().install();
  first.uninstall();
  assert.equal(globalThis.crypto, second);
  second.uninstall();
  assert.equal(globalThis.crypto, first);
  Object.defineProperty(globalThis, "crypto", descriptor);
  assert.equal(globalThis.crypto, before);
});

test("keys cannot be forged, and wipeKey ends a key", async () => {
  assert.throws(() => new ModulettoCryptoKey(), TypeError);
  const fake = { type: "private", extractable: true, algorithm: { name: "ML-DSA-65" }, usages: ["sign"] };
  await assert.rejects(subtle.sign("ML-DSA-65", fake, utf8("m")));

  const pair = await subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
  assert.throws(() => {
    pair.privateKey.extractable = false;
  }, TypeError);
  pair.privateKey.usages.push("verify");
  assert.deepEqual(pair.privateKey.usages, ["sign"]);
  assert.throws(() => {
    pair.privateKey.algorithm.name = "ML-DSA-87";
  }, TypeError);

  wipeKey(pair.privateKey);
  await rejects(subtle.sign("ML-DSA-65", pair.privateKey, utf8("m")), "InvalidStateError");
  await rejects(subtle.exportKey("pkcs8", pair.privateKey), "InvalidStateError");
  assert.equal(pair.publicKey.type, "public");
  assert.throws(() => wipeKey({}), TypeError);
});

// Node.js has ML-KEM and ML-DSA in its own WebCrypto from 24.7. Where it
// does, the two implementations must accept each other's keys and outputs.
const native = typeof SubtleCrypto.supports === "function" && SubtleCrypto.supports("generateKey", "ML-KEM-768");

test("interoperates with the platform's own ML-KEM and ML-DSA", { skip: native ? false : "this Node.js has no ML-KEM in WebCrypto" }, async () => {
  const platform = webcrypto.subtle;
  for (const name of KEMS) {
    const ours = await subtle.generateKey(name, true, ["encapsulateBits", "decapsulateBits"]);
    const theirs = await platform.generateKey(name, true, ["encapsulateBits", "decapsulateBits"]);
    for (const format of ["raw-public", "spki", "jwk"]) {
      // Our public key there: they encapsulate, we decapsulate.
      const there = await platform.importKey(format, await subtle.exportKey(format, ours.publicKey), name, true, ["encapsulateBits"]);
      const sent = await platform.encapsulateBits(name, there);
      assert.equal(hex(await subtle.decapsulateBits(name, ours.privateKey, sent.ciphertext)), hex(sent.sharedKey), `${name} ${format}`);
      // Their public key here: we encapsulate, they decapsulate.
      const here = await subtle.importKey(format, await platform.exportKey(format, theirs.publicKey), name, true, ["encapsulateBits"]);
      const made = await subtle.encapsulateBits(name, here);
      assert.equal(hex(await platform.decapsulateBits(name, theirs.privateKey, made.ciphertext)), hex(made.sharedKey), `${name} ${format}`);
    }
    for (const format of ["raw-seed", "pkcs8", "jwk"]) {
      const there = await platform.importKey(format, await subtle.exportKey(format, ours.privateKey), name, true, ["decapsulateBits"]);
      assert.equal(hex(await platform.exportKey("raw-seed", there)), hex(await subtle.exportKey("raw-seed", ours.privateKey)));
      const here = await subtle.importKey(format, await platform.exportKey(format, theirs.privateKey), name, true, ["decapsulateBits"]);
      assert.equal(hex(await subtle.exportKey("pkcs8", here)), hex(await platform.exportKey("pkcs8", theirs.privateKey)), `${name} ${format}`);
    }
  }
  for (const name of SIGNATURES.filter((n) => n.startsWith("ML-DSA"))) {
    const data = utf8("interop");
    const context = utf8("ctx");
    const ours = await subtle.generateKey(name, true, ["sign", "verify"]);
    const theirs = await platform.generateKey(name, true, ["sign", "verify"]);
    for (const format of ["raw-public", "spki", "jwk"]) {
      const there = await platform.importKey(format, await subtle.exportKey(format, ours.publicKey), name, true, ["verify"]);
      assert.equal(await platform.verify({ name, context }, there, await subtle.sign({ name, context }, ours.privateKey, data), data), true);
      const here = await subtle.importKey(format, await platform.exportKey(format, theirs.publicKey), name, true, ["verify"]);
      assert.equal(await subtle.verify({ name, context }, here, await platform.sign({ name, context }, theirs.privateKey, data), data), true);
    }
    for (const format of ["raw-seed", "pkcs8", "jwk"]) {
      const there = await platform.importKey(format, await subtle.exportKey(format, ours.privateKey), name, true, ["sign"]);
      assert.equal(await subtle.verify(name, ours.publicKey, await platform.sign(name, there, data), data), true);
      const here = await subtle.importKey(format, await platform.exportKey(format, theirs.privateKey), name, true, ["sign"]);
      assert.equal(hex(await subtle.exportKey("pkcs8", here)), hex(await platform.exportKey("pkcs8", theirs.privateKey)), `${name} ${format}`);
    }
  }
});
