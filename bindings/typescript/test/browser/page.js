// Runs in the browser (see ../browser.test.mjs): the WebCrypto interface
// from the built package, in a page and in a worker. Reports to /result.

const inWorker = typeof document === "undefined";
const mode = new URL(inWorker ? self.location.href : location.href).searchParams.get("mode") ?? "page";
const utf8 = (s) => new TextEncoder().encode(s);
const hex = (b) => Array.from(new Uint8Array(b), (x) => x.toString(16).padStart(2, "0")).join("");

function check(condition, what) {
  if (!condition) throw new Error(`failed: ${what}`);
}

function idb(request) {
  return new Promise((resolve, reject) => {
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function run() {
  const { init, initialized, Moduletto, ModulettoCryptoKey } = await import("/dist/webcrypto-web.js");
  const out = { mode, steps: [] };
  const step = (name) => out.steps.push(name);

  try {
    new Moduletto();
    check(false, "constructing before init");
  } catch (e) {
    check(/await init\(\)/.test(e.message), "the error before init");
  }

  if (mode === "csp") {
    // The page's policy has no 'wasm-unsafe-eval': init must reject, and
    // leave the module unloaded.
    const error = await init().then(() => null, (e) => e);
    check(error !== null, "init is refused by the policy");
    check(!initialized(), "not initialized after a refused init");
    out.initError = String(error);
    return out;
  }

  await init();
  check(initialized(), "initialized");
  const platform = globalThis.crypto;
  const moduletto = new Moduletto({ global: true });
  check(globalThis.crypto === moduletto, "installed");
  check(moduletto.backend === "wasm", "backend");
  out.version = moduletto.version;
  out.platformSupports = typeof SubtleCrypto.supports;
  const subtle = crypto.subtle;
  step("install");

  for (const name of ["ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"]) {
    const pair = await subtle.generateKey(name, true, ["encapsulateKey", "decapsulateKey", "encapsulateBits", "decapsulateBits"]);
    const aes = { name: "AES-GCM", length: 256 };
    const { sharedKey, ciphertext } = await subtle.encapsulateKey(name, pair.publicKey, aes, false, ["encrypt"]);
    check(sharedKey instanceof CryptoKey, "the shared key is the browser's");
    const mine = await subtle.decapsulateKey(name, pair.privateKey, ciphertext, aes, false, ["decrypt"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const sealed = await subtle.encrypt({ name: "AES-GCM", iv }, sharedKey, utf8("hello"));
    check(new TextDecoder().decode(await subtle.decrypt({ name: "AES-GCM", iv }, mine, sealed)) === "hello", `${name} seal`);
    const bits = await subtle.encapsulateBits(name, pair.publicKey);
    check(hex(await subtle.decapsulateBits(name, pair.privateKey, bits.ciphertext)) === hex(bits.sharedKey), `${name} bits`);
    for (const format of ["raw-seed", "pkcs8", "jwk"]) {
      const exported = await subtle.exportKey(format, pair.privateKey);
      const back = await subtle.importKey(format, exported, name, true, ["decapsulateBits"]);
      check(hex(await subtle.exportKey("raw-seed", back)) === hex(await subtle.exportKey("raw-seed", pair.privateKey)), `${name} ${format}`);
    }
  }
  step("ml-kem");

  const signatures = ["ML-DSA-65", "ML-DSA-87", "SLH-DSA-SHAKE-256f"];
  for (const name of signatures) {
    const pair = await subtle.generateKey(name, true, ["sign", "verify"]);
    check(pair.privateKey instanceof ModulettoCryptoKey, "a moduletto key");
    const algorithm = { name, context: utf8("ctx") };
    const signature = await subtle.sign(algorithm, pair.privateKey, utf8("message"));
    check((await subtle.verify(algorithm, pair.publicKey, signature, utf8("message"))) === true, `${name} verifies`);
    check((await subtle.verify(name, pair.publicKey, signature, utf8("message"))) === false, `${name} context`);
    const spki = await subtle.exportKey("spki", await subtle.getPublicKey(pair.privateKey, ["verify"]));
    const imported = await subtle.importKey("spki", spki, name, true, ["verify"]);
    check((await subtle.verify(algorithm, imported, signature, utf8("message"))) === true, `${name} spki`);
  }
  step("signatures");

  // The rest is the browser's, with the browser's errors.
  const ec = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  check(ec.privateKey instanceof CryptoKey, "ECDSA from the browser");
  check((await subtle.digest("SHA-256", utf8("x"))).byteLength === 32, "digest");
  check(crypto.randomUUID().length === 36, "randomUUID");
  const bad = await subtle.importKey("raw-public", new Uint8Array(3), "ML-KEM-768", true, ["encapsulateKey"]).catch((e) => e);
  check(bad instanceof DOMException && bad.name === "DataError", "a DOMException");
  check(moduletto.supports("generateKey", "ML-KEM-768") === true, "supports");
  step("platform");

  // A private key at rest: wrapped under a key that cannot be extracted,
  // which IndexedDB stores as it is.
  if (typeof indexedDB !== "undefined") {
    const wrapping = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["wrapKey", "unwrapKey"]);
    const pair = await subtle.generateKey("ML-DSA-65", true, ["sign", "verify"]);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const wrapped = await subtle.wrapKey("pkcs8", pair.privateKey, wrapping, { name: "AES-GCM", iv });
    const database = await new Promise((resolve, reject) => {
      const open = indexedDB.open(`moduletto-${mode}`, 1);
      open.onupgradeneeded = () => open.result.createObjectStore("keys");
      open.onsuccess = () => resolve(open.result);
      open.onerror = () => reject(open.error);
    });
    await idb(database.transaction("keys", "readwrite").objectStore("keys").put({ wrapping, wrapped, iv }, "ml-dsa"));
    const stored = await idb(database.transaction("keys").objectStore("keys").get("ml-dsa"));
    database.close();
    const restored = await subtle.unwrapKey("pkcs8", stored.wrapped, stored.wrapping, { name: "AES-GCM", iv: stored.iv }, "ML-DSA-65", false, ["sign"]);
    check(restored.extractable === false, "restored as not extractable");
    const signature = await subtle.sign("ML-DSA-65", restored, utf8("at rest"));
    check((await subtle.verify("ML-DSA-65", pair.publicKey, signature, utf8("at rest"))) === true, "the restored key signs");
    step("indexeddb");
  }

  moduletto.uninstall();
  check(globalThis.crypto === platform, "uninstalled");
  step("uninstall");

  if (!inWorker) {
    const worker = new Worker("/test/browser/page.js?mode=worker", { type: "module" });
    out.worker = await new Promise((resolve, reject) => {
      worker.onmessage = (e) => resolve(e.data);
      worker.onerror = (e) => reject(new Error(`worker: ${e.message}`));
    });
    check(out.worker.error === undefined, `worker: ${out.worker.error}`);
    step("worker");
  }
  return out;
}

const result = await run().catch((e) => ({ mode, error: String(e?.stack ?? e) }));
if (inWorker) {
  self.postMessage(result);
} else {
  await fetch("/result", { method: "POST", body: JSON.stringify(result) });
}
