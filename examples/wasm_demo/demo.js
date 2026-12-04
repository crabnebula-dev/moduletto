// The page logic of the Moduletto WebAssembly demo.
//
// The ML-KEM, ML-DSA and SLH-DSA exports (src/wasm/pq.rs) run in worker.js.
// The arithmetic exports of src/wasm.rs are quick, and two of them read
// window.performance, so those run in an instance on the main thread.

import init, * as moduletto from "./pkg/moduletto.js";

// The parameter sets, with the numeric ids of `moduletto::bindings::Set`.
// Sizes are not repeated here: they come from the module's `sizes(id)`.
const SETS = [
  { id: 0, name: "ML-KEM-512", kind: "kem", standard: "FIPS 203", category: 1 },
  { id: 1, name: "ML-KEM-768", kind: "kem", standard: "FIPS 203", category: 3 },
  { id: 2, name: "ML-KEM-1024", kind: "kem", standard: "FIPS 203", category: 5 },
  { id: 3, name: "ML-DSA-65", kind: "sig", standard: "FIPS 204", category: 3 },
  { id: 4, name: "ML-DSA-87", kind: "sig", standard: "FIPS 204", category: 5 },
  { id: 5, name: "SLH-DSA-SHAKE-256s", kind: "sig", standard: "FIPS 205", category: 5 },
  { id: 6, name: "SLH-DSA-SHAKE-256f", kind: "sig", standard: "FIPS 205", category: 5 },
];
const Q = 3329;
const N = 256;

const $ = (id) => document.getElementById(id);
const utf8 = (s) => new TextEncoder().encode(s);

function hex(bytes, max = 24) {
  const shown = Array.from(bytes.subarray(0, max), (b) => b.toString(16).padStart(2, "0")).join("");
  return bytes.length > max ? `${shown}… (${bytes.length} bytes)` : `${shown} (${bytes.length} bytes)`;
}

function fmtMs(ms) {
  if (ms >= 1000) return `${(ms / 1000).toFixed(2)} s`;
  if (ms >= 1) return `${ms.toFixed(2)} ms`;
  return `${(ms * 1000).toFixed(0)} µs`;
}

function equal(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/// Best effort: JavaScript does not promise that this reaches every copy.
function wipe(...arrays) {
  for (const a of arrays) a?.fill(0);
}

async function sha256Hex(bytes) {
  const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
  return Array.from(digest, (b) => b.toString(16).padStart(2, "0")).join("");
}

function concat(...parts) {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

// ── The worker ──────────────────────────────────────────────────────────────

const worker = new Worker(new URL("./worker.js", import.meta.url), { type: "module" });
const pending = new Map();
let nextId = 1;

const workerReady = new Promise((resolve, reject) => {
  worker.addEventListener("message", ({ data }) => {
    if ("ready" in data) {
      data.ready ? resolve() : reject(new Error(data.error));
      return;
    }
    const call = pending.get(data.id);
    pending.delete(data.id);
    data.ok ? call.resolve(data) : call.reject(new Error(data.error));
  });
  worker.addEventListener("error", (e) => reject(new Error(e.message || "the worker failed to load")));
});

/// Calls an export in the worker `reps` times. Resolves to { value, ms }:
/// the last result and the mean time of one call.
function pq(fn, args, reps = 1) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    worker.postMessage({ id, fn, args, reps });
  });
}

/// Disables the buttons of a section while one of its operations runs, and
/// reports a failure in the section's output.
function action(button, out, run) {
  button.addEventListener("click", async () => {
    const section = button.closest("section");
    const buttons = [...section.querySelectorAll("button")];
    const before = buttons.map((b) => b.disabled);
    buttons.forEach((b) => (b.disabled = true));
    let enable = {};
    try {
      enable = (await run()) ?? {};
    } catch (e) {
      out.textContent += `\nError: ${e.message}\n`;
    } finally {
      buttons.forEach((b, i) => (b.disabled = b.id in enable ? !enable[b.id] : before[i]));
    }
  });
}

// ── Parameter sets ──────────────────────────────────────────────────────────

function fillSets() {
  for (const set of SETS) {
    const [pk, sk, ctOrSig, ss, seed] = moduletto.sizes(set.id);
    Object.assign(set, { pk, sk, ctOrSig, ss, seed });
    const row = $("sets-body").insertRow();
    for (const cell of [set.name, set.standard, set.category, pk, sk, ctOrSig, ss || "n/a", seed]) {
      row.insertCell().textContent = cell;
    }
    const option = new Option(set.name, set.id);
    $(set.kind === "kem" ? "kem-set" : "sig-set").add(option);
  }
  $("kem-set").value = 1;
  $("sig-set").value = 3;
}

// ── ML-KEM ──────────────────────────────────────────────────────────────────

const kem = {};

function kemReset() {
  wipe(kem.dk, kem.ssSender, kem.ssReceiver);
  for (const k of Object.keys(kem)) delete kem[k];
  $("kem-out").textContent = "";
  for (const id of ["kem-encaps", "kem-decaps", "kem-tamper"]) $(id).disabled = true;
}

function setupKem() {
  const out = $("kem-out");
  $("kem-set").addEventListener("change", kemReset);

  action($("kem-keygen"), out, async () => {
    kemReset();
    const set = SETS[Number($("kem-set").value)];
    const { value, ms } = await pq("kemKeygen", [set.id]);
    kem.set = set;
    kem.ek = value.slice(0, set.pk);
    kem.dk = value.slice(set.pk);
    wipe(value);
    // The FIPS 203 section 7.2 and 7.3 checks; they throw on a bad key.
    await pq("kemCheckEncapsulationKey", [set.id, kem.ek]);
    await pq("kemCheckDecapsulationKey", [set.id, kem.dk]);
    out.textContent =
      `${set.name} key pair in ${fmtMs(ms)}\n` +
      `  encapsulation key  ${hex(kem.ek)}\n` +
      `  decapsulation key  secret, ${kem.dk.length} bytes\n` +
      `  both keys pass the FIPS 203 input checks\n`;
    return { "kem-encaps": true, "kem-decaps": false, "kem-tamper": false };
  });

  action($("kem-encaps"), out, async () => {
    const { set } = kem;
    const { value, ms } = await pq("kemEncaps", [set.id, kem.ek]);
    wipe(kem.ssSender);
    kem.ct = value.slice(0, set.ctOrSig);
    kem.ssSender = value.slice(set.ctOrSig);
    kem.tampered = false;
    wipe(value);
    out.textContent +=
      `\nSender: encapsulated in ${fmtMs(ms)}\n` +
      `  ciphertext         ${hex(kem.ct)}\n` +
      `  shared secret      ${hex(kem.ssSender, 32)}\n`;
    return { "kem-decaps": true, "kem-tamper": true };
  });

  action($("kem-decaps"), out, async () => {
    const { set } = kem;
    const { value, ms } = await pq("kemDecaps", [set.id, kem.dk, kem.ct]);
    wipe(kem.ssReceiver);
    kem.ssReceiver = value;
    const same = equal(kem.ssSender, kem.ssReceiver);
    const verdict = kem.tampered
      ? same
        ? "UNEXPECTED: the tampered ciphertext gave the sender's secret"
        : "differs from the sender's secret, as it must: implicit rejection"
      : same
        ? "matches the sender's secret"
        : "UNEXPECTED: does not match the sender's secret";
    out.textContent +=
      `\nReceiver: decapsulated in ${fmtMs(ms)}\n` +
      `  shared secret      ${hex(kem.ssReceiver, 32)}\n` +
      `  ${verdict}\n`;
  });

  action($("kem-tamper"), out, async () => {
    const bit = crypto.getRandomValues(new Uint32Array(1))[0] % (kem.ct.length * 8);
    kem.ct[bit >> 3] ^= 1 << (bit & 7);
    kem.tampered = true;
    out.textContent += `\nFlipped bit ${bit & 7} of ciphertext byte ${bit >> 3}. Decapsulate again.\n`;
  });
}

// ── Signatures ──────────────────────────────────────────────────────────────

const sig = {};

function sigReset() {
  wipe(sig.sk);
  for (const k of Object.keys(sig)) delete sig[k];
  $("sig-out").textContent = "";
  for (const id of ["sig-sign", "sig-verify", "sig-tamper"]) $(id).disabled = true;
}

function setupSig() {
  const out = $("sig-out");
  $("sig-set").addEventListener("change", sigReset);

  action($("sig-keygen"), out, async () => {
    sigReset();
    const set = SETS[Number($("sig-set").value)];
    out.textContent = `Generating a ${set.name} key pair…\n`;
    const { value, ms } = await pq("sigKeygen", [set.id]);
    sig.set = set;
    sig.pk = value.slice(0, set.pk);
    sig.sk = value.slice(set.pk);
    wipe(value);
    out.textContent =
      `${set.name} key pair in ${fmtMs(ms)}\n` +
      `  public key   ${hex(sig.pk)}\n` +
      `  secret key   secret, ${sig.sk.length} bytes\n`;
    return { "sig-sign": true, "sig-verify": false, "sig-tamper": false };
  });

  action($("sig-sign"), out, async () => {
    const { set } = sig;
    const deterministic = $("sig-det").checked;
    out.textContent += `\nSigning…\n`;
    const { value, ms } = await pq("sigSign", [
      set.id,
      sig.sk,
      utf8($("sig-msg").value),
      utf8($("sig-ctx").value),
      deterministic,
    ]);
    sig.signature = value;
    out.textContent +=
      `Signed (${deterministic ? "deterministic" : "hedged"}) in ${fmtMs(ms)}\n` +
      `  signature    ${hex(sig.signature)}\n`;
    return { "sig-verify": true, "sig-tamper": true };
  });

  action($("sig-verify"), out, async () => {
    const { value, ms } = await pq("sigVerify", [
      sig.set.id,
      sig.pk,
      utf8($("sig-msg").value),
      utf8($("sig-ctx").value),
      sig.signature,
    ]);
    out.textContent +=
      `\nVerified in ${fmtMs(ms)}: ` +
      (value
        ? "VALID for the message and context as they are now\n"
        : "REJECTED for the message and context as they are now\n");
  });

  action($("sig-tamper"), out, async () => {
    const bit = crypto.getRandomValues(new Uint32Array(1))[0] % (sig.signature.length * 8);
    sig.signature[bit >> 3] ^= 1 << (bit & 7);
    out.textContent += `\nFlipped bit ${bit & 7} of signature byte ${bit >> 3}. Verify again.\n`;
  });
}

// ── KEM/DEM: ML-KEM-768 with AES-256-GCM ────────────────────────────────────

function setupSeal() {
  const out = $("seal-out");
  action($("seal-run"), out, async () => {
    const set = SETS[1];
    const plaintext = utf8($("seal-msg").value);
    const aes = (raw) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, ["encrypt", "decrypt"]);

    // Recipient: a key pair. The encapsulation key goes to the sender.
    const pair = (await pq("kemKeygen", [set.id])).value;
    const ek = pair.slice(0, set.pk);
    const dk = pair.slice(set.pk);
    wipe(pair);

    // Sender: encapsulate, then encrypt under the shared secret. The key is
    // used for this one message, so any nonce would be unique; a random one
    // keeps the code right if that ever changes.
    const encapsulated = (await pq("kemEncaps", [set.id, ek])).value;
    const kemCt = encapsulated.slice(0, set.ctOrSig);
    const senderSecret = encapsulated.slice(set.ctOrSig);
    wipe(encapsulated);
    const nonce = crypto.getRandomValues(new Uint8Array(12));
    const senderKey = await aes(senderSecret);
    wipe(senderSecret);
    const aesCt = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce }, senderKey, plaintext));

    // Recipient: decapsulate, then decrypt.
    const decrypt = async (ciphertext) => {
      const secret = (await pq("kemDecaps", [set.id, dk, ciphertext])).value;
      const key = await aes(secret);
      wipe(secret);
      return new Uint8Array(await crypto.subtle.decrypt({ name: "AES-GCM", iv: nonce }, key, aesCt));
    };
    const opened = await decrypt(kemCt);

    // A tampered ML-KEM ciphertext decapsulates to an unrelated secret, so
    // the GCM tag does not verify and nothing is released.
    const tampered = kemCt.slice();
    tampered[0] ^= 1;
    const rejected = await decrypt(tampered).then(
      () => false,
      (e) => e.name === "OperationError",
    );
    wipe(dk);

    out.textContent =
      `Sent over the wire (${kemCt.length + nonce.length + aesCt.length} bytes for ${plaintext.length} of plaintext):\n` +
      `  ML-KEM-768 ciphertext  ${hex(kemCt)}\n` +
      `  AES-GCM nonce          ${hex(nonce)}\n` +
      `  AES-GCM ciphertext     ${hex(aesCt)}\n\n` +
      `Recipient decrypted:\n  ${new TextDecoder().decode(opened)}\n\n` +
      (equal(opened, plaintext) ? "Round trip correct.\n" : "UNEXPECTED: the plaintext differs.\n") +
      (rejected
        ? "With one bit of the ML-KEM ciphertext flipped, AES-GCM refuses to decrypt.\n"
        : "UNEXPECTED: a tampered ML-KEM ciphertext still decrypted.\n");
  });
}

// ── Known answers ───────────────────────────────────────────────────────────

function setupKat() {
  const body = $("kat-body");
  $("kat-run").addEventListener("click", async () => {
    $("kat-run").disabled = true;
    body.replaceChildren();
    try {
      const kat = await (await fetch("./kat.json")).json();
      const message = utf8(kat.message);
      const context = utf8(kat.context);
      for (const set of SETS) {
        const row = body.insertRow();
        row.insertCell().textContent = set.name;
        const digestCell = row.insertCell();
        digestCell.className = "mono";
        digestCell.textContent = "running…";
        const resultCell = row.insertCell();
        const timeCell = row.insertCell();

        const seed = Uint8Array.from({ length: set.seed }, (_, i) => i);
        const start = performance.now();
        let material;
        if (set.kind === "kem") {
          material = (await pq("kemKeygenFromSeed", [set.id, seed])).value;
        } else {
          const pair = (await pq("sigKeygenFromSeed", [set.id, seed])).value;
          const signature = (await pq("sigSign", [set.id, pair.slice(set.pk), message, context, true])).value;
          material = concat(pair, signature);
        }
        const digest = await sha256Hex(material);
        const pass = digest === kat.sha256[set.name];
        digestCell.textContent = digest;
        resultCell.textContent = pass ? "matches" : "MISMATCH";
        resultCell.className = pass ? "pass" : "fail";
        timeCell.textContent = fmtMs(performance.now() - start);
      }
    } catch (e) {
      const row = body.insertRow();
      const cell = row.insertCell();
      cell.colSpan = 4;
      cell.className = "fail";
      cell.textContent = `Error: ${e.message}`;
    } finally {
      $("kat-run").disabled = false;
    }
  });
}

// ── Arithmetic and NTT ──────────────────────────────────────────────────────

function randomPoly(bound = Q) {
  return Int32Array.from(crypto.getRandomValues(new Uint16Array(N)), (x) => x % bound);
}

/// The product in Z_q[X]/(X^256 + 1), the slow way, in plain JavaScript.
function schoolbook(a, b) {
  const c = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    for (let j = 0; j < N; j++) {
      const k = i + j;
      const t = (a[i] * b[j]) % Q;
      if (k < N) c[k] = (c[k] + t) % Q;
      else c[k - N] = (c[k - N] - t + Q) % Q;
    }
  }
  return c;
}

/// Mean time in ms of one call of `f`, over about `budgetMs`.
function timeCalls(f, budgetMs = 150) {
  let calls = 0;
  const start = performance.now();
  let elapsed = 0;
  do {
    for (let i = 0; i < 200; i++) f();
    calls += 200;
    elapsed = performance.now() - start;
  } while (elapsed < budgetMs);
  return elapsed / calls;
}

function setupArith() {
  $("calc-run").addEventListener("click", () => {
    const out = $("calc-out");
    const a = Number($("calc-a").value);
    const b = Number($("calc-b").value);
    const op = $("calc-op").value;
    const inInt32 = (x) => Number.isInteger(x) && Math.abs(x) < 2 ** 31;
    if (!inInt32(a) || !inInt32(b) || (op === "mod_pow" && b < 0)) {
      out.textContent = "Operands must be 32-bit integers, and an exponent must not be negative.";
      return;
    }
    const unary = op === "mod_neg" || op === "mod_inverse";
    const result = unary ? moduletto[op](a) : moduletto[op](a, b);
    const label = $("calc-op").selectedOptions[0].textContent.replace(/ \(.*/, "");
    const shown = label.replace("a", a).replace("b", b);
    out.textContent =
      op === "mod_inverse" && result === -1
        ? `${a} has no inverse mod ${Q}: it is a multiple of ${Q}.`
        : `${shown} ≡ ${result} (mod ${Q})`;
  });

  $("ntt-run").addEventListener("click", () => {
    const out = $("ntt-out");
    const a = randomPoly();
    const b = randomPoly();
    const transformed = moduletto.poly_ntt(a);
    const back = moduletto.poly_intt(transformed);
    const product = moduletto.poly_mul_ntt(a, b);
    const expected = schoolbook(a, b);
    const sum = moduletto.poly_add(a, b);
    const difference = moduletto.poly_sub(sum, b);
    const first = (p) => Array.from(p.slice(0, 8)).join(", ");
    out.textContent =
      `a (first 8 of ${N})         ${first(a)}\n` +
      `NTT(a)                    ${first(transformed)}\n` +
      `INTT(NTT(a))              ${first(back)}\n` +
      `  round trip: ${equal(back, a) ? "equal to a" : "UNEXPECTED: differs from a"}\n\n` +
      `a · b via NTT             ${first(product)}\n` +
      `a · b schoolbook, in JS   ${first(expected)}\n` +
      `  all ${N} coefficients: ${equal(product, expected) ? "equal" : "UNEXPECTED: differ"}\n\n` +
      `(a + b) − b: ${equal(difference, a) ? "equal to a" : "UNEXPECTED: differs from a"}\n`;
  });

  $("arith-perf").addEventListener("click", () => {
    const out = $("ntt-out");
    const a = randomPoly();
    const b = randomPoly();
    const iterations = 5_000_000;
    const add = moduletto.perf_test_add(iterations);
    const mul = moduletto.perf_test_mul(iterations);
    const perOp = (ms) => `${((ms * 1e6) / iterations).toFixed(2)} ns`;
    out.textContent =
      `Inside WebAssembly, ${iterations.toLocaleString("en")} chained operations:\n` +
      `  constant-time add        ${perOp(add)} each\n` +
      `  constant-time multiply   ${perOp(mul)} each\n\n` +
      `From JavaScript, one call each, including copying 256 coefficients in and out:\n` +
      `  forward NTT              ${fmtMs(timeCalls(() => moduletto.poly_ntt(a)))}\n` +
      `  inverse NTT              ${fmtMs(timeCalls(() => moduletto.poly_intt(a)))}\n` +
      `  multiplication via NTT   ${fmtMs(timeCalls(() => moduletto.poly_mul_ntt(a, b)))}\n` +
      `  addition                 ${fmtMs(timeCalls(() => moduletto.poly_add(a, b)))}\n\n` +
      `Browsers round their timers, so treat the smallest figures as coarse.\n`;
  });
}

// ── Benchmark ───────────────────────────────────────────────────────────────

/// Repetitions that keep each cell of the table to a fraction of a second,
/// except for SLH-DSA, where one signature is already long.
function repsFor(set) {
  if (set.kind === "kem") return { keygen: 200, use: 200, check: 200 };
  if (set.name.startsWith("ML-DSA")) return { keygen: 50, use: 50, check: 100 };
  return { keygen: 1, use: 1, check: 5 };
}

async function warmUp(set, message, context) {
  const n = 20;
  if (set.kind === "kem") {
    const pair = (await pq("kemKeygen", [set.id], n)).value;
    const sent = (await pq("kemEncaps", [set.id, pair.slice(0, set.pk)], n)).value;
    await pq("kemDecaps", [set.id, pair.slice(set.pk), sent.slice(0, set.ctOrSig)], n);
  } else {
    const pair = (await pq("sigKeygen", [set.id], n)).value;
    const signature = (await pq("sigSign", [set.id, pair.slice(set.pk), message, context, false], n)).value;
    await pq("sigVerify", [set.id, pair.slice(0, set.pk), message, context, signature], n);
  }
}

function setupBench() {
  const body = $("bench-body");
  $("bench-run").addEventListener("click", async () => {
    $("bench-run").disabled = true;
    body.replaceChildren();
    const message = utf8("moduletto benchmark message");
    const context = utf8("bench");
    try {
      for (const set of SETS) {
        if (set.name.endsWith("256s") && !$("bench-slow").checked) continue;
        const reps = repsFor(set);
        const row = body.insertRow();
        row.insertCell().textContent = set.name;
        const cells = [row.insertCell(), row.insertCell(), row.insertCell()];
        cells.forEach((c) => (c.textContent = "…"));

        // Let the engine compile the hot paths before the measured calls.
        // Not for SLH-DSA, where one signature is long enough to do that.
        if (reps.keygen > 1) await warmUp(set, message, context);

        if (set.kind === "kem") {
          const pair = await pq("kemKeygen", [set.id], reps.keygen);
          cells[0].textContent = fmtMs(pair.ms);
          const ek = pair.value.slice(0, set.pk);
          const dk = pair.value.slice(set.pk);
          const enc = await pq("kemEncaps", [set.id, ek], reps.use);
          cells[1].textContent = fmtMs(enc.ms);
          const dec = await pq("kemDecaps", [set.id, dk, enc.value.slice(0, set.ctOrSig)], reps.check);
          cells[2].textContent = fmtMs(dec.ms);
          wipe(pair.value, dk, enc.value, dec.value);
        } else {
          const pair = await pq("sigKeygen", [set.id], reps.keygen);
          cells[0].textContent = fmtMs(pair.ms);
          const pk = pair.value.slice(0, set.pk);
          const sk = pair.value.slice(set.pk);
          const signed = await pq("sigSign", [set.id, sk, message, context, false], reps.use);
          cells[1].textContent = fmtMs(signed.ms);
          const verified = await pq("sigVerify", [set.id, pk, message, context, signed.value], reps.check);
          cells[2].textContent = verified.value ? fmtMs(verified.ms) : "REJECTED";
          wipe(pair.value, sk);
        }
      }
    } catch (e) {
      const cell = body.insertRow().insertCell();
      cell.colSpan = 4;
      cell.className = "fail";
      cell.textContent = `Error: ${e.message}`;
    } finally {
      $("bench-run").disabled = false;
    }
  });
}

// ── Start ───────────────────────────────────────────────────────────────────

try {
  await Promise.all([init(), workerReady]);
  fillSets();
  setupKem();
  setupSig();
  setupSeal();
  setupKat();
  setupArith();
  setupBench();
  const backend = (await pq("backend", [])).value;
  $("status").textContent = `moduletto ${moduletto.version()}, backend: ${backend}, ${SETS.length} parameter sets`;
  $("main").hidden = false;
} catch (e) {
  $("status").className = "failed";
  $("status").textContent =
    `The WebAssembly module did not load: ${e.message}\n` +
    `Build it with ./build.sh and serve this folder over HTTP with ./serve.sh.\n` +
    `Opening index.html from the file system does not work.`;
  console.error(e);
}
