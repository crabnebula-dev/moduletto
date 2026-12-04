// The page logic of the Moduletto WebAssembly demo.
//
// The ML-KEM, ML-DSA and SLH-DSA exports (src/wasm/pq.rs) run in worker.js.
// The arithmetic exports of src/wasm.rs are quick, and two of them read
// window.performance, so those run in an instance on the main thread.

import init, * as moduletto from "./pkg/moduletto.js";
import { SETS, formatTime } from "./bench.js";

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
    if ("row" in data) {
      call.onRow(data.row);
      return;
    }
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
}

// ── Benchmark ───────────────────────────────────────────────────────────────

/// Runs bench.js in the worker; `onRow` gets each result as it is ready.
function runBenchmark(options, onRow) {
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject, onRow });
    worker.postMessage({ id, bench: options });
  });
}

function setupBench() {
  const body = $("bench-body");
  const summary = $("bench-summary");
  let report = null;

  $("bench-run").addEventListener("click", async () => {
    const buttons = [$("bench-run"), $("bench-copy")];
    buttons.forEach((b) => (b.disabled = true));
    body.replaceChildren();
    const options = { slow: $("bench-slow").checked, quick: $("bench-quick").checked };
    const rows = [];
    let group;
    summary.textContent = "Running…";
    const began = performance.now();
    try {
      await runBenchmark(options, (row) => {
        rows.push(row);
        if (row.group !== group) {
          group = row.group;
          const heading = body.insertRow().insertCell();
          heading.colSpan = 5;
          heading.className = "group";
          heading.textContent = group;
        }
        const tr = body.insertRow();
        const perSecond =
          row.perSecond >= 100 ? Math.round(row.perSecond).toLocaleString("en") : row.perSecond.toFixed(2);
        for (const cell of [row.set, row.operation, formatTime(row.ns), formatTime(row.fastestNs), perSecond]) {
          tr.insertCell().textContent = cell;
        }
        summary.textContent = `Running… ${rows.length} operations so far, now past ${row.set || row.group}.`;
      });
      report = {
        moduletto: moduletto.version(),
        backend: "wasm",
        runtime: navigator.userAgent,
        logicalCores: navigator.hardwareConcurrency ?? null,
        crossOriginIsolated: globalThis.crossOriginIsolated ?? false,
        options,
        rows,
      };
      summary.textContent =
        `${rows.length} operations in ${((performance.now() - began) / 1000).toFixed(1)} s; every self-check passed.` +
        (options.quick ? " Quick mode: one short sample each, so these are not measurements." : "");
    } catch (e) {
      summary.textContent = `Error: ${e.message}`;
    } finally {
      $("bench-run").disabled = false;
      $("bench-copy").disabled = report === null;
    }
  });

  $("bench-copy").addEventListener("click", async () => {
    await navigator.clipboard.writeText(JSON.stringify(report, null, 2));
    summary.textContent = "Results copied to the clipboard as JSON.";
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
