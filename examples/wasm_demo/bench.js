// The benchmark of the WebAssembly build: every export of src/wasm.rs and
// src/wasm/pq.rs, for every parameter set.
//
// It has no dependency on a browser or on Node.js. The page runs it in its
// worker (worker.js); bench.mjs runs it from the command line.
//
// Each case is checked before it is timed: shared secrets agree, signatures
// verify, tampered inputs are rejected, the arithmetic gives the expected
// value. A wrong result throws, so a run that completes has also exercised
// the exports for correctness.

/// The parameter sets, with the numeric ids of `moduletto::bindings::Set`.
export const SETS = [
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

/// A time in nanoseconds, in the unit that suits it.
export function formatTime(ns) {
  if (ns >= 1e9) return `${(ns / 1e9).toFixed(2)} s`;
  if (ns >= 1e6) return `${(ns / 1e6).toFixed(2)} ms`;
  if (ns >= 1e3) return `${(ns / 1e3).toFixed(1)} µs`;
  return `${ns.toFixed(1)} ns`;
}

function check(condition, what) {
  if (!condition) throw new Error(`benchmark self-check failed: ${what}`);
}

function equal(a, b) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}

/// Bytes that differ from run to run without calling the system's random
/// source: the benchmark must not need more than `performance.now`.
function filler(length, salt) {
  return Uint8Array.from({ length }, (_, i) => (i * 131 + salt * 17 + 7) & 0xff);
}

/// The schoolbook product in Z_q[X]/(X^256 + 1).
function schoolbook(a, b) {
  const c = new Int32Array(N);
  for (let i = 0; i < N; i++) {
    for (let j = 0; j < N; j++) {
      const t = (a[i] * b[j]) % Q;
      const k = i + j;
      if (k < N) c[k] = (c[k] + t) % Q;
      else c[k - N] = (c[k - N] - t + Q) % Q;
    }
  }
  return c;
}

/// Times `run`. A batch of calls is sized to last `minBatchMs`, so that the
/// rounding browsers apply to their timers stays small against it; batches
/// are repeated until `budgetMs` or `maxSamples`. An operation longer than
/// one batch is timed call by call, the first call included.
function measure(run, { budgetMs, minBatchMs, maxSamples }) {
  const now = () => performance.now();
  const samples = [];
  let batch = 1;

  let start = now();
  run();
  const first = now() - start;
  if (first >= minBatchMs) {
    samples.push(first);
  } else {
    // Warm up and find the batch size together.
    for (;;) {
      start = now();
      for (let i = 0; i < batch; i++) run();
      const elapsed = now() - start;
      if (elapsed >= minBatchMs || batch >= 1 << 24) break;
      const factor = elapsed > 0 ? Math.min(8, (minBatchMs / elapsed) * 1.2) : 8;
      batch = Math.ceil(batch * Math.max(2, factor));
    }
  }

  const began = now();
  while (samples.length < maxSamples && (samples.length === 0 || now() - began < budgetMs)) {
    start = now();
    for (let i = 0; i < batch; i++) run();
    samples.push((now() - start) / batch);
  }

  samples.sort((x, y) => x - y);
  const median = samples[samples.length >> 1];
  return {
    ns: median * 1e6,
    fastestNs: samples[0] * 1e6,
    perSecond: 1000 / median,
    calls: batch * samples.length,
  };
}

function kemCases(m, set) {
  const [ekLen, dkLen, ctLen, ssLen, seedLen] = m.sizes(set.id);
  const seed = filler(seedLen, set.id);
  const pair = m.kemKeygenFromSeed(set.id, seed);
  check(pair.length === ekLen + dkLen, `${set.name} key pair length`);
  check(equal(pair, m.kemKeygenFromSeed(set.id, seed)), `${set.name} seeded keygen is deterministic`);
  const ek = pair.slice(0, ekLen);
  const dk = pair.slice(ekLen);
  const sent = m.kemEncaps(set.id, ek);
  const ct = sent.slice(0, ctLen);
  const secret = sent.slice(ctLen);
  check(secret.length === ssLen, `${set.name} shared secret length`);
  check(equal(m.kemDecaps(set.id, dk, ct), secret), `${set.name} decapsulation agrees`);
  const tampered = ct.slice();
  tampered[ctLen >> 1] ^= 0x10;
  check(!equal(m.kemDecaps(set.id, dk, tampered), secret), `${set.name} implicit rejection`);
  m.kemCheckEncapsulationKey(set.id, ek);
  m.kemCheckDecapsulationKey(set.id, dk);

  return [
    ["key generation", () => m.kemKeygen(set.id)],
    ["key generation from a seed", () => m.kemKeygenFromSeed(set.id, seed)],
    ["encapsulation", () => m.kemEncaps(set.id, ek)],
    ["decapsulation", () => m.kemDecaps(set.id, dk, ct)],
    ["decapsulation, tampered ciphertext", () => m.kemDecaps(set.id, dk, tampered)],
    ["encapsulation key check", () => m.kemCheckEncapsulationKey(set.id, ek)],
    ["decapsulation key check", () => m.kemCheckDecapsulationKey(set.id, dk)],
  ];
}

function sigCases(m, set) {
  const [pkLen, skLen, sigLen, , seedLen] = m.sizes(set.id);
  const seed = filler(seedLen, set.id);
  const message = filler(64, 1);
  const longMessage = filler(64 * 1024, 2);
  const context = filler(16, 3);
  const pair = m.sigKeygenFromSeed(set.id, seed);
  check(pair.length === pkLen + skLen, `${set.name} key pair length`);
  const pk = pair.slice(0, pkLen);
  const sk = pair.slice(pkLen);
  const signature = m.sigSign(set.id, sk, message, context, true);
  check(signature.length === sigLen, `${set.name} signature length`);
  check(equal(signature, m.sigSign(set.id, sk, message, context, true)), `${set.name} deterministic signing`);
  check(m.sigVerify(set.id, pk, message, context, signature), `${set.name} signature verifies`);
  check(!m.sigVerify(set.id, pk, longMessage, context, signature), `${set.name} rejects another message`);
  const altered = signature.slice();
  altered[sigLen >> 1] ^= 0x10;
  check(!m.sigVerify(set.id, pk, message, context, altered), `${set.name} rejects an altered signature`);
  const longSignature = m.sigSign(set.id, sk, longMessage, context, true);
  check(m.sigVerify(set.id, pk, longMessage, context, longSignature), `${set.name} 64 KiB message verifies`);

  return [
    ["key generation", () => m.sigKeygen(set.id)],
    ["key generation from a seed", () => m.sigKeygenFromSeed(set.id, seed)],
    ["signing, hedged", () => m.sigSign(set.id, sk, message, context, false)],
    ["signing, deterministic", () => m.sigSign(set.id, sk, message, context, true)],
    ["signing, deterministic, 64 KiB message", () => m.sigSign(set.id, sk, longMessage, context, true)],
    ["verification", () => m.sigVerify(set.id, pk, message, context, signature)],
    ["verification, 64 KiB message", () => m.sigVerify(set.id, pk, longMessage, context, longSignature)],
    ["verification, altered signature", () => m.sigVerify(set.id, pk, message, context, altered)],
  ];
}

function arithmeticCases(m) {
  const a = Int32Array.from({ length: N }, (_, i) => (i * 17 + 42) % Q);
  const b = Int32Array.from({ length: N }, (_, i) => (i * 23 + 7) % Q);
  check(m.kyber_modulus() === Q && m.kyber_degree() === N, "modulus and degree");
  check(m.mod_add(1234, 5678) === 254, "mod_add");
  check(m.mod_sub(1234, 5678) === 2214, "mod_sub");
  check(m.mod_mul(1234, 5678) === 2436, "mod_mul");
  check(m.mod_neg(1234) === 2095, "mod_neg");
  check(m.mod_mul(1234, m.mod_inverse(1234)) === 1, "mod_inverse");
  check(m.mod_inverse(Q) === -1, "mod_inverse of a multiple of q");
  check(m.mod_pow(3, 100) === 2004, "mod_pow");
  check(m.is_zero(Q) && !m.is_zero(1) && m.is_one(Q + 1) && !m.is_one(2), "is_zero and is_one");
  check(m.poly_zero().every((x) => x === 0), "poly_zero");
  check(equal(m.poly_intt(m.poly_ntt(a)), a), "NTT round trip");
  check(equal(m.poly_mul_ntt(a, b), schoolbook(a, b)), "NTT product against the schoolbook product");
  check(equal(m.poly_sub(m.poly_add(a, b), b), a), "poly_add and poly_sub");
  const transformed = m.poly_ntt(a);

  return [
    ["mod_add", () => m.mod_add(1234, 5678)],
    ["mod_sub", () => m.mod_sub(1234, 5678)],
    ["mod_mul", () => m.mod_mul(1234, 5678)],
    ["mod_neg", () => m.mod_neg(1234)],
    ["mod_inverse (variable-time)", () => m.mod_inverse(1234)],
    ["mod_pow (variable-time)", () => m.mod_pow(3, 100)],
    ["is_zero", () => m.is_zero(1234)],
    ["is_one", () => m.is_one(1234)],
    ["poly_zero", () => m.poly_zero()],
    ["poly_add", () => m.poly_add(a, b)],
    ["poly_sub", () => m.poly_sub(a, b)],
    ["poly_ntt", () => m.poly_ntt(a)],
    ["poly_intt", () => m.poly_intt(transformed)],
    ["poly_mul_ntt", () => m.poly_mul_ntt(a, b)],
  ];
}

/// Runs the benchmark over the loaded module `m` and yields one row per
/// operation: { group, set, operation, ns, fastestNs, perSecond, calls }.
/// `ns` is the median time of one call.
///
/// Options:
///   slow   include SLH-DSA-SHAKE-256s, whose signing takes seconds
///   quick  one short sample per operation: a smoke test, not a measurement
export function* benchmark(m, { slow = false, quick = false } = {}) {
  const timing = quick
    ? { budgetMs: 0, minBatchMs: 1, maxSamples: 1 }
    : { budgetMs: 400, minBatchMs: 10, maxSamples: 25 };

  for (const set of SETS) {
    if (set.name.endsWith("256s") && !slow) continue;
    const group = set.kind === "kem" ? "Key encapsulation" : "Signatures";
    const cases = set.kind === "kem" ? kemCases(m, set) : sigCases(m, set);
    for (const [operation, run] of cases) {
      yield { group, set: set.name, operation, ...measure(run, timing) };
    }
  }

  // Inside WebAssembly: a chain of operations with no call from JavaScript
  // in between. The two exports time themselves and return milliseconds.
  const iterations = quick ? 100_000 : 20_000_000;
  for (const [operation, run] of [
    ["constant-time add, chained", m.perf_test_add],
    ["constant-time multiply, chained", m.perf_test_mul],
  ]) {
    const ns = (run(iterations) * 1e6) / iterations;
    check(ns > 0 || quick, `${operation} reported no elapsed time`);
    yield {
      group: "Arithmetic inside WebAssembly",
      set: "q = 3329",
      operation,
      ns,
      fastestNs: ns,
      perSecond: 1e9 / ns,
      calls: iterations,
    };
  }

  // From JavaScript: one export call each, so the figures include the call
  // into WebAssembly and, for polynomials, copying 256 coefficients in and out.
  for (const [operation, run] of arithmeticCases(m)) {
    yield { group: "Arithmetic, one call from JavaScript", set: "q = 3329", operation, ...measure(run, timing) };
  }

  for (const [operation, run] of [
    ["sizes", () => m.sizes(1)],
    ["version", () => m.version()],
    ["backend", () => m.backend()],
    ["version_info", () => m.version_info()],
  ]) {
    yield { group: "Metadata", set: "", operation, ...measure(run, timing) };
  }
}
