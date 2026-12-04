#!/usr/bin/env node
// The WebAssembly benchmark (bench.js) from the command line, on Node.js.
//
//   node bench.mjs [--slow] [--quick] [--json] [--pkg <dir>]
//
//   --slow    include SLH-DSA-SHAKE-256s, whose signing takes seconds
//   --quick   one short sample per operation: a smoke test of every export
//   --json    print the rows as JSON instead of a table
//   --pkg     directory holding moduletto.js and moduletto_bg.wasm of a
//             wasm-bindgen `--target web` build (default: ./pkg, which
//             build.sh writes)
//
// The figures are those of Node's engine (V8) on this machine. They say
// nothing about the native library.

import { readFileSync } from "node:fs";
import { cpus } from "node:os";
import { join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { benchmark, formatTime } from "./bench.js";

const args = process.argv.slice(2);
const flag = (name) => args.includes(name);
const known = new Set(["--slow", "--quick", "--json", "--pkg"]);
const pkgAt = args.indexOf("--pkg");
const unknown = args.filter((a, i) => !known.has(a) && !(pkgAt >= 0 && i === pkgAt + 1));
if (unknown.length || (pkgAt >= 0 && !args[pkgAt + 1])) {
  console.error("usage: node bench.mjs [--slow] [--quick] [--json] [--pkg <dir>]");
  process.exit(2);
}

const here = fileURLToPath(new URL(".", import.meta.url));
const pkg = pkgAt >= 0 ? resolve(args[pkgAt + 1]) : join(here, "pkg");

let moduletto;
try {
  moduletto = await import(pathToFileURL(join(pkg, "moduletto.js")));
  await moduletto.default({ module_or_path: readFileSync(join(pkg, "moduletto_bg.wasm")) });
} catch (e) {
  console.error(`Could not load the WebAssembly package from ${pkg}: ${e.message}`);
  console.error("Build it with examples/wasm_demo/build.sh, or pass --pkg <dir>.");
  process.exit(1);
}

const options = { slow: flag("--slow"), quick: flag("--quick") };
const rows = [];
const table = !flag("--json");

if (table) {
  console.log(`moduletto ${moduletto.version()} (${moduletto.backend()}) on Node.js ${process.version}, ${process.arch}`);
  console.log(`${cpus()[0]?.model ?? "unknown CPU"}`);
  if (options.quick) console.log("Quick mode: one short sample each. These are not measurements.");
}

let group;
for (const row of benchmark(moduletto, options)) {
  rows.push(row);
  if (!table) continue;
  if (row.group !== group) {
    group = row.group;
    console.log(`\n${group}`);
    console.log(`  ${"set".padEnd(19)} ${"operation".padEnd(40)} ${"median".padStart(10)} ${"fastest".padStart(10)} ${"calls/s".padStart(12)}`);
  }
  const perSecond = row.perSecond >= 100 ? Math.round(row.perSecond).toLocaleString("en") : row.perSecond.toFixed(2);
  console.log(
    `  ${row.set.padEnd(19)} ${row.operation.padEnd(40)} ${formatTime(row.ns).padStart(10)} ` +
      `${formatTime(row.fastestNs).padStart(10)} ${perSecond.padStart(12)}`,
  );
}

if (table) {
  console.log(`\n${rows.length} operations, every self-check passed.`);
} else {
  console.log(
    JSON.stringify(
      {
        moduletto: moduletto.version(),
        backend: moduletto.backend(),
        runtime: `Node.js ${process.version}`,
        arch: process.arch,
        cpu: cpus()[0]?.model ?? null,
        options,
        rows,
      },
      null,
      2,
    ),
  );
}
