// Build the TypeScript package: the native addon, the WebAssembly modules
// (for Node.js and for browsers) and the TypeScript itself.
//
//   node scripts/build.mjs [--no-native] [--no-wasm]
//
// The WebAssembly step needs the wasm32-unknown-unknown target and the
// wasm-bindgen CLI at the version in Cargo.lock (WASM_BINDGEN overrides the
// path of the binary).

import { execFileSync } from "node:child_process";
import { copyFileSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const pkg = join(dirname(fileURLToPath(import.meta.url)), "..");
const root = join(pkg, "..", "..");
const args = new Set(process.argv.slice(2));

function run(cmd, argv) {
  console.log(`$ ${cmd} ${argv.join(" ")}`);
  execFileSync(cmd, argv, { stdio: "inherit", cwd: root });
}

if (!args.has("--no-native")) {
  run("cargo", ["build", "--release", "-p", "moduletto-node"]);
  const lib = {
    darwin: "libmoduletto_node.dylib",
    win32: "moduletto_node.dll",
  }[process.platform] ?? "libmoduletto_node.so";
  mkdirSync(join(pkg, "native"), { recursive: true });
  copyFileSync(join(root, "target", "release", lib), join(pkg, "native", "moduletto.node"));
}

if (!args.has("--no-wasm")) {
  // The crate's own `wasm` feature: the KEM and signature exports (src/wasm/pq.rs).
  run("cargo", ["build", "--release", "--lib", "-p", "moduletto", "--features", "wasm", "--target", "wasm32-unknown-unknown"]);
  const wasm = join(root, "target", "wasm32-unknown-unknown", "release", "moduletto.wasm");
  const bindgen = process.env.WASM_BINDGEN ?? "wasm-bindgen";
  for (const target of ["nodejs", "web"]) {
    const out = join(pkg, "wasm", target === "nodejs" ? "node" : "web");
    rmSync(out, { recursive: true, force: true });
    run(bindgen, ["--target", target, "--out-dir", out, wasm]);
  }
  // The nodejs target is CommonJS, inside a "type": "module" package.
  writeFileSync(join(pkg, "wasm", "node", "package.json"), '{ "type": "commonjs" }\n');
}

run("npx", ["--prefix", pkg, "tsc", "-p", join(pkg, "tsconfig.json")]);
// Compile-time checks of the WebCrypto typings (test/webcrypto.types.ts); nothing is emitted.
run("npx", ["--prefix", pkg, "tsc", "-p", join(pkg, "tsconfig.types.json")]);
