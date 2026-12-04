#!/bin/bash
# Builds the crate's `wasm` feature for the browser into pkg/ at the
# repository root, which examples/wasm_demo/pkg links to.
#
#   ./build.sh           release profile (opt-level 3), as the TypeScript package builds it
#   ./build.sh --small   opt-level "z": a smaller module, slower cryptography
#
# Uses the wasm-bindgen CLI if it matches the wasm-bindgen version in
# Cargo.lock (the pairing CI uses), and wasm-pack otherwise.
set -euo pipefail

cd "$(dirname "$0")/../.."

small=0
for arg in "$@"; do
    case "$arg" in
        --small) small=1 ;;
        *) echo "usage: $0 [--small]" >&2; exit 2 ;;
    esac
done

if ! rustup target list --installed 2>/dev/null | grep -qx wasm32-unknown-unknown; then
    echo "The wasm32-unknown-unknown target is missing. Install it with:" >&2
    echo "  rustup target add wasm32-unknown-unknown" >&2
    exit 1
fi

if [ "$small" = 1 ]; then
    export RUSTFLAGS="${RUSTFLAGS:-} -C opt-level=z"
fi

locked=$(awk '/^name = "wasm-bindgen"$/ { getline; gsub(/version = |"/, ""); print }' Cargo.lock)
installed=$(wasm-bindgen --version 2>/dev/null | awk '{ print $2 }' || true)

if [ -n "$installed" ] && [ "$installed" = "$locked" ]; then
    echo "Building with cargo and wasm-bindgen $installed"
    cargo build --release --lib --features wasm --target wasm32-unknown-unknown
    rm -rf pkg
    wasm-bindgen --target web --out-dir pkg target/wasm32-unknown-unknown/release/moduletto.wasm
    # Marks moduletto.js as an ES module for Node.js (bench.mjs); wasm-pack
    # writes a package.json of its own.
    echo '{ "type": "module" }' > pkg/package.json
elif command -v wasm-pack >/dev/null; then
    echo "Building with wasm-pack"
    wasm-pack build --target web --features wasm
else
    echo "No usable build tool. Install one of:" >&2
    echo "  cargo install wasm-bindgen-cli --version $locked --locked" >&2
    echo "  cargo install wasm-pack" >&2
    [ -n "$installed" ] && echo "(wasm-bindgen $installed is installed, but Cargo.lock has $locked.)" >&2
    exit 1
fi

# Git tracks examples/wasm_demo/pkg as a link to ../../pkg. Restore it if a
# checkout without symlink support left something else there.
demo=examples/wasm_demo
if [ ! -e "$demo/pkg/moduletto.js" ]; then
    rm -rf "$demo/pkg"
    ln -s ../../pkg "$demo/pkg"
fi

bytes=$(wc -c < pkg/moduletto_bg.wasm)
echo
echo "pkg/moduletto_bg.wasm: $((bytes / 1024)) KiB, $(gzip -c pkg/moduletto_bg.wasm | wc -c | awk '{ print int($1 / 1024) }') KiB gzipped"
echo "Serve the demo with: $demo/serve.sh"
echo "Benchmark on Node.js:  node $demo/bench.mjs"
