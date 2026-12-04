#!/bin/sh
# Build libmoduletto_ffi and run the C test against the static library.
#   bindings/c/tests/run.sh          (CC defaults to cc)
set -eu
here=$(cd "$(dirname "$0")" && pwd)
root=$(cd "$here/../../.." && pwd)
cargo build --release -p moduletto-ffi --manifest-path "$root/Cargo.toml"
out=${TMPDIR:-/tmp}/moduletto-c-test
case "$(uname -s)" in
    Darwin) libs="" ;;
    *) libs="-lm -ldl -lpthread" ;;
esac
${CC:-cc} -std=c99 -Wall -Wextra -Werror -pedantic -O2 \
    -I"$root/bindings/c/include" "$here/test.c" \
    "$root/target/release/libmoduletto_ffi.a" $libs -o "$out"
"$out"
