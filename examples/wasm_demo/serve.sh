#!/bin/bash
# Serves the demo at http://localhost:8080 (or the port given as $1).
# The page loads ES modules, a module worker and WebAssembly, none of which
# work from file:// URLs.
set -euo pipefail

cd "$(dirname "$0")"
port="${1:-8080}"

# pkg/ is a build product and is not in git.
if [ ! -f pkg/moduletto.js ]; then
    echo "pkg/moduletto.js is missing: the WebAssembly package has not been built." >&2
    echo "Build it first with ./build.sh" >&2
    exit 1
fi

echo "Moduletto WebAssembly demo: http://localhost:$port (Ctrl+C stops it)"
if command -v python3 >/dev/null; then
    exec python3 -m http.server "$port" --bind 127.0.0.1
elif command -v npx >/dev/null; then
    exec npx http-server -a 127.0.0.1 -p "$port"
else
    echo "Neither python3 nor npx was found to serve the files." >&2
    exit 1
fi
