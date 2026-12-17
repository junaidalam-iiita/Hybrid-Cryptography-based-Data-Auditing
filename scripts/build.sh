#!/usr/bin/env bash
# Configure and build in ./build (Release).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cmake -S "$ROOT" -B "$ROOT/build" -DCMAKE_BUILD_TYPE=Release "$@"
cmake --build "$ROOT/build" -j"$(nproc 2>/dev/null || sysctl -n hw.ncpu)"
