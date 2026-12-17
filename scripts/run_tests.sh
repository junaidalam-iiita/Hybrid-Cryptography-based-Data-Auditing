#!/usr/bin/env bash
# Build (if needed) and run the full test suite, writing a validation report.
#   scripts/run_tests.sh            Release build
#   scripts/run_tests.sh --asan     AddressSanitizer + UBSan build in ./build-asan
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BUILD="$ROOT/build"
EXTRA=()
if [[ "${1:-}" == "--asan" ]]; then
  BUILD="$ROOT/build-asan"
  EXTRA=(-DCMAKE_BUILD_TYPE=Debug -DFOGAUDIT_BUILD_BENCH=OFF
         "-DCMAKE_CXX_FLAGS=-fsanitize=address,undefined -fno-omit-frame-pointer")
  export UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1
else
  EXTRA=(-DCMAKE_BUILD_TYPE=Release)
fi
cmake -S "$ROOT" -B "$BUILD" "${EXTRA[@]}" >/dev/null
cmake --build "$BUILD" -j"$(nproc 2>/dev/null || echo 2)"

REPORT="$ROOT/results/validation_report.txt"
mkdir -p "$ROOT/results"
{
  echo "Hybrid Cryptography based Data Auditing: validation report"
  echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "commit: $(git -C "$ROOT" rev-parse --short HEAD 2>/dev/null || echo n/a)"
  echo "build: $(basename "$BUILD")"
  echo
  (cd "$BUILD" && ctest --output-on-failure -V 2>&1 | grep -E '^\S*[0-9]+: (\[|KNOWN|P\(|n=|chi|cli_)|Test +#|tests passed|tests failed')
} | tee "$REPORT"
(cd "$BUILD" && ctest --output-on-failure >/dev/null)
echo "report written to results/validation_report.txt"
