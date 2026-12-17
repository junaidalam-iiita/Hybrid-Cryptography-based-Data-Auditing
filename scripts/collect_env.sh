#!/usr/bin/env bash
# Record the machine and software environment next to a set of results.
set -uo pipefail
echo "date_utc: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
echo "hostname: $(hostname)"
echo "kernel: $(uname -srm)"
if command -v lscpu >/dev/null 2>&1; then
  lscpu | grep -E '^(Architecture|Model name|CPU\(s\)|Thread|Core|Socket|CPU max MHz|CPU MHz|Hypervisor vendor|Virtualization type)' | sed 's/  */ /g'
elif [[ "$(uname)" == "Darwin" ]]; then
  echo "Model name: $(sysctl -n machdep.cpu.brand_string)"; echo "CPU(s): $(sysctl -n hw.ncpu)"
fi
if [[ -r /proc/meminfo ]]; then grep MemTotal /proc/meminfo; fi
if [[ -r /etc/os-release ]]; then . /etc/os-release; echo "os: $PRETTY_NAME"; fi
echo "compiler: $(c++ --version 2>/dev/null | head -1)"
echo "cmake: $(cmake --version 2>/dev/null | head -1)"
echo "crypto++: $(pkg-config --modversion libcrypto++ 2>/dev/null || pkg-config --modversion cryptopp 2>/dev/null || echo unknown)"
echo "git_commit: $(git -C "$(dirname "$0")/.." rev-parse --verify -q HEAD 2>/dev/null || echo n/a)"
echo "git_dirty: $(git -C "$(dirname "$0")/.." status --porcelain 2>/dev/null | grep -q . && echo yes || echo no)"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "source_sha256: $(cd "$ROOT" && find CMakeLists.txt include src apps bench -type f | LC_ALL=C sort | xargs sha256sum | sha256sum | cut -d' ' -f1)"
