#!/usr/bin/env bash
# Install build dependencies. Supports Debian/Ubuntu/Raspberry Pi OS (apt),
# Fedora (dnf) and macOS (Homebrew). Run with sudo rights where needed.
set -euo pipefail

if command -v apt-get >/dev/null 2>&1; then
  sudo apt-get update
  sudo apt-get install -y build-essential cmake pkg-config libcrypto++-dev python3 python3-matplotlib
elif command -v dnf >/dev/null 2>&1; then
  sudo dnf install -y gcc-c++ cmake pkgconf-pkg-config cryptopp-devel python3 python3-matplotlib
elif command -v brew >/dev/null 2>&1; then
  brew install cmake pkg-config cryptopp python
  python3 -m pip install --user matplotlib
else
  echo "Unsupported package manager. Install a C++17 compiler, CMake >= 3.16," >&2
  echo "Crypto++ (>= 8.6) and Python 3 with matplotlib; see docs/INSTALL.md." >&2
  exit 1
fi
echo "Crypto++ version: $(pkg-config --modversion libcrypto++ 2>/dev/null || pkg-config --modversion cryptopp 2>/dev/null || echo unknown)"
