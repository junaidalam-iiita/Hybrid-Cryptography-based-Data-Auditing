# Installation

## Requirements

- A C++17 compiler (GCC ≥ 9 or Clang ≥ 10)
- CMake ≥ 3.16
- Crypto++ ≥ 8.6 (tested with 8.9)
- pkg-config (recommended)
- Python 3 with matplotlib (only for plotting results)

## Ubuntu / Debian / Raspberry Pi OS

```bash
sudo apt-get update
sudo apt-get install -y build-essential cmake pkg-config libcrypto++-dev python3 python3-matplotlib
```

or simply run `scripts/install_deps.sh`.

## Fedora

```bash
sudo dnf install -y gcc-c++ cmake pkgconf-pkg-config cryptopp-devel python3 python3-matplotlib
```

## macOS (Homebrew)

```bash
brew install cmake pkg-config cryptopp python
python3 -m pip install --user matplotlib
```

TCP mode uses POSIX sockets, so Windows needs WSL.

## Crypto++ from source

Use this when no package is available, or to pin an exact version:

```bash
git clone --branch CRYPTOPP_8_9_0 --depth 1 https://github.com/weidai11/cryptopp.git
cd cryptopp && make -j"$(nproc)" && sudo make install PREFIX=/usr/local
```

CMake will then find it through `find_library`. If it is installed elsewhere, pass `-DCMAKE_PREFIX_PATH=<prefix>`.

## Build

```bash
scripts/build.sh            # or:
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release && cmake --build build -j
```

Options: `-DFOGAUDIT_BUILD_TESTS=OFF`, `-DFOGAUDIT_BUILD_BENCH=OFF`.
