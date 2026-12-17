# Hybrid Cryptography based Data Auditing

Reproducible C++/Crypto++ implementation of the protocol in

> J. Alam and S. Maity, "A Hybrid Cryptography based Distributed Scheme for Privacy Preserving Data Auditing in Fog-CPSs", manuscript to be submitted for peer review (not yet published).

The repository implements all six protocol phases (Parameter Generation, Tag Generation, Challenge Generation, Proof Generation, Proof Verification and Audit Verification) with real elliptic-curve cryptography. Around them it provides tests, command-line tools for each entity (CSP, Auditor, Auditee) in file mode and TCP mode, and the scripts that regenerate every measurement.

> **Status.** This release implements the protocol **exactly as specified in the manuscript**. While implementing it we found security issues in the design as currently specified: a storage node can pass audits after deleting the data (A1), an Auditor can fabricate a whole audit interval that Audit Verification accepts (A2), and collusion recovers the secret α (A3). Each one is reproduced by an automated test. See [`docs/KNOWN_ISSUES.md`](docs/KNOWN_ISSUES.md) before drawing security conclusions from this code.

## Contents

```
include/fogaudit/   public headers, one per module
  group.hpp         additive EC group (secp256r1), ℤ_p arithmetic, encodings
  encoding.hpp      file → blocks → sectors layout
  prf.hpp           Π (SHA-256), Φ and Ψ (HMAC-SHA256), challenge expansion
  protocol.hpp      Phases 1–6 (Algorithms 1–6, Eqs. 1–9)
  messages.hpp      wire formats; all communication sizes come from here
  simulation.hpp    in-process multi-entity simulation with real messages
  net.hpp           TCP transport (length-prefixed frames)
src/                implementations of the above
apps/               fogaudit command-line tool
bench/              fogaudit_bench, one configuration per process
tests/              unit, integration and known-issue tests, CLI end-to-end test
scripts/            install, build, test, run experiments, plot, record environment
results/            measured results (see below)
docs/               mapping, assumptions, known issues, experiments, deployment, testing
examples/demo.sh    walkthrough of all phases with the CLI
```

## Quick start

```bash
scripts/install_deps.sh        # Ubuntu/Debian/Raspberry Pi OS, Fedora or macOS
scripts/build.sh               # CMake Release build into ./build
scripts/run_tests.sh           # all tests; writes results/validation_report.txt
examples/demo.sh               # every phase end to end with the CLI
```

Detailed instructions, including building Crypto++ from source, are in [`docs/INSTALL.md`](docs/INSTALL.md).

## Using the tools

```bash
build/fogaudit help
build/fogaudit simulate --n 5000 --s 100 --C 460 --rounds 10            # honest run
build/fogaudit simulate --n 5000 --s 100 --C 460 --rounds 10 --corrupt 50   # 1% of blocks corrupted
```

To run the CSP, Auditor and Auditee on different machines (for example a laptop and a Raspberry Pi), follow [`docs/DEPLOYMENT.md`](docs/DEPLOYMENT.md).

## Reproducing the evaluation

```bash
scripts/run_experiments.sh             # Fig. 2 grid + Phase 1/3/6 + primitives, 50 runs per point
scripts/run_experiments.sh --quick     # smoke test
```

The output directory contains one CSV file per panel, `fig2_measured.pdf`, `summary.md` (every value, including communication, peak memory and detection probability) and `environment.txt` (hardware, OS, compiler, Crypto++ version, source hash). [`docs/EXPERIMENTS.md`](docs/EXPERIMENTS.md) explains the grid and how to run it per device on the testbed.

`results/reference-cloud-x86_64/` holds a complete run made on a shared cloud VM while the artifact was being prepared. It shows what the scripts produce and gives a reference point. **It is not a testbed measurement and should not be reported as one.**

### Reference run (cloud VM, 2 vCPU Xeon @ 2.30 GHz, Crypto++ 8.9, 50 runs per point)

Median times at the manuscript's central settings, with the means in brackets:

| Phase (entity) | Setting | Time | Communication |
|---|---|---|---|
| Parameter Generation (CSP) | s = 100 | 35.1 ms (35.6) | 3,309 B of parameters |
| Tag Generation (CSP) | n = 5000, s = 100 (file 15.5 MB) | 294 ms (295) | 15.50 MB file message + 160,042 B tags |
| Challenge Generation (Auditor) | C = 200 | 0.0001 ms | 41 B |
| Proof Generation (Auditee) | n = 5000, s = 100, C = 200 | 50.4 ms (51.5) | 38 B proof |
| Proof Verification (Auditor) | s = 100, C = 200 | 0.66 ms (0.67) | |
| Audit Verification (CSP) | 10 rounds, C = 200 | 5.6 ms (5.6) | 709 B report |
| One scalar multiplication | secp256r1 | 0.36 ms | |

Exact detection probability with 1% of n = 5000 blocks corrupted: 0.871 at C = 200, 0.992 at C = 460. All tables are in [`results/reference-cloud-x86_64/summary.md`](results/reference-cloud-x86_64/summary.md).

## Design choices

| Item | Choice | Reference |
|---|---|---|
| Group | secp256r1, additive notation, 128-bit security | Sec. 4.2; [`docs/KNOWN_ISSUES.md`](docs/KNOWN_ISSUES.md) B1 |
| Sector | 31 bytes (largest whole byte width below *p*) | Sec. 4.1 |
| Π | SHA-256, split into *b₁*, *b₂* (128 bits each) | Phase 1 |
| Φ, Ψ | HMAC-SHA256 in counter mode; indices without replacement; *v_i* ∈ ℤ_p* by rejection sampling | Phases 1, 4 |
| Aggregation in Phase 6 | point sum (Eq. 7) | B2 |
| Communication | measured from the actual encodings | `src/messages.cpp` |

What is real cryptography, what is experimental harness, and which assumptions are made is set out in [`docs/ASSUMPTIONS.md`](docs/ASSUMPTIONS.md). Every equation and algorithm is mapped to its code in [`docs/MAPPING.md`](docs/MAPPING.md).

## Testing

`ctest --test-dir build` runs 9 test programs: unit, integration, statistical detection, known-issue reproductions and a CLI end-to-end test that includes TCP mode. `scripts/run_tests.sh --asan` repeats them under AddressSanitizer and UndefinedBehaviorSanitizer. Details are in [`docs/TESTING.md`](docs/TESTING.md).

## License and citation

MIT License (see [`LICENSE`](LICENSE)). Citation metadata is in [`CITATION.cff`](CITATION.cff). Contribution guidelines are in [`CONTRIBUTING.md`](CONTRIBUTING.md).
