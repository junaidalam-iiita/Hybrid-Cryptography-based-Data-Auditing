# Contributing

This repository (Hybrid Cryptography based Data Auditing) is the research artifact for the manuscript "A Hybrid Cryptography based Distributed Scheme for Privacy Preserving Data Auditing in Fog-CPSs". The manuscript is unpublished and about to be submitted for peer review. The repository's first purpose is to reproduce the manuscript faithfully, so changes are held to that standard.

## Ground rules

- **Faithfulness.** Code in `src/protocol.cpp` must match the manuscript (see `docs/MAPPING.md`). A change to the protocol itself needs a matching change to the manuscript and to `docs/MAPPING.md`. Please open an issue to discuss it first.
- **No simulated cryptography.** Never replace a cryptographic operation with a stub or an estimate.
- **No unmeasured numbers.** Results committed under `results/` must be produced by `scripts/run_experiments.sh` and include their `environment.txt`.
- **Known issues.** If you close one of the gaps in `docs/KNOWN_ISSUES.md`, replace the corresponding demonstration in `tests/test_known_issues.cpp` with a test showing that the attack now fails.

## Workflow

1. Build and test: `scripts/run_tests.sh` and `scripts/run_tests.sh --asan`.
2. Keep the code warning-free under `-Wall -Wextra -Wpedantic`.
3. Add or extend tests for any behaviour you change.
4. Follow the existing style: C++17, `fogaudit` namespace, one header per module in `include/fogaudit/`.

## Reporting security issues

Please report vulnerabilities in the scheme or in the code privately to the corresponding author (see the manuscript) before opening a public issue.
