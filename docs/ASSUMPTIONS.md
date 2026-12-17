# What is real, what is simulated, and what is assumed

## Real cryptographic implementation

Everything on the protocol path is executed with real cryptography. No operation is stubbed, mocked or modelled.

- **Elliptic-curve arithmetic**: Crypto++ `ECP` over secp256r1: point addition, variable-base and fixed-base scalar multiplication, SEC1 compressed encoding with on-curve validation.
- **Scalar arithmetic in ℤ_p**: Crypto++ `Integer` and `ModularArithmetic`.
- **Hash Π**: SHA-256 (Crypto++).
- **PRGs Φ and Ψ**: HMAC-SHA256 (Crypto++).
- **Secret and public randomness**: α and benchmark data come from `CryptoPP::AutoSeededRandomPool` (operating-system RNG).
- **Verification**: every accept/reject decision is the result of the group equations (6) and (9).
- **Messages**: every value exchanged between entities is serialized to its wire format and parsed back. Communication figures are the sizes of those byte strings.

## Experimental harness (simulation)

These parts surround the real code in order to measure it. They do not change what the protocol computes.

- **In-process simulation** (`src/simulation.cpp`, `fogaudit simulate`): CSP, Auditor and Auditee run in one process. They share no objects; each entity decodes its own copy of every message. Network latency is not modelled.
- **Synthetic data**: benchmarks use uniformly random full-width sectors. The cost of every phase depends only on (n, s, C), not on the data values, so random data is representative. The CLI also tags real files (`csp-tag --input`).
- **Deterministic RNG in tests**: unit and integration tests use an AES-CTR keystream with a fixed key, so failures reproduce exactly. Benchmarks and the CLI use the OS RNG.
- **Reference results**: `results/reference-cloud-x86_64/` was measured on a shared cloud virtual machine, not on the manuscript's testbed. To produce testbed numbers, run `scripts/run_experiments.sh` on each device (see `docs/EXPERIMENTS.md`).

## Assumptions (taken from the manuscript, or required where it is silent)

| Assumption | Source |
|---|---|
| The CSP is fully trusted and keeps α secret. | Manuscript, Sec. 3.1.1 |
| α is stored in a local file with mode 0600. No key-management system is provided. | Implementation choice; out of the manuscript's scope |
| Channels: the manuscript does not specify authentication or confidentiality. TCP mode is plain TCP. Tags and data are not encrypted in transit. | Manuscript is silent; no mechanism added beyond the manuscript |
| The Auditor learns *n* from the number of tags. | Implied by Phase 5 |
| Block/sector indices are 0-based in code. | Implementation convention |
| α ≠ 0. | Required for the scheme to be meaningful |
| Side channels: Crypto++ `Integer` arithmetic is not guaranteed constant-time. Timing side channels are out of scope. | Not addressed by the manuscript |
| Single-threaded execution. A `Group` object must not be shared between threads. | Implementation choice; keeps timings comparable |
| The known issues in `docs/KNOWN_ISSUES.md` are present because this release implements the protocol exactly as specified in the manuscript. | Release scope (protocol revision pending) |
