# Tests and validation

```bash
scripts/run_tests.sh          # Release build; writes results/validation_report.txt
scripts/run_tests.sh --asan   # AddressSanitizer + UndefinedBehaviorSanitizer build
ctest --test-dir build -L unit            # by label: unit | integration | known_issue
```

| Test | Label | What it checks |
|---|---|---|
| `test_group` | unit | Group order and generator, group laws ((a+b)·g = a·g + b·g, a·(b·g) = (ab)·g, p·g = O), fixed-base vs variable-base agreement, point/scalar encoding round trips, rejection of malformed, off-curve and unreduced inputs |
| `test_prf` | unit | Π against the SHA-256("abc") vector. Φ and Ψ against known answers computed independently with Python `hmac`. Challenge sets have distinct in-range indices, non-zero coefficients < p, determinism and argument validation. Chi-square uniformity of Φ (20,000 seeds) |
| `test_encoding` | unit | File ↔ sector layout round trips across edge lengths, sector values < 2^248 < p, constructor validation |
| `test_tags` | unit | *h_j = α^j·g*, Eq. (1) against an independent modular-exponentiation evaluation, *P_DO = α·g*, the linearity identity Σ v_i σ_i = Σ α^j μ_j used in the correctness proof, Proposition 1 |
| `test_messages` | unit | Exact sizes and round trips of every message, rejection of truncated, trailing, wrong-magic, wrong-type, zero-C and unreduced inputs |
| `test_protocol` | integration | Correctness for several (n, s, C). Corruption of a challenged block is rejected. Corruption outside the challenge is (correctly) not seen. Altered, replayed and foreign proofs are rejected. Audit Verification accepts honest intervals and rejects altered or substituted proofs and lying verdicts. The in-process simulation produces correct byte counts. All-zero data (identity proof) is handled |
| `test_detection` | integration | Empirical rejection rate of the real protocol (600 audits) against the exact hypergeometric detection probability, within 5 standard deviations |
| `test_known_issues` | known_issue | Reproduces attacks A1, A2 and A3 from `docs/KNOWN_ISSUES.md`. **Passes when the attack succeeds** |
| `cli_end_to_end` | integration | All CLI commands in file mode, secret-file permissions, REJECT exit code on a corrupted file, and TCP mode with an Auditee server on an ephemeral port followed by CSP Audit Verification of the TCP report |

## Independent test vectors

The Φ and Ψ vectors in `test_prf.cpp` were generated with:

```python
import hashlib, hmac
key = bytes(range(16))
m = b"PHI0" + (1).to_bytes(8, "big") + (0).to_bytes(4, "big")
int.from_bytes(hmac.new(key, m, hashlib.sha256).digest()[:8], "big") % 1000   # -> 734
key2 = bytes(range(16, 32))
m = b"PSI0" + (1).to_bytes(8, "big") + (0).to_bytes(4, "big")
hex(int.from_bytes(hmac.new(key2, m, hashlib.sha256).digest(), "big"))         # -> 0x5ad788b8...
```
