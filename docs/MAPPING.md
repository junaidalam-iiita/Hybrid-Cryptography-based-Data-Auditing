# Manuscript-to-code mapping

This table links every algorithm, equation and claim in the manuscript to the code that implements or tests it. Indices in the manuscript are 1-based; in the code, block and sector indices are 0-based (`i` in code is block `i+1`, and sector `j` in code carries the weight `alpha^(j+1)`).

## Cryptographic setting (Section 4)

| Manuscript | Code | Notes |
|---|---|---|
| Additive group 𝔾 of prime order *p*, generator *g* (Sec. 4.2) | `Group` in `include/fogaudit/group.hpp`, `src/group.cpp` | secp256r1 (NIST P-256), cofactor 1. *p* is the subgroup order. |
| Point addition, scalar multiplication *t·P* (Sec. 4.2) | `Group::add`, `Group::mul`, `Group::mulBase` | Crypto++ `ECP`. `mulBase` uses Crypto++'s fixed-base precomputation for *g*. |
| Sector *f_ij* ∈ ℤ_p (Sec. 4.1, Phase 2) | `DataFile` in `include/fogaudit/encoding.hpp` | 31-byte sectors, so every sector value is < 2^248 < *p*. |
| AHVT *A_α^i = Σ_j f_ij·α^j* (Sec. 4.1) | `tagBlock` in `src/protocol.cpp` | Same formula as Eq. (1). |
| Propositions 1 and 2 (homomorphism) | `tests/test_tags.cpp` | Checked numerically. |
| EC-CDH and q-S-EC-DH assumptions (Sec. 4.3, 4.4) | not implementable | Hardness assumptions cannot be tested by running code. |

## Protocol (Section 5)

| Manuscript | Code | Notes |
|---|---|---|
| Phase 1, Algorithm 1 | `parameterGeneration` | Security parameter *k* is fixed by the curve (128-bit security). |
| Alg. 1 line 2: α ∈ ℤ_p | `Group::randomNonZeroScalar` | α ≠ 0 (α = 0 makes every tag 0). |
| Alg. 1 line 4: *h_j ← g^{α^j}*; text: *h_j = α^j·g* | `parameterGeneration` | Computed as α^j·g, the additive form. |
| Π: {0,1}* → {0,1}^{2l} | `deriveSeeds` in `src/prf.cpp` | SHA-256; *b₁* = bytes 0–15, *b₂* = bytes 16–31 (*l* = 128). |
| Φ: {0,1}^l × ℤ_{n+1}∖{0} → ℤ_{n+1}∖{0} | `phiDraw`, `expandChallenge` | HMAC-SHA256(*b₁*, k ‖ attempt), unbiased, without replacement. |
| Ψ: {0,1}^l × ℤ_{n+1}∖{0} → ℤ_p* | `psiDraw`, `expandChallenge` | HMAC-SHA256(*b₂*, k ‖ attempt), rejection sampling into (0, *p*). |
| Alg. 1 line 7: publish *params* | `PublicParams`, `encodeParams` | 𝔾, *g*, *p*, Π, Φ, Ψ are fixed by the implementation; *s* and *h_1..h_s* are transmitted. |
| Phase 2, Algorithm 2, **Eq. (1)** *σ_i = Σ_j f_ij·α^j* | `tagGeneration`, `tagBlock` | |
| Alg. 2 line 5: send *F* to Auditee | `encodeDataFile` | |
| Alg. 2 lines 6–7: *P_DO ← α·g*, send (σ, *P_DO*) to Auditor | `AuditorTags`, `encodeTags` | *P_DO* is sent as specified but no verification step uses it. |
| Phase 3, Algorithm 3 | `challengeGeneration` | Entropy *t* = 8-byte timestamp, optionally followed by caller-supplied public randomness (CLI `--entropy`). |
| Alg. 3 line 2: transmit (*b₁*, *b₂*, *C*) | `encodeChallenge` (41 bytes) | |
| Phase 4, Algorithm 4 lines 1–5 | `expandChallenge` | Shared by Auditee, Auditor and CSP. |
| **Eq. (2)** *μ_j = Σ_{(i,v_i)∈I} v_i·f_ij* | `aggregateSectors` | |
| **Eq. (3)** *P = Σ_j μ_j·h_j* | `proofGeneration` | *s* variable-base scalar multiplications. |
| Alg. 4 line 10: transmit *P* | `encodeProof` (38 bytes) | |
| Phase 5, Algorithm 5, **Eq. (4)** *P_a = Σ v_i·σ_i·g* | `expectedProof` | Scalar sum in ℤ_p, then one scalar multiplication. |
| **Eq. (5)** | uses tags from Phase 2 | |
| **Eq. (6)** *P =? P_a* | `proofVerification` | |
| Phase 6, Algorithm 6, **Eq. (7)** *P_T = Σ_t P^t* | `auditVerification` | Sum, not product (the manuscript writes ∏ in Sec. 6.1.2/6.2.4). |
| **Eq. (8)** *P_aT = Σ_t Σ_{i∈I^t} v_i^t·σ_i·g* | `auditVerification` | |
| **Eq. (9)** *P_T =? P_aT* | `auditVerification` | |
| Auditor → CSP report of {*P^t*} | `AuditRound`, `encodeReport` | Each round carries its seeds, *C*, *P^t* and the Auditor's verdict. |

## Security analysis (Section 6)

| Manuscript | Code | Status |
|---|---|---|
| 6.1.1 Correctness of POP | `tests/test_protocol.cpp` §1, `tests/test_tags.cpp` (linearity Σ v_i σ_i = Σ α^j μ_j) | Holds |
| 6.1.2 Correctness of aggregated audit verification | `tests/test_protocol.cpp` §5 | Holds |
| 6.2.1 Type-𝒯₁ (tag forgery) | not testable (reduction argument) | See KNOWN_ISSUES A3 |
| 6.2.2 Type-𝒯₂ (POP forgery without data) | `tests/test_protocol.cpp` §2–4 (corruption detected); `tests/test_known_issues.cpp` A1 | **Fails**: see KNOWN_ISSUES A1 |
| 6.2.3 Type-𝒯₃ (data privacy) | not testable empirically | Argument only |
| 6.2.4 Type-𝒯₄ (auditor misreporting) | `tests/test_protocol.cpp` §5 (tampered/substituted proofs caught); `tests/test_known_issues.cpp` A2 | **Fails** for fabricated reports: see KNOWN_ISSUES A2 |

## Evaluation (Section 7)

| Manuscript | Code |
|---|---|
| 7.1 implementation in C++ with Crypto++ | whole repository; Crypto++ 8.9 (manuscript text: 8.7; ref. [37]: 8.9) |
| 7.1 Bash scripts for timing | `scripts/run_experiments.sh`, `bench/fogaudit_bench.cpp` |
| 7.2 detection: 99% at ≥1% corruption | `detectionProbability` in `src/util.cpp`; `tests/test_detection.cpp` (empirical vs exact) |
| 7.3 primitive operation costs | `fogaudit_bench --phase primitives` |
| 7.4 Fig. 2(a)–(f) | `scripts/run_experiments.sh` → `fig2*_*.csv`, `fig2_measured.pdf` |
