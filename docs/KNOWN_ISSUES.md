# Known issues

This artifact implements the protocol **exactly as specified in the manuscript** (unpublished; to be submitted for peer review). While implementing it we found the security issues below. Each one is demonstrated by a test in `tests/test_known_issues.cpp` (label `known_issue`). Those tests **pass when the attack succeeds**; they document gaps, they are not features. If the protocol is revised to close a gap, the matching test will start failing and should then be replaced by a test that the attack is prevented.

We have not changed the protocol to work around any of these issues, because doing so would mean implementing a different scheme from the one in the manuscript.

## Security issues

### A1. A storage node can pass every audit after deleting the data (Type-𝒯₂)

The public parameters are *h_j = α^j·g*. While the Auditee still holds the file, it can compute one point per block using public information only:

*T_i = Σ_j f_ij·h_j = σ_i·g*

It can then delete the file. For any later challenge it answers *P = Σ_k v_k·T_{i_k}*, and since

*Σ_j μ_j·h_j = Σ_j Σ_k v_k f_{i_k j} α^j·g = Σ_k v_k σ_{i_k}·g = P_a*,

the proof always verifies. The attack needs the data once, at upload time. With *s* sectors of 31 bytes per block, the node keeps 33 bytes per block instead of 31·*s* bytes; for *s* = 40 this is 37.6× less storage (test output). The soundness argument of Section 6.2.2 does not cover this adversary, because it never forges a tag or solves a hard problem. The proof shows that the node *once had* the data, not that it *still stores* it.

**Test:** `test_known_issues` section A1 (120 blocks, *s* = 40, 10/10 audits accepted after the data is destroyed).

### A2. An Auditor can fabricate a whole interval of audits, and Audit Verification accepts it (Type-𝒯₄)

The Auditor holds the tags *σ_i* in the clear (Algorithm 2 line 7). For any challenge it can compute *P^t = (Σ v_i·σ_i)·g* itself, which is exactly *P_a^t*, and report it without ever contacting the Auditee. Phase 6 checks *Σ_t P^t = (Σ_t Σ_i v_i^t σ_i)·g*, which such a report satisfies by construction. Nothing binds *P^t* to the Auditee, because the protocol deliberately attaches no signature to proofs (Phase 4).

**What Phase 6 does catch** (verified in `tests/test_protocol.cpp` §5): a reported proof that was altered, a proof that belongs to a different challenge, and a lying verdict over genuine proofs from an Auditee that lost data. It does not catch an Auditor that computes the "proofs" itself.

**Test:** `test_known_issues` section A2. The Auditee has lost every block, an honest audit rejects every round, and an 8-round fabricated report is accepted by the CSP.

### A3. Auditor–Auditee collusion recovers α

If the Auditor gives a single tag *σ_i* to the Auditee, the Auditee, which knows *f_i1..f_is*, solves *Σ_j f_ij·x^j = σ_i* over ℤ_p for *x* = α (a univariate polynomial of degree *s*). *P_DO = α·g* identifies the correct root. With α known, every tag and proof can be forged, so collusion is not merely undetected but fatal. The manuscript states that collusion is detected (Phase 6 discussion, Sec. 6.2.4).

**Test:** `test_known_issues` section A3 for *s* = 2 (quadratic formula with a modular square root). For larger *s* the same attack uses standard root finding over ℤ_p (for example Cantor–Zassenhaus).

### A4. Audit Verification checks only the rounds that the Auditor reports

The CSP verifies the set of rounds in the report. A round that the Auditor skipped and simply left out of the report is not detected unless the CSP knows independently which rounds should exist in the interval *T*. Also, because Eq. (7) is a sum, the check cannot say which round failed. The manuscript does not specify how the CSP learns the expected set of rounds. (A2 makes this moot as long as A2 stands.)

## Specification points resolved with the authors

| # | Manuscript | Resolution in this artifact |
|---|---|---|
| B1 | Sec. 4 uses an additive EC group, Alg. 1 writes *g^{α^j}* ("exponentiation, not scalar multiplication"), Sec. 7.3 uses a 1024-bit ℤ_p* group with 160-bit subgroup | Additive EC group, secp256r1 (agreed). The 1024/160 group (~80-bit security) is not implemented. |
| B2 | Eq. (7) and Alg. 6 sum the proofs; Sec. 6.1.2 and 6.2.4 call it a product (∏) | Sum, as required in an additive group. |
| B3 | Assumption named both "q-EC-SDH" and "q-S-EC-DH" | "q-S-EC-DH" in code and docs. |
| B4 | Sec. 7.2 file sizes (100 KB–1 MB) cannot hold the Fig. 2 grid (n = 5000, s = 100 needs ≥ 15.5 MB at 31-byte sectors) | Experiments are driven by (n, s, C) with full-width sectors; file size is reported as derived (agreed). |
| B5 | "99% detection with 4% challenged" | Exact values reported. For n = 10,000 and 1% corruption: C = 200 → 0.869, C = 400 → 0.984, C = 460 → 0.991. The C = 200 setting of Fig. 2(d)/(f) is well below 99%. |
| B6 | Π, Φ, Ψ unspecified | SHA-256; HMAC-SHA256 in counter mode; indices without replacement; *v_i* rejection-sampled from ℤ_p* (agreed). |
| B7 | *P_DO* sent to the Auditor but unused | Sent as specified. It is used only by the A3 demonstration. |
| B8 | Baseline schemes [2], [10] in Fig. 2 | **Not implemented.** Pending the authors' decision: implement them, or add a clearly labelled analytical cost model. The measured figure contains this implementation only. |
| B9 | *n* is not stated for Fig. 2(c)–(f) | *n* = 5000 (the value used in Fig. 2(b)). Proof cost does not depend on *n* except through challenge sampling. |
| B10 | Sec. 7.1 says Crypto++ 8.7, ref. [37] says 8.9 | Built and measured with Crypto++ 8.9. |
| B11 | Sec. 7.4 says Section 3.1.2 explains how the Auditor is chosen from a pool of edge devices | Section 3.1.2 does not contain this. No selection mechanism is implemented. |
| B12 | The timestamp is the only entropy source for challenges | Implemented as specified. A timestamp is predictable; the CLI accepts extra public randomness via `--entropy`, as the manuscript suggests (public blockchain). |
