// The six protocol phases of Section 5, implemented exactly as specified in the manuscript
// (see docs/MAPPING.md for an equation-by-equation correspondence and
// docs/KNOWN_ISSUES.md for the security issues found while implementing).
//
// Notation: the group is additive (Section 4.2). Where the manuscript writes
// h_j = g^{alpha^j} (Algorithm 1) we compute h_j = alpha^j · g, which is the
// same object in additive notation and matches the text of Phase 1.
#pragma once

#include "fogaudit/encoding.hpp"
#include "fogaudit/group.hpp"
#include "fogaudit/prf.hpp"

#include <cryptopp/cryptlib.h>

#include <cstdint>
#include <vector>

namespace fogaudit {

// params = <G, g, p, h_1..h_s, Π, Φ, Ψ>. G, g, p, Π, Φ, Ψ are fixed by the
// implementation (secp256r1, SHA-256, HMAC-SHA256), so only s and the h_j
// need to be stored and transmitted.
struct PublicParams {
    std::uint32_t s = 0;
    std::vector<Point> h;  // h[j] = alpha^(j+1) · g, j = 0..s-1
};

// The CSP's long-term secret alpha. Never leaves the CSP.
struct CspSecret {
    Integer alpha;
};

// Output of Tag Generation that goes to the Auditor (Algorithm 2 lines 6-7).
struct AuditorTags {
    std::vector<Integer> sigma;  // sigma_i in Z_p, one per block
    Point P_DO;                  // alpha · g (sent as specified; unused in verification)
};

// Challenge sent from Auditor to Auditee (Algorithm 3 line 2).
struct Challenge {
    Seeds seeds;
    std::uint32_t C = 0;
};

// One audit round as reported by the Auditor to the CSP (Phase 6 input {P^t}).
struct AuditRound {
    Challenge challenge;
    Point P;                    // P^t
    bool auditor_accepted = false;
};

// ---------------- Phase 1: Parameter Generation (Algorithm 1) -------------
// The security parameter k is fixed by the choice of secp256r1 (128-bit).
void parameterGeneration(const Group& G, std::uint32_t s, CryptoPP::RandomNumberGenerator& rng,
                         PublicParams& params_out, CspSecret& secret_out);

// ---------------- Phase 2: Tag Generation (Algorithm 2, Eq. 1) ------------
// sigma_i = sum_{j=1..s} f_ij · alpha^j  (mod p)
Integer tagBlock(const Group& G, const DataFile& F, std::uint32_t i,
                 const std::vector<Integer>& alpha_powers);
AuditorTags tagGeneration(const Group& G, const CspSecret& sk, const DataFile& F);
// alpha^1 .. alpha^s (mod p)
std::vector<Integer> alphaPowers(const Group& G, const Integer& alpha, std::uint32_t s);

// ---------------- Phase 3: Challenge Generation (Algorithm 3) -------------
Challenge challengeGeneration(const Bytes& t, std::uint32_t C);

// ---------------- Phase 4: Proof Generation (Algorithm 4, Eqs. 2-3) -------
// mu_j = sum_{(i,v_i) in I} v_i · f_ij (mod p);  P = sum_j mu_j · h_j
std::vector<Integer> aggregateSectors(const Group& G, const DataFile& F, const ChallengeSet& I);
Point proofGeneration(const Group& G, const PublicParams& params, const DataFile& F,
                      const Challenge& chal);

// ---------------- Phase 5: Proof Verification (Algorithm 5, Eqs. 4-6) -----
// P_a = (sum_{(i,v_i) in I} v_i · sigma_i) · g ; accept iff P == P_a
Point expectedProof(const Group& G, const AuditorTags& tags, const Challenge& chal);
bool proofVerification(const Group& G, const AuditorTags& tags, const Challenge& chal,
                       const Point& P);

// ---------------- Phase 6: Audit Verification (Algorithm 6, Eqs. 7-9) -----
// P_T = sum_t P^t ; P_aT = (sum_t sum_{i in I^t} v_i^t · sigma_i) · g ; accept iff P_T == P_aT
// The CSP holds the tags it produced in Phase 2 (it is their author).
bool auditVerification(const Group& G, const AuditorTags& tags,
                       const std::vector<AuditRound>& rounds);

}  // namespace fogaudit
