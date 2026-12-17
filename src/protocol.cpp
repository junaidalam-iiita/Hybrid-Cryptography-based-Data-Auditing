#include "fogaudit/protocol.hpp"

#include <stdexcept>

namespace fogaudit {

// ---------------- Phase 1 ----------------
void parameterGeneration(const Group& G, std::uint32_t s, CryptoPP::RandomNumberGenerator& rng,
                         PublicParams& params_out, CspSecret& secret_out) {
    if (s == 0) throw std::invalid_argument("s must be positive");
    // Algorithm 1 line 2: alpha in Z_p. We exclude 0, which would make every
    // tag zero; this is the only reading under which the scheme is meaningful.
    secret_out.alpha = G.randomNonZeroScalar(rng);
    const std::vector<Integer> pw = alphaPowers(G, secret_out.alpha, s);
    params_out.s = s;
    params_out.h.clear();
    params_out.h.reserve(s);
    for (std::uint32_t j = 0; j < s; ++j)  // lines 3-5: h_j = alpha^j · g
        params_out.h.push_back(G.mulBase(pw[j]));
}

std::vector<Integer> alphaPowers(const Group& G, const Integer& alpha, std::uint32_t s) {
    std::vector<Integer> pw;
    pw.reserve(s);
    Integer cur = G.reduce(alpha);
    for (std::uint32_t j = 0; j < s; ++j) {
        pw.push_back(cur);
        cur = G.zp().Multiply(cur, alpha);
    }
    return pw;
}

// ---------------- Phase 2 ----------------
Integer tagBlock(const Group& G, const DataFile& F, std::uint32_t i,
                 const std::vector<Integer>& alpha_powers) {
    // Accumulate without intermediate reduction, reduce once (same value mod p).
    Integer acc = Integer::Zero();
    for (std::uint32_t j = 0; j < F.s(); ++j) acc += F.sector(i, j) * alpha_powers[j];
    return G.reduce(acc);
}

AuditorTags tagGeneration(const Group& G, const CspSecret& sk, const DataFile& F) {
    if (F.sectorBytes() != G.sectorBytes())
        throw std::invalid_argument("file sector width does not match the group");
    const std::vector<Integer> pw = alphaPowers(G, sk.alpha, F.s());
    AuditorTags out;
    out.sigma.reserve(F.n());
    for (std::uint32_t i = 0; i < F.n(); ++i) out.sigma.push_back(tagBlock(G, F, i, pw));
    out.P_DO = G.mulBase(sk.alpha);  // Algorithm 2 line 6
    return out;
}

// ---------------- Phase 3 ----------------
Challenge challengeGeneration(const Bytes& t, std::uint32_t C) {
    if (C == 0) throw std::invalid_argument("C must be positive");
    Challenge ch;
    ch.seeds = deriveSeeds(t);  // (b1, b2) <- Π(t)
    ch.C = C;
    return ch;
}

// ---------------- Phase 4 ----------------
std::vector<Integer> aggregateSectors(const Group& G, const DataFile& F, const ChallengeSet& I) {
    std::vector<Integer> mu(F.s(), Integer::Zero());
    for (const ChallengePair& c : I)
        for (std::uint32_t j = 0; j < F.s(); ++j) mu[j] += c.coeff * F.sector(c.index, j);
    for (Integer& m : mu) m = G.reduce(m);
    return mu;
}

Point proofGeneration(const Group& G, const PublicParams& params, const DataFile& F,
                      const Challenge& chal) {
    if (params.s != F.s()) throw std::invalid_argument("params.s does not match the file");
    const ChallengeSet I = expandChallenge(chal.seeds, chal.C, F.n(), G.order());
    const std::vector<Integer> mu = aggregateSectors(G, F, I);  // Eq. (2)
    Point P = G.identity();
    for (std::uint32_t j = 0; j < F.s(); ++j)                   // Eq. (3)
        P = G.add(P, G.mul(mu[j], params.h[j]));
    return P;
}

// ---------------- Phase 5 ----------------
Point expectedProof(const Group& G, const AuditorTags& tags, const Challenge& chal) {
    const std::uint32_t n = static_cast<std::uint32_t>(tags.sigma.size());
    const ChallengeSet I = expandChallenge(chal.seeds, chal.C, n, G.order());
    Integer e = Integer::Zero();
    for (const ChallengePair& c : I) e += c.coeff * tags.sigma[c.index];
    return G.mulBase(G.reduce(e));  // Eq. (4): one scalar multiplication
}

bool proofVerification(const Group& G, const AuditorTags& tags, const Challenge& chal,
                       const Point& P) {
    return G.equal(P, expectedProof(G, tags, chal));  // Eq. (6)
}

// ---------------- Phase 6 ----------------
bool auditVerification(const Group& G, const AuditorTags& tags,
                       const std::vector<AuditRound>& rounds) {
    if (rounds.empty()) throw std::invalid_argument("no audit rounds to verify");
    const std::uint32_t n = static_cast<std::uint32_t>(tags.sigma.size());
    Point P_T = G.identity();
    Integer e_T = Integer::Zero();
    for (const AuditRound& r : rounds) {
        P_T = G.add(P_T, r.P);  // Eq. (7)
        const ChallengeSet I = expandChallenge(r.challenge.seeds, r.challenge.C, n, G.order());
        for (const ChallengePair& c : I) e_T += c.coeff * tags.sigma[c.index];
    }
    const Point P_aT = G.mulBase(G.reduce(e_T));  // Eq. (8)
    return G.equal(P_T, P_aT);                   // Eq. (9)
}

}  // namespace fogaudit
