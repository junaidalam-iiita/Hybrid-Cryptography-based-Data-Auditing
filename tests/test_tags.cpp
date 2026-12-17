// Unit tests for Phase 1 (public parameters) and Phase 2 (tags, Eq. 1), and
// the homomorphic identities used in the correctness proof (Section 6.1).
#include "check.hpp"

#include "fogaudit/protocol.hpp"

#include <cryptopp/nbtheory.h>
#include <cryptopp/integer.h>

using namespace fogaudit;

int main() {
    const Group G;
    DeterministicRng rng(5);
    const Integer& p = G.order();

    for (std::uint32_t s : {1u, 4u, 25u}) {
        PublicParams params;
        CspSecret sk;
        parameterGeneration(G, s, rng, params, sk);
        CHECK(!sk.alpha.IsZero() && sk.alpha < p);
        CHECK(params.s == s && params.h.size() == s);
        // h_j = alpha^j · g  (Algorithm 1 line 4), j = 1..s
        for (std::uint32_t j = 0; j < s; ++j)
            CHECK(G.equal(params.h[j], G.mulBase(CryptoPP::ModularExponentiation(sk.alpha, Integer(j + 1), p))));

        const DataFile F = DataFile::random(20, s, G.sectorBytes(), rng);
        const AuditorTags tags = tagGeneration(G, sk, F);
        CHECK(tags.sigma.size() == F.n());
        CHECK(G.equal(tags.P_DO, G.mulBase(sk.alpha)));  // Algorithm 2 line 6

        // Eq. (1) against an independent evaluation with modular exponentiation
        for (std::uint32_t i = 0; i < F.n(); ++i) {
            Integer ref = Integer::Zero();
            for (std::uint32_t j = 0; j < s; ++j)
                ref = (ref + F.sector(i, j) * CryptoPP::ModularExponentiation(sk.alpha, Integer(j + 1), p)) % p;
            CHECK(tags.sigma[i] == ref);
        }

        // Linearity used in Section 6.1.1:
        //   sum_i v_i·sigma_i = sum_j alpha^j·mu_j   (mod p)
        const Seeds seeds = deriveSeeds(Bytes{1, 2, 3, static_cast<std::uint8_t>(s)});
        const ChallengeSet I = expandChallenge(seeds, 7, F.n(), p);
        const std::vector<Integer> mu = aggregateSectors(G, F, I);
        Integer lhs = Integer::Zero(), rhs = Integer::Zero();
        for (const auto& c : I) lhs = (lhs + c.coeff * tags.sigma[c.index]) % p;
        const std::vector<Integer> pw = alphaPowers(G, sk.alpha, s);
        for (std::uint32_t j = 0; j < s; ++j) rhs = (rhs + pw[j] * mu[j]) % p;
        CHECK(lhs == rhs);

        // Proposition 1 (all coefficients 1): sum_i A(f_i) = A(sum_i f_i)
        Integer sum_tags = Integer::Zero();
        std::vector<Integer> sum_sectors(s, Integer::Zero());
        for (std::uint32_t i = 0; i < F.n(); ++i) {
            sum_tags = (sum_tags + tags.sigma[i]) % p;
            for (std::uint32_t j = 0; j < s; ++j) sum_sectors[j] = (sum_sectors[j] + F.sector(i, j)) % p;
        }
        Integer tag_of_sum = Integer::Zero();
        for (std::uint32_t j = 0; j < s; ++j) tag_of_sum = (tag_of_sum + sum_sectors[j] * pw[j]) % p;
        CHECK(sum_tags == tag_of_sum);
    }

    CHECK_THROWS(([&] { PublicParams a; CspSecret b; parameterGeneration(G, 0, rng, a, b); })());

    return testReport("test_tags");
}
