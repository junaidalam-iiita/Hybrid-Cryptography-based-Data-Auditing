// Unit tests for Π, Φ, Ψ. Expected values were computed independently with
// Python's hashlib/hmac (see docs/TESTING.md).
#include "check.hpp"

#include "fogaudit/prf.hpp"
#include "fogaudit/util.hpp"

#include <set>
#include <vector>

using namespace fogaudit;

int main() {
    const Group G;

    // Π = SHA-256, split into two 128-bit seeds. SHA-256("abc") test vector.
    const Seeds sv = deriveSeeds(Bytes{'a', 'b', 'c'});
    CHECK(toHex(sv.b1.data(), 16) == "ba7816bf8f01cfea414140de5dae2223");
    CHECK(toHex(sv.b2.data(), 16) == "b00361a396177a9cb410ff61f20015ad");
    const Seeds sv2 = deriveSeeds(Bytes{'a', 'b', 'd'});
    CHECK(sv2.b1 != sv.b1 && sv2.b2 != sv.b2);

    // Φ and Ψ known-answer tests (independent Python computation)
    Seed k1, k2;
    for (int i = 0; i < 16; ++i) { k1[i] = static_cast<std::uint8_t>(i); k2[i] = static_cast<std::uint8_t>(16 + i); }
    std::uint32_t idx = 0;
    CHECK(phiDraw(k1, 1, 0, 1000, idx) && idx == 734);
    CHECK(phiDraw(k1, 2, 0, 1000, idx) && idx == 429);
    CHECK(phiDraw(k1, 7, 3, 97, idx) && idx == 90);
    Integer v;
    CHECK(psiDraw(k2, 1, 0, G.order(), v) &&
          v == Integer("0x5ad788b8e50de1752b54b433de5e3d0dc410e10d63f4733df155b076b0f12bea"));
    CHECK(psiDraw(k2, 5, 0, G.order(), v) &&
          v == Integer("0x85fe752ac26057f4480f8cd49422fc252ce7ef8dca1001c79e1e763a2c9b68d5"));

    // Challenge expansion: distinct indices in range, coefficients in Z_p^*, deterministic.
    for (std::uint32_t n : {1u, 5u, 100u, 5000u}) {
        for (std::uint32_t C : {1u, n / 2 + 1, n}) {
            if (C == 0 || C > n) continue;
            const ChallengeSet I = expandChallenge(sv, C, n, G.order());
            CHECK(I.size() == C);
            std::set<std::uint32_t> seen;
            for (const auto& c : I) {
                CHECK(c.index < n);
                CHECK(!c.coeff.IsZero() && c.coeff < G.order());
                seen.insert(c.index);
            }
            CHECK(seen.size() == C);  // without replacement
            const ChallengeSet I2 = expandChallenge(sv, C, n, G.order());
            bool same = true;
            for (std::size_t k = 0; k < C; ++k) same = same && I[k].index == I2[k].index && I[k].coeff == I2[k].coeff;
            CHECK(same);
        }
    }
    CHECK_THROWS(expandChallenge(sv, 0, 10, G.order()));
    CHECK_THROWS(expandChallenge(sv, 11, 10, G.order()));

    // Uniformity of the first drawn index: chi-square over 10 bins, 20000 samples.
    // 99.9% quantile of chi-square(9) = 27.88.
    std::vector<int> bins(10, 0);
    const int N = 20000;
    for (int t = 0; t < N; ++t) {
        Bytes tb(4);
        for (int i = 0; i < 4; ++i) tb[i] = static_cast<std::uint8_t>(t >> (8 * i));
        bins[expandChallenge(deriveSeeds(tb), 1, 10, G.order())[0].index]++;
    }
    double chi2 = 0;
    for (int b : bins) chi2 += (b - N / 10.0) * (b - N / 10.0) / (N / 10.0);
    std::printf("chi-square(9) of first index over 20000 seeds: %.2f\n", chi2);
    CHECK(chi2 < 27.88);

    return testReport("test_prf");
}
