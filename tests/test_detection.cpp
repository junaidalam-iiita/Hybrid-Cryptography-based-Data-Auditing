// Statistical validation: the empirical detection rate of the real protocol
// matches the hypergeometric formula 1 - C(n-x,C)/C(n,C) used in the
// manuscript's evaluation setting (Ateniese et al. [6]).
#include "check.hpp"

#include "fogaudit/protocol.hpp"
#include "fogaudit/util.hpp"

#include <cmath>
#include <set>

using namespace fogaudit;

int main() {
    const Group G;
    DeterministicRng rng(77);

    // closed-form spot checks
    CHECK(std::fabs(detectionProbability(200, 2, 40) - (1.0 - (160.0 * 159.0) / (200.0 * 199.0))) < 1e-12);
    CHECK(detectionProbability(100, 0, 10) == 0.0);
    CHECK(detectionProbability(10, 5, 6) == 1.0);
    std::printf("P(detect), n=10000, 1%% corrupted: C=200 -> %.4f, C=400 -> %.4f, C=460 -> %.4f\n",
                detectionProbability(10000, 100, 200), detectionProbability(10000, 100, 400),
                detectionProbability(10000, 100, 460));

    const std::uint32_t n = 200, s = 2, x = 2, C = 40, trials = 600;
    PublicParams params;
    CspSecret sk;
    parameterGeneration(G, s, rng, params, sk);
    const DataFile F = DataFile::random(n, s, G.sectorBytes(), rng);
    const AuditorTags tags = tagGeneration(G, sk, F);
    DataFile bad = F;
    std::set<std::uint32_t> corrupted;
    while (corrupted.size() < x) corrupted.insert(rng.GenerateWord32(0, n - 1));
    for (std::uint32_t i : corrupted) bad.sectorPtr(i, 1)[3] ^= 0x10;

    std::uint32_t rejected = 0;
    for (std::uint32_t t = 0; t < trials; ++t) {
        const Bytes tb{static_cast<std::uint8_t>(t >> 8), static_cast<std::uint8_t>(t), 0x5A};
        const Challenge ch = challengeGeneration(tb, C);
        if (!proofVerification(G, tags, ch, proofGeneration(G, params, bad, ch))) ++rejected;
    }
    const double expect = detectionProbability(n, x, C);
    const double rate = static_cast<double>(rejected) / trials;
    const double sd = std::sqrt(expect * (1 - expect) / trials);
    std::printf("n=%u x=%u C=%u: empirical %.4f vs exact %.4f (sd %.4f, %u trials)\n", n, x, C, rate,
                expect, sd, trials);
    CHECK(std::fabs(rate - expect) < 5 * sd);

    return testReport("test_detection");
}
