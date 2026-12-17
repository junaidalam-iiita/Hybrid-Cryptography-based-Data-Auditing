// Integration tests: the six phases end to end, including misbehaviour that
// the protocol as specified in the manuscript is designed to detect.
#include "check.hpp"

#include "fogaudit/messages.hpp"
#include "fogaudit/protocol.hpp"
#include "fogaudit/simulation.hpp"

using namespace fogaudit;

namespace {

struct Setup {
    PublicParams params;
    CspSecret sk;
    DataFile F;
    AuditorTags tags;
};

Setup makeSetup(const Group& G, std::uint32_t n, std::uint32_t s, CryptoPP::RandomNumberGenerator& rng) {
    Setup st;
    parameterGeneration(G, s, rng, st.params, st.sk);
    st.F = DataFile::random(n, s, G.sectorBytes(), rng);
    st.tags = tagGeneration(G, st.sk, st.F);
    return st;
}

Bytes counterBytes(std::uint32_t t) {
    return Bytes{static_cast<std::uint8_t>(t >> 24), static_cast<std::uint8_t>(t >> 16),
                 static_cast<std::uint8_t>(t >> 8), static_cast<std::uint8_t>(t)};
}

}  // namespace

int main() {
    const Group G;
    DeterministicRng rng(21);

    // 1. Correctness (Section 6.1.1): honest proofs are accepted.
    struct Cfg { std::uint32_t n, s, C; };
    for (const Cfg& c : {Cfg{1, 1, 1}, Cfg{10, 1, 10}, Cfg{50, 8, 5}, Cfg{200, 20, 40}}) {
        const Setup st = makeSetup(G, c.n, c.s, rng);
        for (std::uint32_t t = 0; t < 3; ++t) {
            const Challenge ch = challengeGeneration(counterBytes(t), c.C);
            CHECK(proofVerification(G, st.tags, ch, proofGeneration(G, st.params, st.F, ch)));
        }
    }

    // 2. Corruption in a challenged block is detected (C = n challenges every block).
    {
        const Setup st = makeSetup(G, 30, 5, rng);
        DataFile bad = st.F;
        bad.sectorPtr(17, 2)[0] ^= 0x40;
        const Challenge ch = challengeGeneration(counterBytes(1), 30);
        CHECK(!proofVerification(G, st.tags, ch, proofGeneration(G, st.params, bad, ch)));
    }

    // 3. Auditing is probabilistic: corruption outside the challenged set is not seen.
    {
        const Setup st = makeSetup(G, 50, 4, rng);
        DataFile bad = st.F;
        bad.sectorPtr(0, 0)[5] ^= 0x01;
        bool saw_hit = false, saw_miss = false;
        for (std::uint32_t t = 0; t < 400 && !(saw_hit && saw_miss); ++t) {
            const Challenge ch = challengeGeneration(counterBytes(t), 1);
            const bool hit = expandChallenge(ch.seeds, 1, 50, G.order())[0].index == 0;
            const bool ok = proofVerification(G, st.tags, ch, proofGeneration(G, st.params, bad, ch));
            CHECK(ok == !hit);
            (hit ? saw_hit : saw_miss) = true;
        }
        CHECK(saw_hit && saw_miss);
    }

    // 4. Wrong proofs are rejected: altered point, replayed proof, foreign tags.
    {
        const Setup st = makeSetup(G, 40, 6, rng);
        const Setup other = makeSetup(G, 40, 6, rng);
        const Challenge c1 = challengeGeneration(counterBytes(100), 8);
        const Challenge c2 = challengeGeneration(counterBytes(101), 8);
        const Point P1 = proofGeneration(G, st.params, st.F, c1);
        CHECK(!proofVerification(G, st.tags, c1, G.add(P1, G.generator())));
        CHECK(!proofVerification(G, st.tags, c2, P1));                  // replay
        CHECK(!proofVerification(G, other.tags, c1, P1));               // other owner's tags
        CHECK(!proofVerification(G, st.tags, c1, proofGeneration(G, st.params, other.F, c1)));  // other data
        CHECK_THROWS(proofGeneration(G, other.params, DataFile::random(4, 3, G.sectorBytes(), rng), c1));
    }

    // 5. Audit Verification (Section 6.1.2 and Phase 6).
    {
        const Setup st = makeSetup(G, 60, 5, rng);
        std::vector<AuditRound> rounds;
        for (std::uint32_t t = 0; t < 6; ++t) {
            const Challenge ch = challengeGeneration(counterBytes(500 + t), 10);
            const Point P = proofGeneration(G, st.params, st.F, ch);
            rounds.push_back({ch, P, proofVerification(G, st.tags, ch, P)});
        }
        CHECK(auditVerification(G, st.tags, rounds));
        // report survives encoding
        CHECK(auditVerification(G, st.tags, decodeReport(G, encodeReport(G, rounds))));

        std::vector<AuditRound> tampered = rounds;
        tampered[3].P = G.add(tampered[3].P, G.generator());
        CHECK(!auditVerification(G, st.tags, tampered));

        // Auditor reports a proof that belongs to a challenge it did not report
        std::vector<AuditRound> substituted = rounds;
        substituted[2].P = proofGeneration(G, st.params, st.F, challengeGeneration(counterBytes(999), 10));
        CHECK(!auditVerification(G, st.tags, substituted));

        // Auditee lost data, Auditor forwards the real (bad) proofs but claims ACCEPT
        DataFile lost = st.F;
        for (std::uint32_t i = 0; i < lost.n(); ++i) lost.sectorPtr(i, 0)[0] ^= 0xFF;
        std::vector<AuditRound> lying;
        for (std::uint32_t t = 0; t < 4; ++t) {
            const Challenge ch = challengeGeneration(counterBytes(700 + t), 10);
            lying.push_back({ch, proofGeneration(G, st.params, lost, ch), /*claims*/ true});
        }
        CHECK(!auditVerification(G, st.tags, lying));
        CHECK_THROWS(auditVerification(G, st.tags, {}));
    }

    // 6. In-process simulation with real message encodings.
    {
        SimConfig cfg;
        cfg.n = 80; cfg.s = 6; cfg.C = 12; cfg.rounds = 4;
        const SimResult ok = runSimulation(G, cfg, rng);
        for (bool b : ok.round_accepted) CHECK(b);
        CHECK(ok.csp_accepted);
        CHECK(ok.comm.challenge == 41 && ok.comm.proof == 38);
        CHECK(ok.comm.tags == 5 + 4 + 32u * 80 + 33);
        CHECK(ok.comm.params == 5 + 4 + 33u * 6);
        CHECK(ok.comm.report == 5 + 4 + 4u * 70);

        cfg.corrupt = cfg.n;  // every block corrupted
        const SimResult bad = runSimulation(G, cfg, rng);
        for (bool b : bad.round_accepted) CHECK(!b);
        CHECK(!bad.csp_accepted);
    }

    // 7. All-zero data: the proof is the identity point and still verifies.
    {
        PublicParams params;
        CspSecret sk;
        parameterGeneration(G, 3, rng, params, sk);
        const DataFile Z = DataFile::fromBytes(Bytes(300, 0), 3, G.sectorBytes());
        const AuditorTags tags = tagGeneration(G, sk, Z);
        const Challenge ch = challengeGeneration(counterBytes(1), Z.n());
        const Point P = proofGeneration(G, params, Z, ch);
        CHECK(P.identity);
        CHECK(proofVerification(G, tags, ch, decodeProof(G, encodeProof(G, P))));
    }

    return testReport("test_protocol");
}
