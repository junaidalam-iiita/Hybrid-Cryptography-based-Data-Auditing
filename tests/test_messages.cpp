// Unit tests for wire formats: round trips, exact sizes, and rejection of
// malformed input.
#include "check.hpp"

#include "fogaudit/messages.hpp"

using namespace fogaudit;

int main() {
    const Group G;
    DeterministicRng rng(9);

    PublicParams params;
    CspSecret sk;
    parameterGeneration(G, 6, rng, params, sk);
    const DataFile F = DataFile::random(12, 6, G.sectorBytes(), rng);
    const AuditorTags tags = tagGeneration(G, sk, F);
    const Challenge ch = challengeGeneration(Bytes{9, 9, 9}, 5);
    const Point P = proofGeneration(G, params, F, ch);

    // sizes (header = 5 bytes)
    const Bytes pm = encodeParams(G, params), tm = encodeTags(G, tags), cm = encodeChallenge(ch),
                prm = encodeProof(G, P), fm = encodeDataFile(F), sm = encodeSecret(sk);
    CHECK(pm.size() == 5 + 4 + 33u * 6);
    CHECK(tm.size() == 5 + 4 + 32u * 12 + 33);
    CHECK(cm.size() == 5 + 16 + 16 + 4);
    CHECK(prm.size() == 5 + 33);
    CHECK(fm.size() == 5 + 4 + 4 + 4 + 8 + 12u * 6 * 31);
    CHECK(sm.size() == 5 + 32);

    // round trips
    const PublicParams p2 = decodeParams(G, pm);
    CHECK(p2.s == params.s);
    for (std::uint32_t j = 0; j < params.s; ++j) CHECK(G.equal(p2.h[j], params.h[j]));
    CHECK(decodeSecret(G, sm).alpha == sk.alpha);
    const DataFile F2 = decodeDataFile(G, fm);
    CHECK(F2.raw() == F.raw() && F2.n() == F.n() && F2.s() == F.s());
    const AuditorTags t2 = decodeTags(G, tm);
    CHECK(t2.sigma == tags.sigma && G.equal(t2.P_DO, tags.P_DO));
    const Challenge c2 = decodeChallenge(cm);
    CHECK(c2.C == ch.C && c2.seeds.b1 == ch.seeds.b1 && c2.seeds.b2 == ch.seeds.b2);
    CHECK(G.equal(decodeProof(G, prm), P));

    std::vector<AuditRound> rounds = {{ch, P, true}, {ch, G.identity(), false}};
    const Bytes rm = encodeReport(G, rounds);
    CHECK(rm.size() == 5 + 4 + 2u * (16 + 16 + 4 + 33 + 1));
    const std::vector<AuditRound> r2 = decodeReport(G, rm);
    CHECK(r2.size() == 2 && r2[0].auditor_accepted && !r2[1].auditor_accepted && r2[1].P.identity);
    CHECK(messageType(rm) == MsgType::AuditReport);

    // malformed input
    Bytes trunc(cm.begin(), cm.end() - 1);
    CHECK_THROWS(decodeChallenge(trunc));
    Bytes trailing = prm;
    trailing.push_back(0);
    CHECK_THROWS(decodeProof(G, trailing));
    Bytes badmagic = cm;
    badmagic[0] = 'X';
    CHECK_THROWS(decodeChallenge(badmagic));
    CHECK_THROWS(decodeProof(G, cm));  // wrong type
    Bytes zeroC = cm;
    zeroC[zeroC.size() - 1] = 0;
    zeroC[zeroC.size() - 2] = 0;
    zeroC[zeroC.size() - 3] = 0;
    zeroC[zeroC.size() - 4] = 0;
    CHECK_THROWS(decodeChallenge(zeroC));
    Bytes badtag = tm;  // first sigma set to p (unreduced)
    Group::encodeScalar(G.order(), badtag.data() + 9);
    CHECK_THROWS(decodeTags(G, badtag));

    return testReport("test_messages");
}
