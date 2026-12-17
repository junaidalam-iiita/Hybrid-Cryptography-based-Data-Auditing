// KNOWN ISSUES of the protocol as specified in the manuscript (see docs/KNOWN_ISSUES.md).
//
// Each test below PASSES when the attack SUCCEEDS against the protocol as
// specified. They document security gaps found while implementing the
// manuscript; they are not features. If the protocol is revised to close a
// gap, the corresponding test should start failing and must be updated.
#include "check.hpp"

#include "fogaudit/protocol.hpp"

#include <cryptopp/nbtheory.h>

using namespace fogaudit;

namespace {
Bytes tb(std::uint32_t t) { return Bytes{static_cast<std::uint8_t>(t >> 8), static_cast<std::uint8_t>(t), 0xA1}; }
}

int main() {
    const Group G;
    DeterministicRng rng(1234);

    // ------------------------------------------------------------------
    // A1: Auditee passes every audit after deleting the data.
    //     While it still holds F, it computes T_i = sum_j f_ij·h_j = sigma_i·g
    //     from PUBLIC parameters only, keeps the n points, and discards F.
    //     Any later challenge is answered with P = sum_k v_k·T_{i_k} = P_a.
    // ------------------------------------------------------------------
    {
        const std::uint32_t n = 120, s = 40;
        PublicParams params;
        CspSecret sk;
        parameterGeneration(G, s, rng, params, sk);
        std::vector<Point> T;  // what the cheating Auditee keeps
        AuditorTags tags;
        {
            const DataFile F = DataFile::random(n, s, G.sectorBytes(), rng);
            tags = tagGeneration(G, sk, F);
            for (std::uint32_t i = 0; i < n; ++i) {
                Point Ti = G.identity();
                for (std::uint32_t j = 0; j < s; ++j) Ti = G.add(Ti, G.mul(F.sector(i, j), params.h[j]));
                T.push_back(Ti);
            }
        }  // F is destroyed here: the Auditee no longer has the data
        bool all_accepted = true;
        for (std::uint32_t t = 0; t < 10; ++t) {
            const Challenge ch = challengeGeneration(tb(t), 25);
            Point P = G.identity();
            for (const auto& c : expandChallenge(ch.seeds, ch.C, n, G.order()))
                P = G.add(P, G.mul(c.coeff, T[c.index]));
            all_accepted = all_accepted && proofVerification(G, tags, ch, P);
        }
        CHECK(all_accepted);
        std::printf("KNOWN ISSUE A1 reproduced: data deleted, 10/10 audits accepted; "
                    "storage kept %u B instead of %u B (%.1fx smaller)\n",
                    n * 33, n * s * 31, (n * s * 31.0) / (n * 33.0));
    }

    // ------------------------------------------------------------------
    // A2: Auditor fabricates audit results without contacting the Auditee.
    //     It holds sigma_i, so it computes P^t = (sum v_i·sigma_i)·g itself,
    //     which is exactly what Audit Verification checks against.
    // ------------------------------------------------------------------
    {
        const std::uint32_t n = 80, s = 10;
        PublicParams params;
        CspSecret sk;
        parameterGeneration(G, s, rng, params, sk);
        const DataFile F = DataFile::random(n, s, G.sectorBytes(), rng);
        const AuditorTags tags = tagGeneration(G, sk, F);
        DataFile lost = F;  // the Auditee has in fact lost everything
        for (std::uint32_t i = 0; i < n; ++i)
            for (std::uint32_t j = 0; j < s; ++j) lost.sectorPtr(i, j)[0] ^= 0xFF;

        std::vector<AuditRound> fabricated;
        bool real_proofs_fail = true;
        for (std::uint32_t t = 0; t < 8; ++t) {
            const Challenge ch = challengeGeneration(tb(100 + t), 10);
            fabricated.push_back({ch, expectedProof(G, tags, ch), true});  // no Auditee involved
            real_proofs_fail = real_proofs_fail &&
                               !proofVerification(G, tags, ch, proofGeneration(G, params, lost, ch));
        }
        CHECK(real_proofs_fail);                           // an honest audit would have caught the loss
        CHECK(auditVerification(G, tags, fabricated));     // yet the CSP accepts the fabricated report
        std::printf("KNOWN ISSUE A2 reproduced: fabricated 8-round report accepted by the CSP\n");
    }

    // ------------------------------------------------------------------
    // A3: Auditor-Auditee collusion recovers alpha. Shown for s = 2, where
    //     sigma_i = f_i1·alpha + f_i2·alpha^2 is a quadratic in alpha; the
    //     right root is identified with P_DO = alpha·g. (For general s the
    //     same holds with univariate root finding over Z_p.)
    // ------------------------------------------------------------------
    {
        const Integer& p = G.order();
        PublicParams params;
        CspSecret sk;
        parameterGeneration(G, 2, rng, params, sk);
        const DataFile F = DataFile::random(5, 2, G.sectorBytes(), rng);
        const AuditorTags tags = tagGeneration(G, sk, F);

        // f_i2·x^2 + f_i1·x - sigma_i = 0  ->  x = (-f_i1 ± sqrt(f_i1^2 + 4·f_i2·sigma_i)) / (2·f_i2)
        const Integer a = F.sector(0, 1), b = F.sector(0, 0);
        const Integer disc2 = (b * b + Integer(4) * a * tags.sigma[0]) % p;
        CHECK(CryptoPP::Jacobi(disc2, p) == 1);  // a real root exists
        const Integer r = CryptoPP::ModularSquareRoot(disc2, p);
        const Integer inv2a = (Integer(2) * a).InverseMod(p);
        const Integer x1 = ((p - b + r) % p) * inv2a % p;
        const Integer x2 = ((p - b + p - r) % p) * inv2a % p;
        Integer recovered = G.equal(G.mulBase(x1), tags.P_DO) ? x1 : x2;
        CHECK(recovered == sk.alpha);
        std::printf("KNOWN ISSUE A3 reproduced: alpha recovered from one tag and its block (s = 2)\n");
    }

    return testReport("test_known_issues");
}
