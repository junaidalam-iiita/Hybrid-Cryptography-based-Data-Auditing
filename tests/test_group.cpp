// Unit tests for the elliptic-curve group layer (Section 4.2).
#include "check.hpp"

#include "fogaudit/group.hpp"

using namespace fogaudit;

int main() {
    const Group G;
    DeterministicRng rng(11);

    // secp256r1 subgroup order
    const Integer p("0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551");
    CHECK(G.order() == p);
    CHECK(G.sectorBytes() == 31);
    CHECK(G.isOnCurve(G.generator()));

    // p·g = O, (p+1)·g = g
    CHECK(G.mul(p, G.generator()).identity);
    CHECK(G.equal(G.mul(p + Integer::One(), G.generator()), G.generator()));

    for (int it = 0; it < 20; ++it) {
        const Integer a = G.randomNonZeroScalar(rng), b = G.randomNonZeroScalar(rng);
        CHECK(a > Integer::Zero() && a < p);
        // fixed-base and variable-base multiplication agree
        CHECK(G.equal(G.mulBase(a), G.mul(a, G.generator())));
        // (a+b)·g = a·g + b·g
        CHECK(G.equal(G.mulBase(G.zp().Add(a, b)), G.add(G.mulBase(a), G.mulBase(b))));
        // a·(b·g) = (ab)·g
        CHECK(G.equal(G.mul(a, G.mulBase(b)), G.mulBase(G.zp().Multiply(a, b))));
        // P + O = P, P + (-P) = O
        const Point P = G.mulBase(a);
        CHECK(G.equal(G.add(P, G.identity()), P));
        CHECK(G.add(P, G.mulBase(p - a)).identity);
        // encoding round trip
        const Bytes e = G.encodePoint(P);
        CHECK(e.size() == Group::kPointBytes);
        CHECK(G.equal(G.decodePoint(e.data(), e.size()), P));
        // scalar round trip
        std::uint8_t sb[32];
        Group::encodeScalar(a, sb);
        CHECK(G.decodeScalar(sb, 32) == a);
    }

    // identity is encoded as 33 zero bytes
    const Bytes zi = G.encodePoint(G.identity());
    CHECK(zi == Bytes(33, 0));
    CHECK(G.decodePoint(zi.data(), zi.size()).identity);

    // malformed encodings are rejected
    Bytes good = G.encodePoint(G.mulBase(Integer(12345)));
    CHECK_THROWS(G.decodePoint(good.data(), 32));
    Bytes badprefix = good;
    badprefix[0] = 0x04;
    CHECK_THROWS(G.decodePoint(badprefix.data(), badprefix.size()));
    // find an x coordinate that is not on the curve
    int rejected = 0;
    for (int k = 0; k < 64 && rejected == 0; ++k) {
        Bytes b = good;
        b[32] = static_cast<std::uint8_t>(b[32] + k + 1);
        try { G.decodePoint(b.data(), b.size()); } catch (const std::invalid_argument&) { ++rejected; }
    }
    CHECK(rejected == 1);

    // scalars must be reduced
    std::uint8_t big[32];
    Group::encodeScalar(p, big);
    CHECK_THROWS(G.decodeScalar(big, 32));

    return testReport("test_group");
}
