// Unit tests for the file-to-sector layout.
#include "check.hpp"

#include "fogaudit/encoding.hpp"

using namespace fogaudit;

int main() {
    const Group G;
    DeterministicRng rng(3);
    const std::size_t sb = G.sectorBytes();
    const Integer bound = Integer::Power2(8 * sb);
    CHECK(bound < G.order());  // every sector value is an element of Z_p

    for (std::uint32_t s : {1u, 3u, 100u}) {
        for (std::size_t len : {std::size_t(0), std::size_t(1), sb - 1, sb, sb + 1, s * sb, s * sb + 1,
                                std::size_t(10000)}) {
            Bytes data(len);
            rng.GenerateBlock(data.data(), data.size());
            const DataFile F = DataFile::fromBytes(data, s, sb);
            const std::uint64_t block = static_cast<std::uint64_t>(s) * sb;
            const std::uint64_t expect_n = len == 0 ? 1 : (len + block - 1) / block;
            CHECK(F.n() == expect_n);
            CHECK(F.s() == s);
            CHECK(F.storedBytes() == F.n() * block);
            CHECK(F.toOriginalBytes() == data);
            for (std::uint32_t i = 0; i < F.n(); ++i)
                for (std::uint32_t j = 0; j < s; j += 7) CHECK(F.sector(i, j) < bound);
        }
    }

    // sector(i, j) reads the expected bytes
    Bytes d(2 * 2 * sb, 0);
    d[(1 * 2 + 1) * sb + sb - 1] = 5;  // block 1, sector 1, last byte
    const DataFile F = DataFile::fromBytes(d, 2, sb);
    CHECK(F.sector(1, 1) == Integer(5));
    CHECK(F.sector(0, 0).IsZero());

    const DataFile R = DataFile::random(10, 4, sb, rng);
    CHECK(R.storedBytes() == 10u * 4 * sb);

    CHECK_THROWS(DataFile(0, 1, sb, 0, Bytes()));
    CHECK_THROWS(DataFile(1, 1, sb, 0, Bytes(sb + 1)));
    CHECK_THROWS(DataFile(1, 1, sb, sb + 1, Bytes(sb)));

    return testReport("test_encoding");
}
