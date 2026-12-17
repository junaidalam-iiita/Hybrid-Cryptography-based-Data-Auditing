#include "fogaudit/prf.hpp"

#include <cryptopp/hmac.h>
#include <cryptopp/sha.h>

#include <chrono>
#include <stdexcept>
#include <unordered_set>

namespace fogaudit {
namespace {

void putBE64(std::uint8_t* out, std::uint64_t v) {
    for (int i = 7; i >= 0; --i) { out[i] = static_cast<std::uint8_t>(v); v >>= 8; }
}
void putBE32(std::uint8_t* out, std::uint32_t v) {
    for (int i = 3; i >= 0; --i) { out[i] = static_cast<std::uint8_t>(v); v >>= 8; }
}

// HMAC-SHA256(key, label || BE64(k) || BE32(attempt))
void prf(const Seed& key, const char label[4], std::uint64_t k, std::uint32_t attempt,
         std::uint8_t out[CryptoPP::SHA256::DIGESTSIZE]) {
    std::uint8_t msg[4 + 8 + 4];
    for (int i = 0; i < 4; ++i) msg[i] = static_cast<std::uint8_t>(label[i]);
    putBE64(msg + 4, k);
    putBE32(msg + 12, attempt);
    CryptoPP::HMAC<CryptoPP::SHA256> mac(key.data(), key.size());
    mac.CalculateDigest(out, msg, sizeof(msg));
}

}  // namespace

Seeds deriveSeeds(const Bytes& t) {
    std::uint8_t d[CryptoPP::SHA256::DIGESTSIZE];
    CryptoPP::SHA256().CalculateDigest(d, t.data(), t.size());
    Seeds s;
    std::copy(d, d + kSeedBytes, s.b1.begin());
    std::copy(d + kSeedBytes, d + 2 * kSeedBytes, s.b2.begin());
    return s;
}

Bytes timestampNow() {
    const auto ns = std::chrono::duration_cast<std::chrono::nanoseconds>(
                        std::chrono::system_clock::now().time_since_epoch())
                        .count();
    Bytes t(8);
    putBE64(t.data(), static_cast<std::uint64_t>(ns));
    return t;
}

bool phiDraw(const Seed& b1, std::uint64_t k, std::uint32_t attempt, std::uint32_t n,
             std::uint32_t& index_out) {
    std::uint8_t d[CryptoPP::SHA256::DIGESTSIZE];
    prf(b1, "PHI0", k, attempt, d);
    std::uint64_t u = 0;
    for (int i = 0; i < 8; ++i) u = (u << 8) | d[i];
    // Unbiased reduction: reject the top partial interval of [0, 2^64).
    const std::uint64_t limit = UINT64_MAX - (UINT64_MAX % n + 1) % n;
    if (u > limit) return false;
    index_out = static_cast<std::uint32_t>(u % n);
    return true;
}

bool psiDraw(const Seed& b2, std::uint64_t k, std::uint32_t attempt, const Integer& p,
             Integer& v_out) {
    std::uint8_t d[CryptoPP::SHA256::DIGESTSIZE];
    prf(b2, "PSI0", k, attempt, d);
    Integer v(d, sizeof(d));
    if (v.IsZero() || v >= p) return false;
    v_out = v;
    return true;
}

ChallengeSet expandChallenge(const Seeds& seeds, std::uint32_t C, std::uint32_t n,
                             const Integer& p) {
    if (n == 0 || C == 0 || C > n)
        throw std::invalid_argument("challenge size C must satisfy 1 <= C <= n");
    ChallengeSet I;
    I.reserve(C);
    std::unordered_set<std::uint32_t> used;
    used.reserve(C * 2);
    for (std::uint64_t k = 1; k <= C; ++k) {
        std::uint32_t idx = 0;
        for (std::uint32_t attempt = 0;; ++attempt) {
            if (attempt == UINT32_MAX) throw std::runtime_error("Phi: attempts exhausted");
            if (phiDraw(seeds.b1, k, attempt, n, idx) && used.insert(idx).second) break;
        }
        Integer v;
        for (std::uint32_t attempt = 0;; ++attempt) {
            if (attempt == UINT32_MAX) throw std::runtime_error("Psi: attempts exhausted");
            if (psiDraw(seeds.b2, k, attempt, p, v)) break;
        }
        I.push_back({idx, v});
    }
    return I;
}

}  // namespace fogaudit
