// Hash Π and pseudorandom generators Φ, Ψ (manuscript Phase 1 and Phase 3).
//
// Instantiation (agreed with the authors; the manuscript leaves it open):
//   Π : {0,1}* -> {0,1}^{2l}, l = 128     SHA-256(t); b1 = bytes 0..15, b2 = bytes 16..31
//   Φ(b1, k) -> block index in [0, n)     HMAC-SHA256 keyed by b1 over (k, attempt),
//                                          unbiased rejection sampling, drawn WITHOUT
//                                          replacement (a repeated index is redrawn)
//   Ψ(b2, k) -> v_k in Z_p^*              HMAC-SHA256 keyed by b2 over (k, attempt),
//                                          rejection sampling until 0 < v < p
// "Counter mode" here means the PRF input is the counter k (and an attempt
// counter for rejections). Each message is domain-separated with a label.
#pragma once

#include "fogaudit/group.hpp"

#include <array>
#include <cstdint>
#include <utility>
#include <vector>

namespace fogaudit {

constexpr std::size_t kSeedBytes = 16;  // l = 128 bits
using Seed = std::array<std::uint8_t, kSeedBytes>;

struct Seeds {
    Seed b1{};
    Seed b2{};
};

// Π: hash the audit-round entropy t (a timestamp, optionally mixed with
// public randomness) into the two seeds.
Seeds deriveSeeds(const Bytes& t);

// Current time as 8 big-endian bytes of nanoseconds since the Unix epoch.
Bytes timestampNow();

// Φ for one counter value k (1-based, as in Algorithm 4). Returns false if
// this attempt is rejected by the unbiased-sampling rule.
bool phiDraw(const Seed& b1, std::uint64_t k, std::uint32_t attempt, std::uint32_t n,
             std::uint32_t& index_out);

// Ψ for one counter value k. Returns false if the draw is not in (0, p).
bool psiDraw(const Seed& b2, std::uint64_t k, std::uint32_t attempt, const Integer& p,
             Integer& v_out);

// One challenged pair (i_k, v_k). index is 0-based.
struct ChallengePair {
    std::uint32_t index;
    Integer coeff;
};
using ChallengeSet = std::vector<ChallengePair>;

// Expand seeds into the challenge set I = {(i_k, v_k) | k = 1..C}
// (Algorithm 4 lines 1-5 and Algorithm 5 lines 1-5). Requires 1 <= C <= n.
ChallengeSet expandChallenge(const Seeds& seeds, std::uint32_t C, std::uint32_t n,
                             const Integer& p);

}  // namespace fogaudit
