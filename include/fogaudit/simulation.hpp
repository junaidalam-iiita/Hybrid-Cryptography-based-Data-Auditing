// In-process simulation of the four entities (CSP, Auditor, Auditee, and the
// IoT source, which only supplies the file). Entities share no memory: every
// value crosses between them as an encoded message, and the byte counts in
// CommStats are the sizes of those encodings. This is an experimental
// harness around the real protocol code, not a replacement for it.
#pragma once

#include "fogaudit/protocol.hpp"

#include <cryptopp/cryptlib.h>

#include <cstdint>
#include <vector>

namespace fogaudit {

struct SimConfig {
    std::uint32_t n = 100;        // blocks
    std::uint32_t s = 10;         // sectors per block
    std::uint32_t C = 10;         // challenged blocks per round
    std::uint32_t rounds = 5;     // audit rounds in the interval T
    std::uint32_t corrupt = 0;    // blocks the Auditee corrupts after upload
};

struct CommStats {
    std::uint64_t params = 0;     // CSP -> Auditor and CSP -> Auditee (each)
    std::uint64_t data_file = 0;  // CSP -> Auditee
    std::uint64_t tags = 0;       // CSP -> Auditor
    std::uint64_t challenge = 0;  // Auditor -> Auditee, per round
    std::uint64_t proof = 0;      // Auditee -> Auditor, per round
    std::uint64_t report = 0;     // Auditor -> CSP, whole interval
};

struct PhaseTimesMs {
    double parameter_generation = 0;
    double tag_generation = 0;
    double challenge_generation = 0;  // mean per round
    double proof_generation = 0;      // mean per round
    double proof_verification = 0;    // mean per round
    double audit_verification = 0;    // whole interval
};

struct SimResult {
    std::vector<bool> round_accepted;  // Phase 5 verdict per round
    bool csp_accepted = false;         // Phase 6 verdict
    std::vector<std::uint32_t> corrupted_blocks;
    CommStats comm;
    PhaseTimesMs times;
};

SimResult runSimulation(const Group& G, const SimConfig& cfg, CryptoPP::RandomNumberGenerator& rng);

}  // namespace fogaudit
