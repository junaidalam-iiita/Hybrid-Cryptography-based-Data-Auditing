// fogaudit_bench: measures one configuration per invocation and prints one
// CSV row (or several for --phase primitives). Running each configuration in
// its own process keeps the peak-RSS figure specific to that configuration.
//
//   fogaudit_bench --header
//   fogaudit_bench --phase tag|prove|verify|audit|challenge|param --n N --s S --C C
//                  [--rounds R] [--reps K] [--warmup W]
//   fogaudit_bench --phase primitives [--reps K]
//
// All timings are wall-clock (std::chrono::steady_clock) of the real
// cryptographic code. Data generation is excluded from the timed region.
#include "fogaudit/messages.hpp"
#include "fogaudit/prf.hpp"
#include "fogaudit/protocol.hpp"
#include "fogaudit/util.hpp"

#include <cryptopp/osrng.h>
#include <cryptopp/sha.h>

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <functional>
#include <map>
#include <numeric>
#include <stdexcept>
#include <string>
#include <vector>

using namespace fogaudit;

namespace {

const char* kHeader =
    "phase,n,s,C,rounds,reps,mean_ms,std_ms,median_ms,min_ms,max_ms,"
    "file_bytes,comm_bytes,peak_rss_kb,p_detect_1pct";

struct Stats { double mean, sd, median, min, max; };

Stats summarize(std::vector<double> v) {
    std::sort(v.begin(), v.end());
    const double mean = std::accumulate(v.begin(), v.end(), 0.0) / v.size();
    double var = 0;
    for (double x : v) var += (x - mean) * (x - mean);
    const double sd = v.size() > 1 ? std::sqrt(var / (v.size() - 1)) : 0.0;
    const double med = v.size() % 2 ? v[v.size() / 2] : 0.5 * (v[v.size() / 2 - 1] + v[v.size() / 2]);
    return {mean, sd, med, v.front(), v.back()};
}

// Runs fn warmup + reps times, timing only the reps.
std::vector<double> timeIt(std::uint32_t warmup, std::uint32_t reps, const std::function<void(std::uint32_t)>& fn) {
    for (std::uint32_t w = 0; w < warmup; ++w) fn(1000000 + w);
    std::vector<double> t;
    t.reserve(reps);
    for (std::uint32_t r = 0; r < reps; ++r) {
        Stopwatch sw;
        fn(r);
        t.push_back(sw.ms());
    }
    return t;
}

Bytes roundEntropy(std::uint32_t r) {
    return Bytes{static_cast<std::uint8_t>(r >> 24), static_cast<std::uint8_t>(r >> 16),
                 static_cast<std::uint8_t>(r >> 8), static_cast<std::uint8_t>(r), 0xBE};
}

std::map<std::string, std::string> parseArgs(int argc, char** argv) {
    std::map<std::string, std::string> m;
    for (int i = 1; i < argc; ++i) {
        std::string k = argv[i];
        if (k.rfind("--", 0) != 0) throw std::invalid_argument("bad argument " + k);
        k = k.substr(2);
        m[k] = (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) ? argv[++i] : "";
    }
    return m;
}

std::uint32_t getU32(const std::map<std::string, std::string>& m, const std::string& k, std::uint32_t def) {
    auto it = m.find(k);
    return it == m.end() ? def : static_cast<std::uint32_t>(std::stoul(it->second));
}

void printRow(const std::string& phase, std::uint32_t n, std::uint32_t s, std::uint32_t C,
              std::uint32_t rounds, std::uint32_t reps, const Stats& st, std::uint64_t file_bytes,
              std::uint64_t comm, double pdet) {
    std::printf("%s,%u,%u,%u,%u,%u,%.6f,%.6f,%.6f,%.6f,%.6f,%llu,%llu,%ld,%.6f\n", phase.c_str(), n, s, C,
                rounds, reps, st.mean, st.sd, st.median, st.min, st.max,
                static_cast<unsigned long long>(file_bytes), static_cast<unsigned long long>(comm),
                peakRssKb(), pdet);
}

int runPrimitives(std::uint32_t reps) {
    const Group G;
    CryptoPP::AutoSeededRandomPool rng;
    const std::uint32_t inner = 2000;  // operations per timed sample for cheap ops
    const Integer a = G.randomNonZeroScalar(rng), b = G.randomNonZeroScalar(rng);
    const Point P = G.mulBase(a), Q = G.mulBase(b);
    volatile std::size_t sink = 0;
    auto perOp = [&](const std::string& name, std::uint32_t ops, const std::function<void()>& op) {
        std::vector<double> t = timeIt(1, reps, [&](std::uint32_t) { for (std::uint32_t k = 0; k < ops; ++k) op(); });
        for (double& x : t) x /= ops;
        printRow(name, 0, 0, 0, 0, reps, summarize(t), 0, 0, 0);
    };
    perOp("prim_zp_add", inner, [&] { sink += G.zp().Add(a, b).BitCount(); });
    perOp("prim_zp_mul", inner, [&] { sink += G.zp().Multiply(a, b).BitCount(); });
    perOp("prim_zp_inverse", inner / 10, [&] { sink += a.InverseMod(G.order()).BitCount(); });
    perOp("prim_point_add", inner / 10, [&] { sink += G.add(P, Q).x.BitCount(); });
    perOp("prim_scalar_mul_variable_base", 20, [&] { sink += G.mul(a, Q).x.BitCount(); });
    perOp("prim_scalar_mul_fixed_base", 50, [&] { sink += G.mulBase(a).x.BitCount(); });
    Bytes t8(8, 7);
    perOp("prim_sha256_8B", inner, [&] { sink += deriveSeeds(t8).b1[0]; });
    Seed key{};
    std::uint32_t idx = 0;
    perOp("prim_hmac_draw", inner, [&] { sink += phiDraw(key, 1, 0, 1000, idx); });
    (void)sink;
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    try {
        const auto m = parseArgs(argc, argv);
        if (m.count("header")) { std::printf("%s\n", kHeader); return 0; }
        const std::string phase = m.count("phase") ? m.at("phase") : "";
        const std::uint32_t reps = getU32(m, "reps", 10), warmup = getU32(m, "warmup", 1);
        if (phase == "primitives") return runPrimitives(reps);

        const std::uint32_t n = getU32(m, "n", 5000), s = getU32(m, "s", 100), C = getU32(m, "C", 200);
        const std::uint32_t R = getU32(m, "rounds", 10);
        if (C > n) throw std::invalid_argument("C > n");
        const Group G;
        CryptoPP::AutoSeededRandomPool rng;
        const std::uint64_t file_bytes = static_cast<std::uint64_t>(n) * s * G.sectorBytes();
        const double pdet = detectionProbability(n, std::max<std::uint64_t>(1, n / 100), C);

        PublicParams params;
        CspSecret sk;
        parameterGeneration(G, s, rng, params, sk);

        if (phase == "param") {
            auto t = timeIt(warmup, reps, [&](std::uint32_t) { PublicParams p2; CspSecret s2; parameterGeneration(G, s, rng, p2, s2); });
            printRow(phase, n, s, C, R, reps, summarize(t), file_bytes, encodeParams(G, params).size(), pdet);
            return 0;
        }
        if (phase == "challenge") {
            auto t = timeIt(warmup, reps, [&](std::uint32_t r) { (void)challengeGeneration(roundEntropy(r), C); });
            printRow(phase, n, s, C, R, reps, summarize(t), file_bytes, 5 + 2 * kSeedBytes + 4, pdet);
            return 0;
        }

        const DataFile F = DataFile::random(n, s, G.sectorBytes(), rng);
        if (phase == "tag") {
            AuditorTags tags;
            auto t = timeIt(warmup, reps, [&](std::uint32_t) { tags = tagGeneration(G, sk, F); });
            // CSP -> Auditee data file message + CSP -> Auditor tags message (formats in messages.cpp)
            const std::uint64_t comm = (5 + 4 + 4 + 4 + 8 + file_bytes) + encodeTags(G, tags).size();
            printRow(phase, n, s, C, R, reps, summarize(t), file_bytes, comm, pdet);
            return 0;
        }
        if (phase == "prove") {
            auto t = timeIt(warmup, reps, [&](std::uint32_t r) {
                (void)proofGeneration(G, params, F, challengeGeneration(roundEntropy(r), C));
            });
            const Point P = proofGeneration(G, params, F, challengeGeneration(roundEntropy(0), C));
            const std::uint64_t comm = encodeChallenge(challengeGeneration(roundEntropy(0), C)).size() + encodeProof(G, P).size();
            printRow(phase, n, s, C, R, reps, summarize(t), file_bytes, comm, pdet);
            return 0;
        }
        const AuditorTags tags = tagGeneration(G, sk, F);  // needed by verify/audit only
        if (phase == "verify") {
            std::vector<Challenge> ch;
            std::vector<Point> proofs;
            for (std::uint32_t r = 0; r < reps + warmup; ++r) {
                const std::uint32_t id = r < warmup ? 1000000 + r : r - warmup;
                ch.push_back(challengeGeneration(roundEntropy(id), C));
                proofs.push_back(proofGeneration(G, params, F, ch.back()));
            }
            bool all_ok = true;
            auto t = timeIt(warmup, reps, [&](std::uint32_t r) {
                const std::size_t k = r >= 1000000 ? r - 1000000 : warmup + r;
                all_ok = proofVerification(G, tags, ch[k], proofs[k]) && all_ok;
            });
            if (!all_ok) throw std::runtime_error("honest proof rejected during benchmark");
            printRow(phase, n, s, C, R, reps, summarize(t), file_bytes, 5 + 2 * kSeedBytes + 4 + 5 + 33, pdet);
            return 0;
        }
        if (phase == "audit") {
            std::vector<AuditRound> rounds;
            for (std::uint32_t r = 0; r < R; ++r) {
                const Challenge c = challengeGeneration(roundEntropy(r), C);
                const Point P = proofGeneration(G, params, F, c);
                rounds.push_back({c, P, true});
            }
            bool ok = true;
            auto t = timeIt(warmup, reps, [&](std::uint32_t) { ok = auditVerification(G, tags, rounds) && ok; });
            if (!ok) throw std::runtime_error("honest audit rejected during benchmark");
            printRow(phase, n, s, C, R, reps, summarize(t), file_bytes, encodeReport(G, rounds).size(), pdet);
            return 0;
        }
        throw std::invalid_argument("unknown --phase " + phase);
    } catch (const std::exception& e) {
        std::fprintf(stderr, "error: %s\n", e.what());
        return 1;
    }
}
