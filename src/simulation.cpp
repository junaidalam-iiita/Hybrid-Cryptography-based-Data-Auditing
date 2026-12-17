#include "fogaudit/simulation.hpp"

#include "fogaudit/messages.hpp"
#include "fogaudit/util.hpp"

#include <algorithm>
#include <set>
#include <stdexcept>

namespace fogaudit {

SimResult runSimulation(const Group& G, const SimConfig& cfg, CryptoPP::RandomNumberGenerator& rng) {
    if (cfg.C > cfg.n || cfg.corrupt > cfg.n || cfg.rounds == 0)
        throw std::invalid_argument("invalid simulation configuration");
    SimResult res;
    Stopwatch sw;

    // ---- CSP: Phase 1 ----
    PublicParams csp_params;
    CspSecret csp_secret;
    sw.reset();
    parameterGeneration(G, cfg.s, rng, csp_params, csp_secret);
    res.times.parameter_generation = sw.ms();
    const Bytes params_msg = encodeParams(G, csp_params);
    res.comm.params = params_msg.size();

    // ---- source data (IoT devices -> CSP), then CSP: Phase 2 ----
    const DataFile csp_file = DataFile::random(cfg.n, cfg.s, G.sectorBytes(), rng);
    sw.reset();
    const AuditorTags csp_tags = tagGeneration(G, csp_secret, csp_file);
    res.times.tag_generation = sw.ms();
    const Bytes file_msg = encodeDataFile(csp_file);
    const Bytes tags_msg = encodeTags(G, csp_tags);
    res.comm.data_file = file_msg.size();
    res.comm.tags = tags_msg.size();

    // ---- delivery: each entity decodes its own copy ----
    const PublicParams auditee_params = decodeParams(G, params_msg);
    DataFile auditee_file = decodeDataFile(G, file_msg);
    const AuditorTags auditor_tags = decodeTags(G, tags_msg);
    (void)decodeParams(G, params_msg);  // Auditor's copy (unused by Phase 5 as specified)

    // ---- optional misbehaviour: Auditee corrupts some blocks ----
    if (cfg.corrupt > 0) {
        std::set<std::uint32_t> chosen;
        while (chosen.size() < cfg.corrupt) {
            CryptoPP::word32 r = rng.GenerateWord32(0, cfg.n - 1);
            chosen.insert(static_cast<std::uint32_t>(r));
        }
        for (std::uint32_t i : chosen) {
            const std::uint32_t j = rng.GenerateWord32(0, cfg.s - 1);
            auditee_file.sectorPtr(i, j)[G.sectorBytes() - 1] ^= 0x01;  // flip one bit
            res.corrupted_blocks.push_back(i);
        }
    }

    // ---- audit rounds: Phases 3, 4, 5 ----
    std::vector<AuditRound> auditor_log;
    double t_chal = 0, t_prove = 0, t_verify = 0;
    for (std::uint32_t t = 0; t < cfg.rounds; ++t) {
        sw.reset();
        const Challenge chal = challengeGeneration(timestampNow(), cfg.C);
        t_chal += sw.ms();
        const Bytes chal_msg = encodeChallenge(chal);
        res.comm.challenge = chal_msg.size();

        const Challenge auditee_chal = decodeChallenge(chal_msg);
        sw.reset();
        const Point P = proofGeneration(G, auditee_params, auditee_file, auditee_chal);
        t_prove += sw.ms();
        const Bytes proof_msg = encodeProof(G, P);
        res.comm.proof = proof_msg.size();

        const Point P_rx = decodeProof(G, proof_msg);
        sw.reset();
        const bool ok = proofVerification(G, auditor_tags, chal, P_rx);
        t_verify += sw.ms();
        res.round_accepted.push_back(ok);
        auditor_log.push_back({chal, P_rx, ok});
    }
    res.times.challenge_generation = t_chal / cfg.rounds;
    res.times.proof_generation = t_prove / cfg.rounds;
    res.times.proof_verification = t_verify / cfg.rounds;

    // ---- Phase 6: Auditor reports to the CSP ----
    const Bytes report_msg = encodeReport(G, auditor_log);
    res.comm.report = report_msg.size();
    const std::vector<AuditRound> csp_rounds = decodeReport(G, report_msg);
    sw.reset();
    res.csp_accepted = auditVerification(G, csp_tags, csp_rounds);
    res.times.audit_verification = sw.ms();
    return res;
}

}  // namespace fogaudit
