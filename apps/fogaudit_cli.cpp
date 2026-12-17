// fogaudit: command-line front end, one subcommand per entity action.
// Run `fogaudit help` for usage. Exit codes: 0 = success / ACCEPT,
// 2 = verification REJECT, 1 = error.
#include "fogaudit/messages.hpp"
#include "fogaudit/net.hpp"
#include "fogaudit/protocol.hpp"
#include "fogaudit/simulation.hpp"
#include "fogaudit/util.hpp"

#include <cryptopp/osrng.h>

#include <cstdio>
#include <fstream>
#include <iostream>
#include <map>
#include <stdexcept>
#include <string>
#include <sys/stat.h>

using namespace fogaudit;

namespace {

constexpr int kReject = 2;

const char* kUsage = R"(fogaudit - privacy-preserving data auditing for Fog-CPSs (artifact)

CSP (data owner)
  csp-setup        --sectors S --params-out FILE --secret-out FILE
  csp-tag          --params FILE --secret FILE --input DATA
                   --file-out FILE --tags-out FILE
  csp-audit-verify --tags FILE --report FILE

Auditor
  auditor-challenge --size C --out FILE [--entropy HEX]
  auditor-verify    --tags FILE --challenge FILE --proof FILE [--report FILE]
  auditor-audit     --tags FILE --host HOST --port PORT --size C
                    [--rounds R] [--report FILE]           (TCP mode)

Auditee (storage node)
  auditee-prove --params FILE --file FILE --challenge FILE --out FILE
  auditee-serve --params FILE --file FILE --port PORT
                [--port-file FILE] [--once]                (TCP mode)

Experiments
  simulate --n N --s S --C C [--rounds R] [--corrupt K]
  info     --file FILE
)";

class Args {
public:
    Args(int argc, char** argv, int start) {
        for (int i = start; i < argc; ++i) {
            std::string k = argv[i];
            if (k.rfind("--", 0) != 0) throw std::invalid_argument("unexpected argument: " + k);
            k = k.substr(2);
            if (i + 1 < argc && std::string(argv[i + 1]).rfind("--", 0) != 0) kv_[k] = argv[++i];
            else kv_[k] = "";
        }
    }
    std::string str(const std::string& k) const {
        auto it = kv_.find(k);
        if (it == kv_.end()) throw std::invalid_argument("missing --" + k);
        return it->second;
    }
    std::string str(const std::string& k, const std::string& def) const {
        auto it = kv_.find(k);
        return it == kv_.end() ? def : it->second;
    }
    std::uint32_t u32(const std::string& k) const { return parse(str(k), k); }
    std::uint32_t u32(const std::string& k, std::uint32_t def) const {
        return has(k) ? parse(str(k), k) : def;
    }
    bool has(const std::string& k) const { return kv_.count(k) != 0; }

private:
    static std::uint32_t parse(const std::string& v, const std::string& k) {
        std::size_t pos = 0;
        const unsigned long x = std::stoul(v, &pos);
        if (pos != v.size() || x > 0xFFFFFFFFul) throw std::invalid_argument("bad value for --" + k);
        return static_cast<std::uint32_t>(x);
    }
    std::map<std::string, std::string> kv_;
};

bool fileExists(const std::string& p) {
    struct stat st {};
    return ::stat(p.c_str(), &st) == 0;
}

void appendToReport(const Group& G, const std::string& path, const AuditRound& rd) {
    std::vector<AuditRound> rounds;
    if (fileExists(path)) rounds = decodeReport(G, readFile(path));
    rounds.push_back(rd);
    writeFile(path, encodeReport(G, rounds));
}

int verdict(bool ok) {
    std::cout << (ok ? "ACCEPT" : "REJECT") << std::endl;
    return ok ? 0 : kReject;
}

// ---------------------------------------------------------------- CSP
int cmdCspSetup(const Group& G, const Args& a) {
    CryptoPP::AutoSeededRandomPool rng;
    PublicParams params;
    CspSecret sk;
    parameterGeneration(G, a.u32("sectors"), rng, params, sk);
    writeFile(a.str("params-out"), encodeParams(G, params));
    writeFile(a.str("secret-out"), encodeSecret(sk), /*secret=*/true);
    std::cout << "params: s=" << params.s << " (" << encodeParams(G, params).size() << " bytes)\n";
    return 0;
}

int cmdCspTag(const Group& G, const Args& a) {
    const PublicParams params = decodeParams(G, readFile(a.str("params")));
    const CspSecret sk = decodeSecret(G, readFile(a.str("secret")));
    const DataFile F = DataFile::fromBytes(readFile(a.str("input")), params.s, G.sectorBytes());
    const AuditorTags tags = tagGeneration(G, sk, F);
    const Bytes fm = encodeDataFile(F), tm = encodeTags(G, tags);
    writeFile(a.str("file-out"), fm);
    writeFile(a.str("tags-out"), tm);
    std::cout << "blocks n=" << F.n() << ", sectors s=" << F.s() << ", sector " << F.sectorBytes()
              << " B; file message " << fm.size() << " B, tags message " << tm.size() << " B\n";
    return 0;
}

int cmdCspAuditVerify(const Group& G, const Args& a) {
    const AuditorTags tags = decodeTags(G, readFile(a.str("tags")));
    const std::vector<AuditRound> rounds = decodeReport(G, readFile(a.str("report")));
    std::cout << "rounds in report: " << rounds.size() << "\n";
    return verdict(auditVerification(G, tags, rounds));
}

// ---------------------------------------------------------------- Auditor
int cmdAuditorChallenge(const Group&, const Args& a) {
    Bytes t = timestampNow();
    if (a.has("entropy")) {
        const Bytes e = fromHex(a.str("entropy"));
        t.insert(t.end(), e.begin(), e.end());
    }
    const Challenge c = challengeGeneration(t, a.u32("size"));
    writeFile(a.str("out"), encodeChallenge(c));
    std::cout << "challenge: C=" << c.C << " b1=" << toHex(c.seeds.b1.data(), kSeedBytes)
              << " b2=" << toHex(c.seeds.b2.data(), kSeedBytes) << "\n";
    return 0;
}

int cmdAuditorVerify(const Group& G, const Args& a) {
    const AuditorTags tags = decodeTags(G, readFile(a.str("tags")));
    const Challenge c = decodeChallenge(readFile(a.str("challenge")));
    const Point P = decodeProof(G, readFile(a.str("proof")));
    const bool ok = proofVerification(G, tags, c, P);
    if (a.has("report")) appendToReport(G, a.str("report"), {c, P, ok});
    return verdict(ok);
}

int cmdAuditorAudit(const Group& G, const Args& a) {
    const AuditorTags tags = decodeTags(G, readFile(a.str("tags")));
    const std::uint32_t C = a.u32("size"), R = a.u32("rounds", 1);
    Connection conn = connectTo(a.str("host"), static_cast<std::uint16_t>(a.u32("port")));
    bool all_ok = true;
    for (std::uint32_t r = 0; r < R; ++r) {
        Stopwatch sw;
        const Challenge c = challengeGeneration(timestampNow(), C);
        conn.sendFrame(encodeChallenge(c));
        Bytes reply;
        if (!conn.recvFrame(reply)) throw std::runtime_error("auditee closed the connection");
        const Point P = decodeProof(G, reply);
        const bool ok = proofVerification(G, tags, c, P);
        all_ok = all_ok && ok;
        if (a.has("report")) appendToReport(G, a.str("report"), {c, P, ok});
        std::cout << "round " << r + 1 << ": " << (ok ? "ACCEPT" : "REJECT") << " (round trip "
                  << sw.ms() << " ms)\n";
    }
    std::cout << "bytes sent " << conn.bytesSent() << ", received " << conn.bytesReceived() << "\n";
    return verdict(all_ok);
}

// ---------------------------------------------------------------- Auditee
int cmdAuditeeProve(const Group& G, const Args& a) {
    const PublicParams params = decodeParams(G, readFile(a.str("params")));
    const DataFile F = decodeDataFile(G, readFile(a.str("file")));
    const Challenge c = decodeChallenge(readFile(a.str("challenge")));
    writeFile(a.str("out"), encodeProof(G, proofGeneration(G, params, F, c)));
    return 0;
}

int cmdAuditeeServe(const Group& G, const Args& a) {
    const PublicParams params = decodeParams(G, readFile(a.str("params")));
    const DataFile F = decodeDataFile(G, readFile(a.str("file")));
    Listener lst(static_cast<std::uint16_t>(a.u32("port")));
    if (a.has("port-file")) {
        const std::string pf = a.str("port-file"), tmp = pf + ".tmp";
        { std::ofstream(tmp) << lst.port() << "\n"; }
        std::rename(tmp.c_str(), pf.c_str());  // atomic publish
    }
    std::cout << "auditee listening on port " << lst.port() << std::endl;
    do {
        Connection conn = lst.accept();
        Bytes msg;
        while (conn.recvFrame(msg)) {
            const Challenge c = decodeChallenge(msg);
            conn.sendFrame(encodeProof(G, proofGeneration(G, params, F, c)));
        }
    } while (!a.has("once"));
    return 0;
}

// ---------------------------------------------------------------- Experiments
int cmdSimulate(const Group& G, const Args& a) {
    SimConfig cfg;
    cfg.n = a.u32("n");
    cfg.s = a.u32("s");
    cfg.C = a.u32("C");
    cfg.rounds = a.u32("rounds", 5);
    cfg.corrupt = a.u32("corrupt", 0);
    CryptoPP::AutoSeededRandomPool rng;
    const SimResult r = runSimulation(G, cfg, rng);
    std::uint32_t acc = 0;
    for (bool b : r.round_accepted) acc += b;
    std::cout << "n=" << cfg.n << " s=" << cfg.s << " C=" << cfg.C << " rounds=" << cfg.rounds
              << " corrupted_blocks=" << cfg.corrupt << "\n"
              << "derived file size: " << static_cast<std::uint64_t>(cfg.n) * cfg.s * G.sectorBytes() << " B\n"
              << "rounds accepted by Auditor: " << acc << "/" << cfg.rounds << "\n"
              << "CSP audit verification: " << (r.csp_accepted ? "ACCEPT" : "REJECT") << "\n"
              << "times (ms): param=" << r.times.parameter_generation << " tag=" << r.times.tag_generation
              << " chal=" << r.times.challenge_generation << " prove=" << r.times.proof_generation
              << " verify=" << r.times.proof_verification << " audit=" << r.times.audit_verification << "\n"
              << "bytes: params=" << r.comm.params << " file=" << r.comm.data_file << " tags=" << r.comm.tags
              << " challenge=" << r.comm.challenge << " proof=" << r.comm.proof << " report=" << r.comm.report << "\n";
    return 0;
}

int cmdInfo(const Group& G, const Args& a) {
    const Bytes b = readFile(a.str("file"));
    switch (messageType(b)) {
        case MsgType::PublicParams: std::cout << "public params, s=" << decodeParams(G, b).s << "\n"; break;
        case MsgType::CspSecret: std::cout << "CSP secret (not displayed)\n"; break;
        case MsgType::DataFile: { DataFile F = decodeDataFile(G, b); std::cout << "data file, n=" << F.n() << " s=" << F.s() << " original " << F.originalLength() << " B\n"; break; }
        case MsgType::AuditorTags: std::cout << "auditor tags, n=" << decodeTags(G, b).sigma.size() << "\n"; break;
        case MsgType::Challenge: std::cout << "challenge, C=" << decodeChallenge(b).C << "\n"; break;
        case MsgType::Proof: decodeProof(G, b); std::cout << "proof (1 group element)\n"; break;
        case MsgType::AuditReport: std::cout << "audit report, rounds=" << decodeReport(G, b).size() << "\n"; break;
        default: throw std::invalid_argument("unknown message type");
    }
    std::cout << "size: " << b.size() << " B\n";
    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2 || std::string(argv[1]) == "help" || std::string(argv[1]) == "--help") {
        std::cout << kUsage;
        return argc < 2 ? 1 : 0;
    }
    const std::string cmd = argv[1];
    const std::map<std::string, int (*)(const Group&, const Args&)> table = {
        {"csp-setup", cmdCspSetup},           {"csp-tag", cmdCspTag},
        {"csp-audit-verify", cmdCspAuditVerify}, {"auditor-challenge", cmdAuditorChallenge},
        {"auditor-verify", cmdAuditorVerify}, {"auditor-audit", cmdAuditorAudit},
        {"auditee-prove", cmdAuditeeProve},   {"auditee-serve", cmdAuditeeServe},
        {"simulate", cmdSimulate},            {"info", cmdInfo},
    };
    auto it = table.find(cmd);
    if (it == table.end()) {
        std::cerr << "unknown command: " << cmd << "\n" << kUsage;
        return 1;
    }
    try {
        const Group G;
        return it->second(G, Args(argc, argv, 2));
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
