#include "fogaudit/messages.hpp"

#include <cstring>
#include <stdexcept>

namespace fogaudit {
namespace {

constexpr std::uint8_t kMagic[4] = {'F', 'C', 'A', '1'};

class Writer {
public:
    explicit Writer(MsgType t) {
        buf_.insert(buf_.end(), kMagic, kMagic + 4);
        buf_.push_back(static_cast<std::uint8_t>(t));
    }
    void u8(std::uint8_t v) { buf_.push_back(v); }
    void u32(std::uint32_t v) { for (int s = 24; s >= 0; s -= 8) buf_.push_back(static_cast<std::uint8_t>(v >> s)); }
    void u64(std::uint64_t v) { for (int s = 56; s >= 0; s -= 8) buf_.push_back(static_cast<std::uint8_t>(v >> s)); }
    void raw(const std::uint8_t* p, std::size_t n) { buf_.insert(buf_.end(), p, p + n); }
    void point(const Group& G, const Point& P) {
        const std::size_t off = buf_.size();
        buf_.resize(off + Group::kPointBytes);
        G.encodePoint(P, buf_.data() + off);
    }
    void scalar(const Integer& x) {
        const std::size_t off = buf_.size();
        buf_.resize(off + Group::kScalarBytes);
        Group::encodeScalar(x, buf_.data() + off);
    }
    Bytes take() { return std::move(buf_); }

private:
    Bytes buf_;
};

class Reader {
public:
    Reader(const Bytes& b, MsgType expected) : b_(b) {
        need(kHeaderBytes);
        if (std::memcmp(b_.data(), kMagic, 4) != 0) throw std::invalid_argument("bad magic");
        if (b_[4] != static_cast<std::uint8_t>(expected))
            throw std::invalid_argument("unexpected message type");
        pos_ = kHeaderBytes;
    }
    std::uint8_t u8() { need(1); return b_[pos_++]; }
    std::uint32_t u32() { need(4); std::uint32_t v = 0; for (int i = 0; i < 4; ++i) v = (v << 8) | b_[pos_++]; return v; }
    std::uint64_t u64() { need(8); std::uint64_t v = 0; for (int i = 0; i < 8; ++i) v = (v << 8) | b_[pos_++]; return v; }
    const std::uint8_t* raw(std::size_t n) { need(n); const std::uint8_t* p = b_.data() + pos_; pos_ += n; return p; }
    Point point(const Group& G) { return G.decodePoint(raw(Group::kPointBytes), Group::kPointBytes); }
    Integer scalar(const Group& G) { return G.decodeScalar(raw(Group::kScalarBytes), Group::kScalarBytes); }
    void end() const { if (pos_ != b_.size()) throw std::invalid_argument("trailing bytes"); }
    std::size_t remaining() const { return b_.size() - pos_; }

private:
    void need(std::size_t n) const {
        if (b_.size() < pos_ + n) throw std::invalid_argument("truncated message");
    }
    const Bytes& b_;
    std::size_t pos_ = 0;
};

void writeChallengeBody(Writer& w, const Challenge& c) {
    w.raw(c.seeds.b1.data(), kSeedBytes);
    w.raw(c.seeds.b2.data(), kSeedBytes);
    w.u32(c.C);
}

Challenge readChallengeBody(Reader& r) {
    Challenge c;
    std::memcpy(c.seeds.b1.data(), r.raw(kSeedBytes), kSeedBytes);
    std::memcpy(c.seeds.b2.data(), r.raw(kSeedBytes), kSeedBytes);
    c.C = r.u32();
    if (c.C == 0) throw std::invalid_argument("challenge size must be positive");
    return c;
}

}  // namespace

MsgType messageType(const Bytes& b) {
    if (b.size() < kHeaderBytes || std::memcmp(b.data(), kMagic, 4) != 0)
        throw std::invalid_argument("not a fogaudit message");
    return static_cast<MsgType>(b[4]);
}

Bytes encodeParams(const Group& G, const PublicParams& p) {
    Writer w(MsgType::PublicParams);
    w.u32(p.s);
    for (const Point& h : p.h) w.point(G, h);
    return w.take();
}

PublicParams decodeParams(const Group& G, const Bytes& b) {
    Reader r(b, MsgType::PublicParams);
    PublicParams p;
    p.s = r.u32();
    if (p.s == 0 || r.remaining() != static_cast<std::size_t>(p.s) * Group::kPointBytes)
        throw std::invalid_argument("bad params length");
    p.h.reserve(p.s);
    for (std::uint32_t j = 0; j < p.s; ++j) p.h.push_back(r.point(G));
    r.end();
    return p;
}

Bytes encodeSecret(const CspSecret& sk) {
    Writer w(MsgType::CspSecret);
    w.scalar(sk.alpha);
    return w.take();
}

CspSecret decodeSecret(const Group& G, const Bytes& b) {
    Reader r(b, MsgType::CspSecret);
    CspSecret sk{r.scalar(G)};
    r.end();
    if (sk.alpha.IsZero()) throw std::invalid_argument("alpha must be non-zero");
    return sk;
}

Bytes encodeDataFile(const DataFile& F) {
    Writer w(MsgType::DataFile);
    w.u32(F.n());
    w.u32(F.s());
    w.u32(static_cast<std::uint32_t>(F.sectorBytes()));
    w.u64(F.originalLength());
    w.raw(F.raw().data(), F.raw().size());
    return w.take();
}

DataFile decodeDataFile(const Group& G, const Bytes& b) {
    Reader r(b, MsgType::DataFile);
    const std::uint32_t n = r.u32(), s = r.u32(), sb = r.u32();
    const std::uint64_t len = r.u64();
    if (sb != G.sectorBytes()) throw std::invalid_argument("sector width mismatch");
    const std::uint64_t body = static_cast<std::uint64_t>(n) * s * sb;
    if (r.remaining() != body) throw std::invalid_argument("bad data file length");
    const std::uint8_t* p = r.raw(body);
    return DataFile(n, s, sb, len, Bytes(p, p + body));
}

Bytes encodeTags(const Group& G, const AuditorTags& t) {
    Writer w(MsgType::AuditorTags);
    w.u32(static_cast<std::uint32_t>(t.sigma.size()));
    for (const Integer& x : t.sigma) w.scalar(x);
    w.point(G, t.P_DO);
    return w.take();
}

AuditorTags decodeTags(const Group& G, const Bytes& b) {
    Reader r(b, MsgType::AuditorTags);
    const std::uint32_t n = r.u32();
    if (n == 0 || r.remaining() != static_cast<std::size_t>(n) * Group::kScalarBytes + Group::kPointBytes)
        throw std::invalid_argument("bad tags length");
    AuditorTags t;
    t.sigma.reserve(n);
    for (std::uint32_t i = 0; i < n; ++i) t.sigma.push_back(r.scalar(G));
    t.P_DO = r.point(G);
    r.end();
    return t;
}

Bytes encodeChallenge(const Challenge& c) {
    Writer w(MsgType::Challenge);
    writeChallengeBody(w, c);
    return w.take();
}

Challenge decodeChallenge(const Bytes& b) {
    Reader r(b, MsgType::Challenge);
    Challenge c = readChallengeBody(r);
    r.end();
    return c;
}

Bytes encodeProof(const Group& G, const Point& P) {
    Writer w(MsgType::Proof);
    w.point(G, P);
    return w.take();
}

Point decodeProof(const Group& G, const Bytes& b) {
    Reader r(b, MsgType::Proof);
    Point P = r.point(G);
    r.end();
    return P;
}

Bytes encodeReport(const Group& G, const std::vector<AuditRound>& rounds) {
    Writer w(MsgType::AuditReport);
    w.u32(static_cast<std::uint32_t>(rounds.size()));
    for (const AuditRound& rd : rounds) {
        writeChallengeBody(w, rd.challenge);
        w.point(G, rd.P);
        w.u8(rd.auditor_accepted ? 1 : 0);
    }
    return w.take();
}

std::vector<AuditRound> decodeReport(const Group& G, const Bytes& b) {
    Reader r(b, MsgType::AuditReport);
    const std::uint32_t R = r.u32();
    constexpr std::size_t kRound = 2 * kSeedBytes + 4 + Group::kPointBytes + 1;
    if (r.remaining() != static_cast<std::size_t>(R) * kRound)
        throw std::invalid_argument("bad report length");
    std::vector<AuditRound> rounds;
    rounds.reserve(R);
    for (std::uint32_t k = 0; k < R; ++k) {
        AuditRound rd;
        rd.challenge = readChallengeBody(r);
        rd.P = r.point(G);
        const std::uint8_t a = r.u8();
        if (a > 1) throw std::invalid_argument("bad verdict byte");
        rd.auditor_accepted = (a == 1);
        rounds.push_back(rd);
    }
    r.end();
    return rounds;
}

}  // namespace fogaudit
