// Wire formats for every message exchanged in the protocol. The same byte
// strings are used for files written by the CLI, for TCP frames, and for the
// in-process simulation, so reported communication costs are real sizes.
//
// Every message starts with a 4-byte magic "FCA1" and a 1-byte type.
// Integers are big-endian. Points are 33-byte SEC1 compressed encodings,
// scalars are 32-byte big-endian values reduced mod p.
#pragma once

#include "fogaudit/encoding.hpp"
#include "fogaudit/protocol.hpp"

#include <cstdint>

namespace fogaudit {

enum class MsgType : std::uint8_t {
    PublicParams = 1,  // CSP -> Auditor, Auditee
    CspSecret = 2,     // CSP local storage only
    DataFile = 3,      // CSP -> Auditee
    AuditorTags = 4,   // CSP -> Auditor
    Challenge = 5,     // Auditor -> Auditee
    Proof = 6,         // Auditee -> Auditor
    AuditReport = 7,   // Auditor -> CSP
};

constexpr std::size_t kHeaderBytes = 5;  // magic + type

Bytes encodeParams(const Group& G, const PublicParams& p);
PublicParams decodeParams(const Group& G, const Bytes& b);

Bytes encodeSecret(const CspSecret& sk);
CspSecret decodeSecret(const Group& G, const Bytes& b);

Bytes encodeDataFile(const DataFile& F);
DataFile decodeDataFile(const Group& G, const Bytes& b);

Bytes encodeTags(const Group& G, const AuditorTags& t);
AuditorTags decodeTags(const Group& G, const Bytes& b);

Bytes encodeChallenge(const Challenge& c);
Challenge decodeChallenge(const Bytes& b);

Bytes encodeProof(const Group& G, const Point& P);
Point decodeProof(const Group& G, const Bytes& b);

Bytes encodeReport(const Group& G, const std::vector<AuditRound>& rounds);
std::vector<AuditRound> decodeReport(const Group& G, const Bytes& b);

// Peek at the type of an encoded message (throws on bad magic).
MsgType messageType(const Bytes& b);

}  // namespace fogaudit
