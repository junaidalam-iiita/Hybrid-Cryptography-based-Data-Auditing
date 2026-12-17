#include "fogaudit/group.hpp"

#include <cryptopp/oids.h>

#include <algorithm>
#include <stdexcept>

namespace fogaudit {

Group::Group() {
    params_.Initialize(CryptoPP::ASN1::secp256r1());
    params_.SetPointCompression(true);
    params_.Precompute();  // fixed-base table for g
    order_ = params_.GetSubgroupOrder();
    g_ = params_.GetSubgroupGenerator();
    zp_ = std::make_unique<CryptoPP::ModularArithmetic>(order_);
    // A sector must be an element of Z_p. Using (bits(p)-1)/8 whole bytes
    // guarantees every byte string of that length encodes a value < p.
    sector_bytes_ = (order_.BitCount() - 1) / 8;
    if (params_.GetCofactor() != Integer::One())
        throw std::logic_error("curve with cofactor != 1 not supported");
}

Point Group::identity() const { return curve().Identity(); }

Point Group::add(const Point& a, const Point& b) const { return curve().Add(a, b); }

Point Group::mul(const Integer& k, const Point& P) const {
    return curve().ScalarMultiply(P, k);
}

Point Group::mulBase(const Integer& k) const { return params_.ExponentiateBase(k); }

bool Group::equal(const Point& a, const Point& b) const { return curve().Equal(a, b); }

bool Group::isOnCurve(const Point& P) const { return curve().VerifyPoint(P); }

Integer Group::randomNonZeroScalar(CryptoPP::RandomNumberGenerator& rng) const {
    return Integer(rng, Integer::One(), order_ - Integer::One());
}

void Group::encodePoint(const Point& P, std::uint8_t* out) const {
    // The identity has no SEC1 compressed form. It arises legitimately as a
    // proof over all-zero sectors, so it is encoded as 33 zero bytes.
    if (P.identity) { std::fill(out, out + kPointBytes, 0); return; }
    curve().EncodePoint(out, P, /*compressed=*/true);
}

Bytes Group::encodePoint(const Point& P) const {
    Bytes out(kPointBytes);
    encodePoint(P, out.data());
    return out;
}

Point Group::decodePoint(const std::uint8_t* in, std::size_t len) const {
    if (len != kPointBytes) throw std::invalid_argument("malformed compressed point");
    if (std::all_of(in, in + len, [](std::uint8_t b) { return b == 0; })) return identity();
    if (in[0] != 0x02 && in[0] != 0x03) throw std::invalid_argument("malformed compressed point");
    Point P;
    if (!curve().DecodePoint(P, in, len) || P.identity || !curve().VerifyPoint(P))
        throw std::invalid_argument("point not on curve");
    return P;
}

void Group::encodeScalar(const Integer& x, std::uint8_t* out) {
    x.Encode(out, kScalarBytes);
}

Integer Group::decodeScalar(const std::uint8_t* in, std::size_t len) const {
    if (len != kScalarBytes) throw std::invalid_argument("bad scalar length");
    Integer x(in, len);
    if (x >= order_) throw std::invalid_argument("scalar not reduced mod p");
    return x;
}

}  // namespace fogaudit
