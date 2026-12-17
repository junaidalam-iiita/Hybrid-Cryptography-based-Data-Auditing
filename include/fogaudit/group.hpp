// Additive elliptic-curve group used by the protocol (manuscript Section 4.2).
//
// The manuscript writes the group additively: points are added, and t·P is
// scalar multiplication. All scalars live in Z_p, where p is the prime order
// of the group (the subgroup order of the curve). We instantiate the group
// with NIST P-256 (secp256r1), which has cofactor 1, so every valid curve
// point other than the identity generates the whole group.
#pragma once

#include <cryptopp/eccrypto.h>
#include <cryptopp/ecp.h>
#include <cryptopp/integer.h>
#include <cryptopp/modarith.h>
#include <cryptopp/cryptlib.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace fogaudit {

using CryptoPP::Integer;
using Point = CryptoPP::ECP::Point;
using Bytes = std::vector<std::uint8_t>;

class Group {
public:
    Group();  // secp256r1

    // p: prime order of the group (manuscript: "prime order p").
    const Integer& order() const { return order_; }
    // g: fixed generator.
    const Point& generator() const { return g_; }

    // ---- group operations (additive notation) ----
    Point identity() const;
    Point add(const Point& a, const Point& b) const;
    // k·P for an arbitrary point P (variable-base scalar multiplication).
    Point mul(const Integer& k, const Point& P) const;
    // k·g using Crypto++'s fixed-base precomputation for g.
    Point mulBase(const Integer& k) const;
    bool equal(const Point& a, const Point& b) const;
    bool isOnCurve(const Point& P) const;

    // ---- scalar field Z_p ----
    // Note: Crypto++'s ModularArithmetic returns references into an internal
    // buffer, so a Group must not be shared between threads.
    const CryptoPP::ModularArithmetic& zp() const { return *zp_; }
    Integer reduce(const Integer& a) const { return a % order_; }
    // Uniform element of Z_p^* (non-zero).
    Integer randomNonZeroScalar(CryptoPP::RandomNumberGenerator& rng) const;

    // ---- encodings ----
    static constexpr std::size_t kPointBytes = 33;   // SEC1 compressed
    static constexpr std::size_t kScalarBytes = 32;  // big-endian, fixed width
    // Largest whole number of bytes whose values are all < p: one sector.
    std::size_t sectorBytes() const { return sector_bytes_; }

    void encodePoint(const Point& P, std::uint8_t* out) const;  // writes 33 bytes
    Bytes encodePoint(const Point& P) const;
    // The identity is encoded as 33 zero bytes. Throws std::invalid_argument
    // for malformed encodings and off-curve points.
    Point decodePoint(const std::uint8_t* in, std::size_t len) const;

    static void encodeScalar(const Integer& x, std::uint8_t* out);  // 32 bytes
    // Throws std::invalid_argument if the value is not reduced mod p.
    Integer decodeScalar(const std::uint8_t* in, std::size_t len) const;

    const CryptoPP::ECP& curve() const { return params_.GetCurve(); }

private:
    CryptoPP::DL_GroupParameters_EC<CryptoPP::ECP> params_;
    Integer order_;
    Point g_;
    // Held by pointer: ModularArithmetic must not be copy-assigned (its base
    // keeps a pointer to itself), so it is constructed once, in place.
    std::unique_ptr<CryptoPP::ModularArithmetic> zp_;
    std::size_t sector_bytes_;
};

}  // namespace fogaudit
