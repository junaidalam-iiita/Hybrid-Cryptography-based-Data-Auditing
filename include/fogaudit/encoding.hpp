// Data file layout (manuscript Section 4.1 and Phase 2).
//
// F = {F_1, ..., F_n}, F_i = {f_i1, ..., f_is}, with every sector f_ij in Z_p.
// A sector is stored as Group::sectorBytes() raw bytes (31 bytes for P-256),
// which is the widest byte string guaranteed to be smaller than p. Indices in
// code are 0-based: block i in code is block i+1 in the manuscript, and
// sector j in code is sector j+1 (so its tag weight is alpha^(j+1)).
#pragma once

#include "fogaudit/group.hpp"

#include <cryptopp/cryptlib.h>

#include <cstdint>
#include <string>

namespace fogaudit {

class DataFile {
public:
    DataFile() = default;
    DataFile(std::uint32_t n, std::uint32_t s, std::size_t sector_bytes,
             std::uint64_t original_length, Bytes raw);

    // Split arbitrary bytes into n blocks of s sectors, zero-padding the tail.
    static DataFile fromBytes(const Bytes& data, std::uint32_t s, std::size_t sector_bytes);
    // n*s uniformly random full-width sectors (experiments; see docs/ASSUMPTIONS.md).
    static DataFile random(std::uint32_t n, std::uint32_t s, std::size_t sector_bytes,
                           CryptoPP::RandomNumberGenerator& rng);

    std::uint32_t n() const { return n_; }
    std::uint32_t s() const { return s_; }
    std::size_t sectorBytes() const { return sector_bytes_; }
    std::uint64_t originalLength() const { return original_length_; }
    // Size of the stored, padded file: n * s * sectorBytes.
    std::uint64_t storedBytes() const { return raw_.size(); }

    const std::uint8_t* sectorPtr(std::uint32_t i, std::uint32_t j) const;
    std::uint8_t* sectorPtr(std::uint32_t i, std::uint32_t j);
    Integer sector(std::uint32_t i, std::uint32_t j) const;  // f_ij as an integer < p

    const Bytes& raw() const { return raw_; }
    Bytes toOriginalBytes() const;  // strips padding

private:
    std::uint32_t n_ = 0, s_ = 0;
    std::size_t sector_bytes_ = 0;
    std::uint64_t original_length_ = 0;
    Bytes raw_;
};

}  // namespace fogaudit
