#include "fogaudit/encoding.hpp"

#include <stdexcept>

namespace fogaudit {

DataFile::DataFile(std::uint32_t n, std::uint32_t s, std::size_t sector_bytes,
                   std::uint64_t original_length, Bytes raw)
    : n_(n), s_(s), sector_bytes_(sector_bytes), original_length_(original_length),
      raw_(std::move(raw)) {
    if (n_ == 0 || s_ == 0 || sector_bytes_ == 0)
        throw std::invalid_argument("n, s and sector size must be positive");
    if (raw_.size() != static_cast<std::uint64_t>(n_) * s_ * sector_bytes_)
        throw std::invalid_argument("raw size does not match n*s*sector_bytes");
    if (original_length_ > raw_.size())
        throw std::invalid_argument("original length exceeds stored size");
}

DataFile DataFile::fromBytes(const Bytes& data, std::uint32_t s, std::size_t sector_bytes) {
    if (s == 0 || sector_bytes == 0) throw std::invalid_argument("s and sector size must be positive");
    const std::uint64_t block_bytes = static_cast<std::uint64_t>(s) * sector_bytes;
    std::uint64_t n = (data.size() + block_bytes - 1) / block_bytes;
    if (n == 0) n = 1;
    if (n > 0xFFFFFFFFull) throw std::invalid_argument("file too large");
    Bytes raw(n * block_bytes, 0);
    std::copy(data.begin(), data.end(), raw.begin());
    return DataFile(static_cast<std::uint32_t>(n), s, sector_bytes, data.size(), std::move(raw));
}

DataFile DataFile::random(std::uint32_t n, std::uint32_t s, std::size_t sector_bytes,
                          CryptoPP::RandomNumberGenerator& rng) {
    Bytes raw(static_cast<std::uint64_t>(n) * s * sector_bytes);
    rng.GenerateBlock(raw.data(), raw.size());
    const std::uint64_t len = raw.size();
    return DataFile(n, s, sector_bytes, len, std::move(raw));
}

const std::uint8_t* DataFile::sectorPtr(std::uint32_t i, std::uint32_t j) const {
    return raw_.data() + (static_cast<std::uint64_t>(i) * s_ + j) * sector_bytes_;
}

std::uint8_t* DataFile::sectorPtr(std::uint32_t i, std::uint32_t j) {
    return raw_.data() + (static_cast<std::uint64_t>(i) * s_ + j) * sector_bytes_;
}

Integer DataFile::sector(std::uint32_t i, std::uint32_t j) const {
    return Integer(sectorPtr(i, j), sector_bytes_);
}

Bytes DataFile::toOriginalBytes() const {
    return Bytes(raw_.begin(), raw_.begin() + static_cast<std::ptrdiff_t>(original_length_));
}

}  // namespace fogaudit
