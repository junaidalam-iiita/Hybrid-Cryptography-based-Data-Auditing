// Minimal self-contained test harness (no external test framework needed).
#pragma once

#include "fogaudit/group.hpp"

#include <cryptopp/aes.h>
#include <cryptopp/modes.h>

#include <stdexcept>

#include <cstdio>
#include <cstring>
#include <string>

namespace testing_detail {
inline int& failures() { static int f = 0; return f; }
inline int& checks() { static int c = 0; return c; }
}  // namespace testing_detail

#define CHECK(cond)                                                                    \
    do {                                                                               \
        ++testing_detail::checks();                                                    \
        if (!(cond)) {                                                                 \
            ++testing_detail::failures();                                              \
            std::fprintf(stderr, "%s:%d: CHECK failed: %s\n", __FILE__, __LINE__, #cond); \
        }                                                                              \
    } while (0)

#define CHECK_THROWS(expr)                                                             \
    do {                                                                               \
        ++testing_detail::checks();                                                    \
        bool thrown_ = false;                                                          \
        try { (void)(expr); } catch (const std::exception&) { thrown_ = true; }        \
        if (!thrown_) {                                                                \
            ++testing_detail::failures();                                              \
            std::fprintf(stderr, "%s:%d: expected exception: %s\n", __FILE__, __LINE__, #expr); \
        }                                                                              \
    } while (0)

inline int testReport(const char* name) {
    const int f = testing_detail::failures(), c = testing_detail::checks();
    std::printf("[%s] %d checks, %d failures\n", name, c, f);
    return f == 0 ? 0 : 1;
}

// Deterministic RNG (AES-256-CTR keystream) so test data are reproducible.
class DeterministicRng : public CryptoPP::RandomNumberGenerator {
public:
    explicit DeterministicRng(unsigned seed = 1) {
        std::uint8_t key[32] = {0}, iv[16] = {0};
        std::memcpy(key, &seed, sizeof(seed));
        ctr_.SetKeyWithIV(key, sizeof(key), iv, sizeof(iv));
    }
    void GenerateBlock(CryptoPP::byte* out, size_t size) override {
        if (size == 0) return;
        std::memset(out, 0, size);
        ctr_.ProcessString(out, size);
    }

private:
    CryptoPP::CTR_Mode<CryptoPP::AES>::Encryption ctr_;
};
