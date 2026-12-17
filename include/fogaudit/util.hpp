#pragma once

#include "fogaudit/group.hpp"

#include <chrono>
#include <string>

namespace fogaudit {

Bytes readFile(const std::string& path);
// mode 0600 when secret is true
void writeFile(const std::string& path, const Bytes& data, bool secret = false);

std::string toHex(const std::uint8_t* p, std::size_t n);
Bytes fromHex(const std::string& hex);

// Probability that a challenge of C distinct blocks, drawn uniformly without
// replacement from n blocks, hits at least one of x corrupted blocks:
// 1 - C(n-x, C) / C(n, C)  (hypergeometric; Ateniese et al. [6]).
double detectionProbability(std::uint64_t n, std::uint64_t x, std::uint64_t C);

// Peak resident set size of this process in kilobytes (getrusage).
long peakRssKb();

class Stopwatch {
public:
    Stopwatch() : t0_(std::chrono::steady_clock::now()) {}
    void reset() { t0_ = std::chrono::steady_clock::now(); }
    double ms() const {
        return std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0_).count();
    }

private:
    std::chrono::steady_clock::time_point t0_;
};

}  // namespace fogaudit
