#include "fogaudit/util.hpp"

#include <sys/resource.h>
#include <sys/stat.h>

#include <fstream>
#include <iterator>
#include <stdexcept>

namespace fogaudit {

Bytes readFile(const std::string& path) {
    std::ifstream in(path, std::ios::binary);
    if (!in) throw std::runtime_error("cannot open " + path);
    return Bytes(std::istreambuf_iterator<char>(in), std::istreambuf_iterator<char>());
}

void writeFile(const std::string& path, const Bytes& data, bool secret) {
    {
        std::ofstream out(path, std::ios::binary | std::ios::trunc);
        if (!out) throw std::runtime_error("cannot write " + path);
        out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
        if (!out) throw std::runtime_error("write failed for " + path);
    }
    if (secret) ::chmod(path.c_str(), S_IRUSR | S_IWUSR);
}

std::string toHex(const std::uint8_t* p, std::size_t n) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(2 * n);
    for (std::size_t i = 0; i < n; ++i) { s.push_back(d[p[i] >> 4]); s.push_back(d[p[i] & 15]); }
    return s;
}

Bytes fromHex(const std::string& hex) {
    if (hex.size() % 2) throw std::invalid_argument("odd-length hex string");
    auto nib = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        throw std::invalid_argument("invalid hex digit");
    };
    Bytes out(hex.size() / 2);
    for (std::size_t i = 0; i < out.size(); ++i)
        out[i] = static_cast<std::uint8_t>(nib(hex[2 * i]) << 4 | nib(hex[2 * i + 1]));
    return out;
}

double detectionProbability(std::uint64_t n, std::uint64_t x, std::uint64_t C) {
    if (C > n || x > n) throw std::invalid_argument("invalid detection parameters");
    if (x == 0) return 0.0;
    if (C + x > n) return 1.0;
    // prod_{k=0}^{C-1} (n-x-k)/(n-k)
    double miss = 1.0;
    for (std::uint64_t k = 0; k < C; ++k)
        miss *= static_cast<double>(n - x - k) / static_cast<double>(n - k);
    return 1.0 - miss;
}

long peakRssKb() {
    struct rusage ru {};
    getrusage(RUSAGE_SELF, &ru);
    return ru.ru_maxrss;  // kilobytes on Linux
}

}  // namespace fogaudit
