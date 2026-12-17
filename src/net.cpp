#include "fogaudit/net.hpp"

#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <stdexcept>
#include <string>

namespace fogaudit {
namespace {

void writeAll(int fd, const std::uint8_t* p, std::size_t n) {
    while (n > 0) {
        const ssize_t w = ::send(fd, p, n, MSG_NOSIGNAL);
        if (w < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("send: ") + std::strerror(errno));
        }
        p += w;
        n -= static_cast<std::size_t>(w);
    }
}

// Returns bytes read; fewer than n only on orderly close.
std::size_t readAll(int fd, std::uint8_t* p, std::size_t n) {
    std::size_t got = 0;
    while (got < n) {
        const ssize_t r = ::recv(fd, p + got, n - got, 0);
        if (r < 0) {
            if (errno == EINTR) continue;
            throw std::runtime_error(std::string("recv: ") + std::strerror(errno));
        }
        if (r == 0) break;
        got += static_cast<std::size_t>(r);
    }
    return got;
}

}  // namespace

Connection::~Connection() {
    if (fd_ >= 0) ::close(fd_);
}

Connection& Connection::operator=(Connection&& o) noexcept {
    if (this != &o) {
        if (fd_ >= 0) ::close(fd_);
        fd_ = o.fd_;
        sent_ = o.sent_;
        received_ = o.received_;
        o.fd_ = -1;
    }
    return *this;
}

void Connection::sendFrame(const Bytes& payload) {
    if (payload.size() > kMaxFrameBytes) throw std::invalid_argument("frame too large");
    std::uint8_t hdr[4];
    const std::uint32_t len = static_cast<std::uint32_t>(payload.size());
    for (int i = 0; i < 4; ++i) hdr[i] = static_cast<std::uint8_t>(len >> (24 - 8 * i));
    writeAll(fd_, hdr, 4);
    writeAll(fd_, payload.data(), payload.size());
    sent_ += 4 + payload.size();
}

bool Connection::recvFrame(Bytes& payload) {
    std::uint8_t hdr[4];
    const std::size_t h = readAll(fd_, hdr, 4);
    if (h == 0) return false;
    if (h < 4) throw std::runtime_error("connection closed inside frame header");
    std::uint32_t len = 0;
    for (int i = 0; i < 4; ++i) len = (len << 8) | hdr[i];
    if (len > kMaxFrameBytes) throw std::runtime_error("incoming frame too large");
    payload.assign(len, 0);
    if (readAll(fd_, payload.data(), len) != len) throw std::runtime_error("connection closed inside frame");
    received_ += 4 + static_cast<std::uint64_t>(len);
    return true;
}

Connection connectTo(const std::string& host, std::uint16_t port) {
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    const std::string ps = std::to_string(port);
    if (int rc = ::getaddrinfo(host.c_str(), ps.c_str(), &hints, &res); rc != 0)
        throw std::runtime_error(std::string("getaddrinfo: ") + ::gai_strerror(rc));
    int fd = -1;
    for (addrinfo* a = res; a; a = a->ai_next) {
        fd = ::socket(a->ai_family, a->ai_socktype, a->ai_protocol);
        if (fd < 0) continue;
        if (::connect(fd, a->ai_addr, a->ai_addrlen) == 0) break;
        ::close(fd);
        fd = -1;
    }
    ::freeaddrinfo(res);
    if (fd < 0) throw std::runtime_error("cannot connect to " + host + ":" + ps);
    return Connection(fd);
}

Listener::Listener(std::uint16_t port) {
    fd_ = ::socket(AF_INET, SOCK_STREAM, 0);
    if (fd_ < 0) throw std::runtime_error("socket failed");
    int one = 1;
    ::setsockopt(fd_, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(port);
    if (::bind(fd_, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0 || ::listen(fd_, 8) != 0) {
        ::close(fd_);
        throw std::runtime_error(std::string("bind/listen: ") + std::strerror(errno));
    }
    socklen_t len = sizeof(addr);
    ::getsockname(fd_, reinterpret_cast<sockaddr*>(&addr), &len);
    port_ = ntohs(addr.sin_port);
}

Listener::~Listener() {
    if (fd_ >= 0) ::close(fd_);
}

Connection Listener::accept() {
    for (;;) {
        const int c = ::accept(fd_, nullptr, nullptr);
        if (c >= 0) return Connection(c);
        if (errno != EINTR) throw std::runtime_error(std::string("accept: ") + std::strerror(errno));
    }
}

}  // namespace fogaudit
