// Minimal TCP transport for running the Auditor and the Auditee on separate
// machines (e.g. a laptop and a Raspberry Pi). Each frame is a 4-byte
// big-endian length followed by one encoded message from messages.hpp.
// The channel is plain TCP: the manuscript does not specify transport
// security, and none is added here (see docs/ASSUMPTIONS.md).
#pragma once

#include "fogaudit/group.hpp"

#include <cstdint>
#include <string>

namespace fogaudit {

constexpr std::uint32_t kMaxFrameBytes = 64u << 20;  // 64 MiB

class Connection {
public:
    explicit Connection(int fd = -1) : fd_(fd) {}
    ~Connection();
    Connection(Connection&& o) noexcept : fd_(o.fd_) { o.fd_ = -1; }
    Connection& operator=(Connection&& o) noexcept;
    Connection(const Connection&) = delete;
    Connection& operator=(const Connection&) = delete;

    void sendFrame(const Bytes& payload);
    // Returns false on orderly close before a frame starts.
    bool recvFrame(Bytes& payload);
    std::uint64_t bytesSent() const { return sent_; }
    std::uint64_t bytesReceived() const { return received_; }

private:
    int fd_;
    std::uint64_t sent_ = 0, received_ = 0;
};

Connection connectTo(const std::string& host, std::uint16_t port);

class Listener {
public:
    explicit Listener(std::uint16_t port);  // binds 0.0.0.0; port 0 = ephemeral
    ~Listener();
    Listener(const Listener&) = delete;
    Listener& operator=(const Listener&) = delete;
    Connection accept();
    std::uint16_t port() const { return port_; }

private:
    int fd_ = -1;
    std::uint16_t port_ = 0;
};

}  // namespace fogaudit
