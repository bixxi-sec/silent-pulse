#include "silent_pulse/net/live_capture.hpp"

#if defined(__linux__)
#include <arpa/inet.h>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <linux/if_ether.h>
#include <linux/if_packet.h>
#include <net/if.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include <vector>
#endif

namespace silent_pulse::net {

bool LiveCapture::capture(
    const LiveCaptureConfig& cfg,
    const FrameCallback& on_frame,
    std::string& error_out) {
#if defined(__linux__)
    if (cfg.interface_name.empty()) {
        error_out = "Network interface name cannot be empty.";
        return false;
    }

    const int fd = ::socket(AF_PACKET, SOCK_RAW, htons(ETH_P_ALL));
    if (fd < 0) {
        error_out = std::string("socket(AF_PACKET) failed (try running with sudo): ") +
                    std::strerror(errno);
        return false;
    }

    const unsigned int if_idx = ::if_nametoindex(cfg.interface_name.c_str());
    if (if_idx == 0) {
        error_out = "Unknown network interface: " + cfg.interface_name;
        ::close(fd);
        return false;
    }

    sockaddr_ll sll{};
    sll.sll_family = AF_PACKET;
    sll.sll_protocol = htons(ETH_P_ALL);
    sll.sll_ifindex = static_cast<int>(if_idx);

    if (::bind(fd, reinterpret_cast<const sockaddr*>(&sll), sizeof(sll)) < 0) {
        error_out = std::string("bind(AF_PACKET) failed: ") + std::strerror(errno);
        ::close(fd);
        return false;
    }

    // 1-second receive timeout so we can check total capture deadline cleanly
    timeval tv{};
    tv.tv_sec = 1;
    tv.tv_usec = 0;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));

    std::vector<std::byte> buf(65536);
    std::size_t captured = 0;
    const auto start = std::chrono::steady_clock::now();

    while (captured < cfg.max_packets) {
        const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now() - start);
        if (cfg.timeout_sec > 0 && elapsed.count() >= static_cast<long long>(cfg.timeout_sec)) {
            break;
        }

        const ssize_t n = ::recv(fd, buf.data(), buf.size(), 0);
        if (n < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR) {
                continue;
            }
            error_out = std::string("recv(AF_PACKET) failed: ") + std::strerror(errno);
            ::close(fd);
            return false;
        }
        if (n == 0) {
            continue;
        }

        const auto now_us = static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::microseconds>(
                std::chrono::steady_clock::now().time_since_epoch())
                .count());

        on_frame(std::span<const std::byte>(buf.data(), static_cast<std::size_t>(n)), now_us);
        ++captured;
    }

    ::close(fd);
    return true;
#else
    (void)cfg;
    (void)on_frame;
    error_out = "Live AF_PACKET raw socket capture is supported on Linux (use --pcap <file.pcap> on Windows).";
    return false;
#endif
}

}  // namespace silent_pulse::net
