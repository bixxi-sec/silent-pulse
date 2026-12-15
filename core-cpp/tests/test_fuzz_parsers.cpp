#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <vector>

#include "silent_pulse/dna/profiler.hpp"
#include "silent_pulse/net/packet.hpp"
#include "silent_pulse/recon/fingerprint.hpp"
#include "silent_pulse/recon/tls_ja3.hpp"

namespace {

struct XorShift64 {
    std::uint64_t state{0x123456789abcdef0ULL};

    std::uint64_t next() noexcept {
        std::uint64_t x = state;
        x ^= x << 13U;
        x ^= x >> 7U;
        x ^= x << 17U;
        state = x;
        return x;
    }
};

}  // namespace

int main() {
    XorShift64 prng{};
    silent_pulse::dna::NetworkDnaProfiler profiler(512);
    std::vector<std::byte> buf(300);

    constexpr std::size_t kIterations = 50000;
    for (std::size_t i = 0; i < kIterations; ++i) {
        const std::size_t len = static_cast<std::size_t>(prng.next() % buf.size());
        for (std::size_t j = 0; j < len; ++j) {
            buf[j] = static_cast<std::byte>(prng.next() & 0xFFU);
        }

        // Bias some frames toward IPv4 / IPv6 / TLS / QUIC / DNS headers to exercise deep branches
        if (len >= 14 && (i % 4U == 0U)) {
            buf[12] = std::byte{0x08};
            buf[13] = std::byte{0x00};
        } else if (len >= 14 && (i % 4U == 1U)) {
            buf[12] = std::byte{0x86};
            buf[13] = std::byte{0xdd};
        }

        const std::span<const std::byte> view(buf.data(), len);
        if (const auto pkt = silent_pulse::net::parse_packet(view)) {
            profiler.observe(*pkt, static_cast<std::uint64_t>(i) * 1000ULL);
        }

        // Exercise standalone application-layer parsers on arbitrary mutated bytes
        (void)silent_pulse::recon::parse_tls_client_hello(view);
        (void)silent_pulse::net::parse_dns_query(view);
        (void)silent_pulse::net::parse_quic_long_header(view);
        (void)silent_pulse::recon::parse_tcp_options(view);
    }

    const std::string json = profiler.to_json();
    assert(!json.empty());
    std::cout << "[PASS] C++ 50,000-packet parser fuzz stress test passed (0 crashes).\n";
    return 0;
}
