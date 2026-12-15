#include <chrono>
#include <cstddef>
#include <cstdint>
#include <iomanip>
#include <iostream>
#include <vector>

#include "silent_pulse/dna/profiler.hpp"
#include "silent_pulse/net/packet.hpp"

int main() {
    // 74-byte Ethernet + IPv4 + Linux TCP SYN frame
    const std::initializer_list<std::uint8_t> raw = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x3c, 0x10, 0x01, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0x0a, 0x00, 0x00, 0x0a,
        0x0a, 0x00, 0x00, 0x01,
        0xc3, 0x50, 0x01, 0xbb,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0xa0, 0x02, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x04, 0x05, 0xb4, 0x04, 0x02,
        0x08, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x01, 0x03, 0x03, 0x07,
    };

    std::vector<std::byte> frame;
    frame.reserve(raw.size());
    for (std::uint8_t b : raw) {
        frame.push_back(static_cast<std::byte>(b));
    }

    constexpr std::size_t kParseIters = 1000000;
    std::uint64_t sink = 0;

    const auto t0 = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < kParseIters; ++i) {
        const auto pkt = silent_pulse::net::parse_packet(frame);
        if (pkt && pkt->tcp) {
            sink += pkt->tcp->window_size;
        }
    }
    const auto t1 = std::chrono::steady_clock::now();
    const double parse_sec = std::chrono::duration<double>(t1 - t0).count();
    const double mpps = (static_cast<double>(kParseIters) / parse_sec) / 1e6;
    const double gbps = (static_cast<double>(kParseIters * frame.size() * 8) / parse_sec) / 1e9;

    // Benchmark full parser + NetworkDnaProfiler rolling-window ingestion
    constexpr std::size_t kProfIters = 100000;
    silent_pulse::dna::NetworkDnaProfiler profiler(4096);
    const auto t2 = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < kProfIters; ++i) {
        if (const auto pkt = silent_pulse::net::parse_packet(frame)) {
            profiler.observe(*pkt, static_cast<std::uint64_t>(i) * 100ULL);
        }
    }
    const auto t3 = std::chrono::steady_clock::now();
    const double prof_sec = std::chrono::duration<double>(t3 - t2).count();
    const double kpps = (static_cast<double>(kProfIters) / prof_sec) / 1e3;

    std::cout << "=== Silent-Pulse C++20 Parser & Profiler Benchmark ===\n";
    std::cout << std::fixed << std::setprecision(2);
    std::cout << "Zero-Copy L2->L4 Parse : " << mpps << " Mpps  (" << gbps << " Gbps @ 74B frames, sink=" << (sink & 1U) << ")\n";
    std::cout << "Parse + OS/DNA Observe : " << kpps << " kpps  (" << profiler.snapshot().total_packets << " pkts observed)\n";
    return 0;
}
