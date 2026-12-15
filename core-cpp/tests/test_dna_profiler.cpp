#include <cassert>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <vector>

#include "silent_pulse/dna/profiler.hpp"
#include "silent_pulse/net/packet.hpp"

namespace {

std::vector<std::byte> to_bytes(std::initializer_list<std::uint8_t> list) {
    std::vector<std::byte> out;
    out.reserve(list.size());
    for (std::uint8_t b : list) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

std::vector<std::byte> make_linux_syn_frame() {
    // 14B Eth + 20B IPv4 + 40B TCP (20B base + 20B Linux options) = 74 bytes
    return to_bytes({
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,

        0x45, 0x00, 0x00, 0x3c,  // Total len = 60 (20 IP + 40 TCP)
        0x11, 0x11, 0x40, 0x00,  // DF=1
        0x40, 0x06, 0x00, 0x00,  // TTL=64, TCP
        0xc0, 0xa8, 0x0a, 0x14,  // 192.168.10.20
        0xc0, 0xa8, 0x0a, 0x01,  // 192.168.10.1

        0xc3, 0x50, 0x01, 0xbb,  // 50000 -> 443
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x00,
        0xa0, 0x02, 0xfa, 0xf0,  // DataOffset=10 (40B), SYN, Win=64240
        0x00, 0x00, 0x00, 0x00,
        // Linux TCP Options: MSS(1460), SACK_PERM, TS, NOP, WSCALE(7)
        0x02, 0x04, 0x05, 0xb4,
        0x04, 0x02,
        0x08, 0x0a, 0x01, 0x02, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
        0x01,
        0x03, 0x03, 0x07,
    });
}

std::vector<std::byte> make_tls_client_hello_frame() {
    // Build minimal TLS ClientHello with SNI="api.lab.local"
    std::vector<std::uint8_t> body;
    auto push_u16 = [](std::vector<std::uint8_t>& v, std::uint16_t val) {
        v.push_back(static_cast<std::uint8_t>((val >> 8U) & 0xFFU));
        v.push_back(static_cast<std::uint8_t>(val & 0xFFU));
    };

    push_u16(body, 0x0303);  // TLS 1.2
    for (int i = 0; i < 32; ++i) {
        body.push_back(static_cast<std::uint8_t>(i));
    }
    body.push_back(0x00);  // Session ID len
    push_u16(body, 2);     // Cipher suites len
    push_u16(body, 0x1301);
    body.push_back(0x01);  // Compression len
    body.push_back(0x00);

    std::vector<std::uint8_t> exts;
    const std::string host = "api.lab.local";
    push_u16(exts, 0x0000);
    push_u16(exts, static_cast<std::uint16_t>(host.size() + 5));
    push_u16(exts, static_cast<std::uint16_t>(host.size() + 3));
    exts.push_back(0x00);
    push_u16(exts, static_cast<std::uint16_t>(host.size()));
    for (char c : host) {
        exts.push_back(static_cast<std::uint8_t>(c));
    }
    push_u16(body, static_cast<std::uint16_t>(exts.size()));
    body.insert(body.end(), exts.begin(), exts.end());

    const std::size_t hs_total = 4 + body.size();
    std::vector<std::uint8_t> tls_rec;
    tls_rec.push_back(0x16);
    tls_rec.push_back(0x03);
    tls_rec.push_back(0x01);
    push_u16(tls_rec, static_cast<std::uint16_t>(hs_total));
    tls_rec.push_back(0x01);
    tls_rec.push_back(static_cast<std::uint8_t>((body.size() >> 16U) & 0xFFU));
    tls_rec.push_back(static_cast<std::uint8_t>((body.size() >> 8U) & 0xFFU));
    tls_rec.push_back(static_cast<std::uint8_t>(body.size() & 0xFFU));
    tls_rec.insert(tls_rec.end(), body.begin(), body.end());

    const auto ip_total_len = static_cast<std::uint16_t>(20 + 20 + tls_rec.size());
    std::vector<std::uint8_t> raw = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,

        0x45, 0x00,
        static_cast<std::uint8_t>((ip_total_len >> 8U) & 0xFFU),
        static_cast<std::uint8_t>(ip_total_len & 0xFFU),
        0x11, 0x12, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0xc0, 0xa8, 0x0a, 0x14,  // 192.168.10.20
        0xc0, 0xa8, 0x0a, 0x01,

        0xc3, 0x50, 0x01, 0xbb,
        0x00, 0x00, 0x00, 0x02,
        0x00, 0x00, 0x00, 0x01,
        0x50, 0x18, 0xfa, 0xf0,  // DataOffset=5 (20B), PSH+ACK
        0x00, 0x00, 0x00, 0x00,
    };
    raw.insert(raw.end(), tls_rec.begin(), tls_rec.end());

    std::vector<std::byte> out;
    out.reserve(raw.size());
    for (std::uint8_t b : raw) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

std::vector<std::byte> make_udp_frame() {
    // 14B Eth + 20B IPv4 + 8B UDP + 18B payload = 60 bytes
    return to_bytes({
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x08, 0x00,

        0x45, 0x00, 0x00, 0x2e,  // Total len = 46 (20 IP + 26 UDP)
        0x00, 0x01, 0x00, 0x00,
        0x80, 0x11, 0x00, 0x00,  // TTL=128, UDP
        0xc0, 0xa8, 0x0a, 0x15,  // 192.168.10.21
        0xc0, 0xa8, 0x0a, 0x01,

        0xd0, 0x01, 0x00, 0x35,  // 53249 -> 53
        0x00, 0x1a, 0x00, 0x00,  // UDP len = 26
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
    });
}

void test_network_dna_profiler() {
    silent_pulse::dna::NetworkDnaProfiler profiler;

    const auto f1 = make_linux_syn_frame();         // 74 bytes
    const auto f2 = make_tls_client_hello_frame();  // 126 bytes
    const auto f3 = make_udp_frame();               // 60 bytes

    const auto p1 = silent_pulse::net::parse_packet(f1);
    const auto p2 = silent_pulse::net::parse_packet(f2);
    const auto p3 = silent_pulse::net::parse_packet(f3);
    assert(p1 && p2 && p3);

    profiler.observe(*p1, 1000000ULL);  // t = 1.000s
    profiler.observe(*p2, 1015000ULL);  // delta = 15,000 us (15 ms)
    profiler.observe(*p3, 1045000ULL);  // delta = 30,000 us (30 ms)

    const auto snap = profiler.snapshot();
    assert(snap.total_packets == 3);
    assert(snap.tcp_packets == 2);
    assert(snap.udp_packets == 1);
    assert(snap.other_packets == 0);
    assert(snap.total_bytes == f1.size() + f2.size() + f3.size());

    // Packet size stats
    assert(snap.packet_size_bytes.count == 3);
    assert(snap.packet_size_bytes.min == 60.0);
    assert(snap.packet_size_bytes.max == static_cast<double>(f2.size()));
    assert(snap.packet_size_bytes.p50 == 74.0);

    // Inter-arrival time stats: {15000, 30000} -> mean=22500, p50=22500
    assert(snap.inter_arrival_us.count == 2);
    assert(snap.inter_arrival_us.min == 15000.0);
    assert(snap.inter_arrival_us.max == 30000.0);
    assert(std::abs(snap.inter_arrival_us.mean - 22500.0) < 1e-6);

    // Hosts correlation (sorted by IP: 192.168.10.20, 192.168.10.21)
    assert(snap.hosts.size() == 2);
    assert(snap.hosts[0].ip == "192.168.10.20");
    assert(snap.hosts[0].os_family == silent_pulse::recon::OsFamily::kLinux);
    assert(snap.hosts[0].packet_count == 2);
    assert(snap.hosts[0].ja3_hashes.size() == 1);
    assert(snap.hosts[0].observed_snis.size() == 1);
    assert(snap.hosts[0].observed_snis[0] == "api.lab.local");

    assert(snap.hosts[1].ip == "192.168.10.21");
    assert(snap.hosts[1].packet_count == 1);

    // Empirical 21-point quantiles & directional DNA checks
    assert(snap.packet_size_quantiles.size() == 21);
    assert(snap.inter_arrival_us_quantiles.size() == 21);
    assert(snap.directional.outbound_size_bytes.count == 3);

    // JSON export sanity checks
    const std::string json = profiler.to_json();
    assert(json.find("\"schema_version\": \"2.0\"") != std::string::npos);
    assert(json.find("\"packet_size_quantiles\"") != std::string::npos);
    assert(json.find("\"directional_dna\"") != std::string::npos);
    assert(json.find("\"total_packets\": 3") != std::string::npos);
    assert(json.find("\"os_family\": \"Linux\"") != std::string::npos);
    assert(json.find("\"api.lab.local\"") != std::string::npos);

    // Rolling window eviction test (capacity = 2 keeps only latest 2 samples)
    silent_pulse::dna::NetworkDnaProfiler rolling(2);
    rolling.observe(*p1, 1000ULL);
    rolling.observe(*p2, 2000ULL);
    rolling.observe(*p3, 3000ULL);
    const auto rsnap = rolling.snapshot();
    assert(rsnap.total_packets == 3);
    assert(rsnap.packet_size_bytes.count == 2);
}

}  // namespace

int main() {
    test_network_dna_profiler();
    std::cout << "[PASS] network DNA profiler tests passed.\n";
    return 0;
}
