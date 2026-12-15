#include <cassert>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <vector>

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

void test_ethernet_ipv4_tcp_syn() {
    // Handcrafted Ethernet II + IPv4 (20B) + TCP SYN (28B with 8B options) + 4B Ethernet trailer padding
    const auto frame = to_bytes({
        // Ethernet II (14 bytes)
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,  // Dst MAC
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,  // Src MAC
        0x08, 0x00,                          // EtherType: IPv4

        // IPv4 Header (20 bytes)
        0x45, 0x00,                          // Version=4, IHL=5 (20B), DSCP/ECN=0
        0x00, 0x30,                          // Total Length = 48 (20 IP + 28 TCP)
        0x12, 0x34,                          // Identification
        0x40, 0x00,                          // Flags=DF (0x2), Frag Offset=0
        0x40,                                // TTL = 64 (Linux-like)
        0x06,                                // Protocol = TCP (6)
        0x00, 0x00,                          // Checksum (placeholder)
        0xc0, 0xa8, 0x01, 0x0a,              // Src IP: 192.168.1.10
        0x0a, 0x00, 0x00, 0x01,              // Dst IP: 10.0.0.1

        // TCP Header (28 bytes: 20B base + 8B options)
        0xd4, 0x31,                          // Src Port: 54321
        0x01, 0xbb,                          // Dst Port: 443
        0x01, 0x02, 0x03, 0x04,              // Seq Num
        0x00, 0x00, 0x00, 0x00,              // Ack Num
        0x70,                                // Data Offset = 7 (28 bytes)
        0x02,                                // Flags = SYN
        0xfa, 0xf0,                          // Window Size = 64240
        0x00, 0x00,                          // Checksum
        0x00, 0x00,                          // Urgent Ptr
        // TCP Options (8 bytes): MSS=1460 (02 04 05 b4), NOP (01), WScale=7 (03 03 07)
        0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x07,

        // Trailing Ethernet padding (should be excluded by IPv4 total_length)
        0x00, 0x00, 0x00, 0x00,
    });

    const auto pkt = silent_pulse::net::parse_packet(frame);
    assert(pkt.has_value());
    assert(pkt->raw_length == frame.size());
    assert(silent_pulse::net::format_mac(pkt->ethernet.dst_mac) == "aa:bb:cc:dd:ee:ff");
    assert(silent_pulse::net::format_mac(pkt->ethernet.src_mac) == "11:22:33:44:55:66");
    assert(!pkt->ethernet.vlan_tci.has_value());

    assert(pkt->ipv4.has_value());
    assert(pkt->ipv4->version == 4);
    assert(pkt->ipv4->ihl_bytes == 20);
    assert(pkt->ipv4->total_length == 48);
    assert(pkt->ipv4->ttl == 64);
    assert(pkt->ipv4->protocol == 6);
    assert(silent_pulse::net::format_ipv4(pkt->ipv4->src_ip) == "192.168.1.10");
    assert(silent_pulse::net::format_ipv4(pkt->ipv4->dst_ip) == "10.0.0.1");

    assert(pkt->tcp.has_value());
    assert(!pkt->udp.has_value());
    assert(pkt->tcp->src_port == 54321);
    assert(pkt->tcp->dst_port == 443);
    assert(pkt->tcp->seq_num == 0x01020304U);
    assert(pkt->tcp->data_offset_bytes == 28);
    assert(pkt->tcp->syn());
    assert(!pkt->tcp->ack());
    assert(pkt->tcp->window_size == 64240);
    assert(pkt->tcp->options.size() == 8);
    assert(pkt->tcp->payload.empty());
}

void test_vlan_ipv4_udp_payload() {
    // Ethernet II + 802.1Q VLAN (4B) + IPv4 (20B) + UDP (8B) + "PING" (4B)
    const auto frame = to_bytes({
        // Ethernet II + 802.1Q
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb,
        0x81, 0x00,              // 802.1Q Tag
        0x00, 0x64,              // VLAN ID = 100
        0x08, 0x00,              // EtherType: IPv4

        // IPv4 Header (20 bytes)
        0x45, 0x00,
        0x00, 0x20,              // Total Length = 32 (20 IP + 8 UDP + 4 payload)
        0x00, 0x01,
        0x00, 0x00,
        0x80,                    // TTL = 128 (Windows-like)
        0x11,                    // Protocol = UDP (17)
        0x00, 0x00,
        0x7f, 0x00, 0x00, 0x01,  // 127.0.0.1
        0x7f, 0x00, 0x00, 0x01,  // 127.0.0.1

        // UDP Header (8 bytes)
        0x13, 0x88,              // Src Port: 5000
        0x00, 0x35,              // Dst Port: 53 (DNS)
        0x00, 0x0c,              // Length = 12 (8 + 4)
        0x00, 0x00,

        // Payload: "PING"
        'P', 'I', 'N', 'G',
    });

    const auto pkt = silent_pulse::net::parse_packet(frame);
    assert(pkt.has_value());
    assert(pkt->ethernet.vlan_tci.has_value());
    assert(*pkt->ethernet.vlan_tci == 0x0064U);

    assert(pkt->ipv4.has_value());
    assert(pkt->ipv4->ttl == 128);
    assert(pkt->udp.has_value());
    assert(!pkt->tcp.has_value());
    assert(pkt->udp->src_port == 5000);
    assert(pkt->udp->dst_port == 53);
    assert(pkt->udp->length == 12);
    assert(pkt->udp->payload.size() == 4);
    assert(static_cast<char>(pkt->udp->payload[0]) == 'P');
    assert(static_cast<char>(pkt->udp->payload[3]) == 'G');
}

void test_malformed_frames() {
    // Truncated Ethernet (< 14 bytes)
    const auto short_eth = to_bytes({0x01, 0x02, 0x03});
    assert(!silent_pulse::net::parse_ethernet(short_eth).has_value());

    // Invalid IPv4 version (version = 6)
    std::vector<std::byte> bad_ip(20, std::byte{0});
    bad_ip[0] = std::byte{0x65};
    assert(!silent_pulse::net::parse_ipv4(bad_ip).has_value());

    // Truncated TCP (< 20 bytes)
    std::vector<std::byte> short_tcp(10, std::byte{0});
    assert(!silent_pulse::net::parse_tcp(short_tcp).has_value());

    // Invalid UDP length (< 8)
    const auto bad_udp = to_bytes({0x00, 0x50, 0x00, 0x50, 0x00, 0x04, 0x00, 0x00});
    assert(!silent_pulse::net::parse_udp(bad_udp).has_value());
}

}  // namespace

int main() {
    test_ethernet_ipv4_tcp_syn();
    test_vlan_ipv4_udp_payload();
    test_malformed_frames();
    std::cout << "[PASS] All Phase 1.2 packet parser tests passed.\n";
    return 0;
}
