#include <cassert>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>

#include "silent_pulse/dna/profiler.hpp"
#include "silent_pulse/net/packet.hpp"
#include "silent_pulse/net/pcap_reader.hpp"

namespace {

void write_u16_le(std::ofstream& out, std::uint16_t v) {
    const char b[2] = {static_cast<char>(v & 0xFFU), static_cast<char>((v >> 8U) & 0xFFU)};
    out.write(b, 2);
}

void write_u32_le(std::ofstream& out, std::uint32_t v) {
    const char b[4] = {
        static_cast<char>(v & 0xFFU),
        static_cast<char>((v >> 8U) & 0xFFU),
        static_cast<char>((v >> 16U) & 0xFFU),
        static_cast<char>((v >> 24U) & 0xFFU),
    };
    out.write(b, 4);
}

void write_pcap_record(
    std::ofstream& out,
    std::uint32_t ts_sec,
    std::uint32_t ts_usec,
    const std::vector<std::uint8_t>& frame) {
    write_u32_le(out, ts_sec);
    write_u32_le(out, ts_usec);
    write_u32_le(out, static_cast<std::uint32_t>(frame.size()));
    write_u32_le(out, static_cast<std::uint32_t>(frame.size()));
    out.write(reinterpret_cast<const char*>(frame.data()), static_cast<std::streamsize>(frame.size()));
}

void test_pcap_roundtrip_into_dna_profiler() {
    const std::string tmp_path = "test_capture_tmp.pcap";

    // Build a valid libpcap file with 2 Ethernet+IPv4+TCP frames
    {
        std::ofstream out(tmp_path, std::ios::binary | std::ios::trunc);
        assert(out.is_open());

        // Global header (24 bytes): little-endian microsecond PCAP, Ethernet link type (1)
        write_u32_le(out, 0xa1b2c3d4U);
        write_u16_le(out, 2);
        write_u16_le(out, 4);
        write_u32_le(out, 0);
        write_u32_le(out, 0);
        write_u32_le(out, 65535);
        write_u32_le(out, silent_pulse::net::kPcapLinkTypeEthernet);

        // Frame 1: Linux TCP SYN (74 bytes)
        const std::vector<std::uint8_t> linux_syn = {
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

        // Frame 2: UDP packet (60 bytes), 20ms later
        const std::vector<std::uint8_t> udp_pkt = {
            0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
            0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
            0x08, 0x00,
            0x45, 0x00, 0x00, 0x2e, 0x00, 0x01, 0x00, 0x00,
            0x80, 0x11, 0x00, 0x00,
            0x0a, 0x00, 0x00, 0x14,
            0x0a, 0x00, 0x00, 0x01,
            0xd0, 0x01, 0x00, 0x35, 0x00, 0x1a, 0x00, 0x00,
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
        };

        write_pcap_record(out, 1700000000U, 100000U, linux_syn);
        write_pcap_record(out, 1700000000U, 120000U, udp_pkt);
    }

    silent_pulse::dna::NetworkDnaProfiler profiler;
    const auto hdr = silent_pulse::net::PcapReader::read_file(
        tmp_path, [&profiler](const silent_pulse::net::PcapPacketView& pkt) {
            if (const auto parsed = silent_pulse::net::parse_packet(pkt.data)) {
                profiler.observe(*parsed, pkt.timestamp_us);
            }
        });

    std::remove(tmp_path.c_str());

    assert(hdr.has_value());
    assert(hdr->version_major == 2 && hdr->version_minor == 4);
    assert(hdr->network == silent_pulse::net::kPcapLinkTypeEthernet);
    assert(!hdr->big_endian && !hdr->nanosecond_ts);

    const auto snap = profiler.snapshot();
    assert(snap.total_packets == 2);
    assert(snap.tcp_packets == 1);
    assert(snap.udp_packets == 1);
    assert(snap.inter_arrival_us.count == 1);
    assert(snap.inter_arrival_us.mean == 20000.0);
    assert(snap.hosts.size() == 2);
    assert(snap.hosts[0].os_family == silent_pulse::recon::OsFamily::kLinux);
}

}  // namespace

int main() {
    test_pcap_roundtrip_into_dna_profiler();
    std::cout << "[PASS] PCAP reader tests passed.\n";
    return 0;
}
