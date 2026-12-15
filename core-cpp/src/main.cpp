#include <bit>
#include <cstddef>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include "silent_pulse/dna/profiler.hpp"
#include "silent_pulse/net/live_capture.hpp"
#include "silent_pulse/net/packet.hpp"
#include "silent_pulse/net/pcap_reader.hpp"
#include "silent_pulse/version.hpp"

namespace {

std::vector<std::byte> to_bytes(std::initializer_list<std::uint8_t> list) {
    std::vector<std::byte> out;
    out.reserve(list.size());
    for (std::uint8_t b : list) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

/// Builds a synthetic Ethernet + IPv4 + TCP data frame of exact `payload_len` bytes.
std::vector<std::byte> make_tcp_data_frame(std::size_t payload_len, std::uint8_t src_last_octet) {
    const auto ip_total = static_cast<std::uint16_t>(20 + 20 + payload_len);
    std::vector<std::byte> frame;
    frame.reserve(14 + ip_total);

    const std::initializer_list<std::uint8_t> header = {
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
        0x08, 0x00,
        0x45, 0x00,
        static_cast<std::uint8_t>((ip_total >> 8U) & 0xFFU),
        static_cast<std::uint8_t>(ip_total & 0xFFU),
        0x10, 0x10, 0x40, 0x00,
        0x40, 0x06, 0x00, 0x00,
        0x0a, 0x00, 0x00, src_last_octet,
        0x0a, 0x00, 0x00, 0x01,
        0xc3, 0x50, 0x01, 0xbb,
        0x00, 0x00, 0x01, 0x00,
        0x00, 0x00, 0x00, 0x01,
        0x50, 0x18, 0xfa, 0xf0,
        0x00, 0x00, 0x00, 0x00,
    };
    for (std::uint8_t b : header) {
        frame.push_back(static_cast<std::byte>(b));
    }
    for (std::size_t i = 0; i < payload_len; ++i) {
        frame.push_back(static_cast<std::byte>((i * 31U + 7U) & 0xFFU));
    }
    return frame;
}

silent_pulse::dna::NetworkDnaProfiler build_sample_lab_dna() {
    silent_pulse::dna::NetworkDnaProfiler profiler;

    // 1. Linux TCP SYN frame (74 bytes)
    const auto linux_syn = to_bytes({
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
    });

    // 2. Windows TCP SYN frame (66 bytes)
    const auto win_syn = to_bytes({
        0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
        0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
        0x08, 0x00,
        0x45, 0x00, 0x00, 0x34, 0x20, 0x01, 0x40, 0x00,
        0x80, 0x06, 0x00, 0x00,
        0x0a, 0x00, 0x00, 0x14,
        0x0a, 0x00, 0x00, 0x01,
        0xd4, 0x31, 0x01, 0xbb,
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00,
        0x80, 0x02, 0xfa, 0xf0, 0x00, 0x00, 0x00, 0x00,
        0x02, 0x04, 0x05, 0xb4, 0x01, 0x03, 0x03, 0x08, 0x01, 0x01, 0x04, 0x02,
    });

    // 3. Varied realistic HTTPS-like application frames (120B - 600B)
    const std::vector<std::pair<std::vector<std::byte>, std::uint64_t>> timeline = {
        {linux_syn, 1000000ULL},
        {win_syn, 1012000ULL},
        {make_tcp_data_frame(140, 10), 1025000ULL},  // 194 bytes, delta 13ms
        {make_tcp_data_frame(240, 10), 1043000ULL},  // 294 bytes, delta 18ms
        {make_tcp_data_frame(380, 20), 1068000ULL},  // 434 bytes, delta 25ms
        {make_tcp_data_frame(180, 10), 1080000ULL},  // 234 bytes, delta 12ms
        {make_tcp_data_frame(512, 20), 1110000ULL},  // 566 bytes, delta 30ms
        {make_tcp_data_frame(210, 10), 1126000ULL},  // 264 bytes, delta 16ms
    };

    for (const auto& [raw, ts] : timeline) {
        if (const auto parsed = silent_pulse::net::parse_packet(raw)) {
            profiler.observe(*parsed, ts);
        }
    }
    return profiler;
}

}  // namespace

int main(int argc, char** argv) {
    bool json_only = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--json-only") {
            json_only = true;
        }
    }

    if (!json_only) {
        std::cout << silent_pulse::kProjectName << " v" << silent_pulse::kVersion << "\n";
        std::cout << "Build target : " << silent_pulse::build_info() << "\n";
        std::cout << "Host endian  : "
                  << (std::endian::native == std::endian::little ? "Little-Endian" : "Big-Endian")
                  << "\n";
    }

    if (argc > 1 && std::string_view(argv[1]) == "--demo") {
        const auto profiler = build_sample_lab_dna();
        if (!json_only) {
            std::cout << "\n--- Synthetic Lab Network DNA (JSON) ---\n";
        }
        std::cout << profiler.to_json();
    } else if (argc > 2 && std::string_view(argv[1]) == "--export-dna") {
        const std::string out_path = argv[2];
        const auto profiler = build_sample_lab_dna();
        if (profiler.export_json_file(out_path)) {
            std::cout << "Exported Network DNA JSON to: " << out_path << "\n";
        } else {
            std::cerr << "Failed to write Network DNA JSON to: " << out_path << "\n";
            return 1;
        }
    } else if (argc > 2 && std::string_view(argv[1]) == "--pcap") {
        const std::string pcap_path = argv[2];
        std::string out_path;
        for (int i = 3; i + 1 < argc; ++i) {
            if (std::string_view(argv[i]) == "--out") {
                out_path = argv[i + 1];
            }
        }

        silent_pulse::dna::NetworkDnaProfiler profiler;
        const auto hdr = silent_pulse::net::PcapReader::read_file(
            pcap_path, [&profiler](const silent_pulse::net::PcapPacketView& pkt) {
                if (const auto parsed = silent_pulse::net::parse_packet(pkt.data)) {
                    profiler.observe(*parsed, pkt.timestamp_us);
                }
            });

        if (!hdr) {
            std::cerr << "Failed to parse PCAP file: " << pcap_path << "\n";
            return 1;
        }
        if (hdr->network != silent_pulse::net::kPcapLinkTypeEthernet) {
            std::cerr << "Unsupported PCAP link-layer type: " << hdr->network << " (expected Ethernet=1)\n";
            return 1;
        }

        if (!out_path.empty()) {
            if (!profiler.export_json_file(out_path)) {
                std::cerr << "Failed to write Network DNA JSON to: " << out_path << "\n";
                return 1;
            }
            if (!json_only) {
                std::cout << "Parsed PCAP '" << pcap_path << "' -> exported Network DNA to: " << out_path << "\n";
            }
        } else {
            std::cout << profiler.to_json();
        }
    } else if (argc > 2 && std::string_view(argv[1]) == "--iface") {
        silent_pulse::net::LiveCaptureConfig cfg{};
        cfg.interface_name = argv[2];
        std::string out_path;
        for (int i = 3; i + 1 < argc; ++i) {
            const std::string_view flag(argv[i]);
            if (flag == "--packets") {
                cfg.max_packets = static_cast<std::size_t>(std::stoull(argv[i + 1]));
            } else if (flag == "--timeout") {
                cfg.timeout_sec = static_cast<std::uint32_t>(std::stoul(argv[i + 1]));
            } else if (flag == "--out") {
                out_path = argv[i + 1];
            }
        }

        silent_pulse::dna::NetworkDnaProfiler profiler;
        std::string err;
        const bool ok = silent_pulse::net::LiveCapture::capture(
            cfg,
            [&profiler](std::span<const std::byte> frame, std::uint64_t ts_us) {
                if (const auto parsed = silent_pulse::net::parse_packet(frame)) {
                    profiler.observe(*parsed, ts_us);
                }
            },
            err);

        if (!ok) {
            std::cerr << "Live capture error: " << err << "\n";
            return 1;
        }

        if (!out_path.empty()) {
            if (!profiler.export_json_file(out_path)) {
                std::cerr << "Failed to write Network DNA JSON to: " << out_path << "\n";
                return 1;
            }
            if (!json_only) {
                std::cout << "Captured live traffic on '" << cfg.interface_name
                          << "' -> exported Network DNA to: " << out_path << "\n";
            }
        } else {
            std::cout << profiler.to_json();
        }
    } else {
        std::cout << "Usage: sp_recon [--demo | --export-dna <out.json> | --pcap <file.pcap> [--out <out.json>] | --iface <eth0> [--packets N] [--timeout S] [--out <out.json>]] [--json-only]\n";
    }
    return 0;
}
