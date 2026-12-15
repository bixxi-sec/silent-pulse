#include "silent_pulse/net/pcap_reader.hpp"

#include <array>
#include <fstream>

namespace silent_pulse::net {

namespace {

constexpr std::uint32_t kMagicUsecLe = 0xa1b2c3d4U;
constexpr std::uint32_t kMagicUsecBe = 0xd4c3b2a1U;
constexpr std::uint32_t kMagicNsecLe = 0xa1b23c4dU;
constexpr std::uint32_t kMagicNsecBe = 0x4d3cb2a1U;

constexpr std::uint16_t read_u16(const std::uint8_t* p, bool be) noexcept {
    if (be) {
        return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[0]) << 8U) | p[1]);
    }
    return static_cast<std::uint16_t>((static_cast<std::uint16_t>(p[1]) << 8U) | p[0]);
}

constexpr std::uint32_t read_u32(const std::uint8_t* p, bool be) noexcept {
    if (be) {
        return (static_cast<std::uint32_t>(p[0]) << 24U) |
               (static_cast<std::uint32_t>(p[1]) << 16U) |
               (static_cast<std::uint32_t>(p[2]) << 8U) |
               static_cast<std::uint32_t>(p[3]);
    }
    return (static_cast<std::uint32_t>(p[3]) << 24U) |
           (static_cast<std::uint32_t>(p[2]) << 16U) |
           (static_cast<std::uint32_t>(p[1]) << 8U) |
           static_cast<std::uint32_t>(p[0]);
}

}  // namespace

std::optional<PcapGlobalHeader> PcapReader::read_file(
    const std::string& file_path,
    const PacketCallback& on_packet) {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs.is_open()) {
        return std::nullopt;
    }

    std::array<std::uint8_t, 24> gh{};
    if (!ifs.read(reinterpret_cast<char*>(gh.data()), static_cast<std::streamsize>(gh.size()))) {
        return std::nullopt;
    }

    // Read magic in little-endian to detect file byte order and timestamp precision
    const std::uint32_t magic = read_u32(gh.data(), false);
    PcapGlobalHeader hdr{};
    switch (magic) {
        case kMagicUsecLe:
            hdr.big_endian = false;
            hdr.nanosecond_ts = false;
            break;
        case kMagicUsecBe:
            hdr.big_endian = true;
            hdr.nanosecond_ts = false;
            break;
        case kMagicNsecLe:
            hdr.big_endian = false;
            hdr.nanosecond_ts = true;
            break;
        case kMagicNsecBe:
            hdr.big_endian = true;
            hdr.nanosecond_ts = true;
            break;
        default:
            return std::nullopt;
    }

    hdr.version_major = read_u16(gh.data() + 4, hdr.big_endian);
    hdr.version_minor = read_u16(gh.data() + 6, hdr.big_endian);
    hdr.snaplen = read_u32(gh.data() + 16, hdr.big_endian);
    hdr.network = read_u32(gh.data() + 20, hdr.big_endian);

    if (hdr.snaplen == 0 || hdr.snaplen > (16U * 1024U * 1024U)) {
        return std::nullopt;
    }

    std::vector<std::byte> pkt_buf;
    std::array<std::uint8_t, 16> rh{};

    while (ifs.read(reinterpret_cast<char*>(rh.data()), static_cast<std::streamsize>(rh.size()))) {
        const std::uint32_t ts_sec = read_u32(rh.data(), hdr.big_endian);
        const std::uint32_t ts_sub = read_u32(rh.data() + 4, hdr.big_endian);
        const std::uint32_t incl_len = read_u32(rh.data() + 8, hdr.big_endian);
        const std::uint32_t orig_len = read_u32(rh.data() + 12, hdr.big_endian);

        if (incl_len > hdr.snaplen) {
            return std::nullopt;
        }

        pkt_buf.resize(incl_len);
        if (incl_len > 0 &&
            !ifs.read(reinterpret_cast<char*>(pkt_buf.data()), static_cast<std::streamsize>(incl_len))) {
            return std::nullopt;
        }

        const std::uint64_t sub_us = hdr.nanosecond_ts ? (ts_sub / 1000ULL) : ts_sub;
        const std::uint64_t ts_us = static_cast<std::uint64_t>(ts_sec) * 1000000ULL + sub_us;

        on_packet(PcapPacketView{
            .timestamp_us = ts_us,
            .orig_len = orig_len,
            .data = pkt_buf,
        });
    }

    return hdr;
}

}  // namespace silent_pulse::net
