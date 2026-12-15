#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace silent_pulse::net {

constexpr std::uint32_t kPcapLinkTypeEthernet = 1;

struct PcapGlobalHeader {
    std::uint16_t version_major{0};
    std::uint16_t version_minor{0};
    std::uint32_t snaplen{0};
    std::uint32_t network{0};
    bool big_endian{false};
    bool nanosecond_ts{false};
};

struct PcapPacketView {
    std::uint64_t timestamp_us{0};
    std::uint32_t orig_len{0};
    std::span<const std::byte> data{};
};

/// Streams packets from a standard libpcap (.pcap) file with zero external dependencies.
/// Supports little/big-endian byte order and microsecond/nanosecond timestamps.
class PcapReader {
public:
    using PacketCallback = std::function<void(const PcapPacketView&)>;

    /// Reads all packets from `file_path`, invoking `on_packet` for each record.
    /// Returns the parsed global header on success, or std::nullopt on I/O or format error.
    [[nodiscard]] static std::optional<PcapGlobalHeader> read_file(
        const std::string& file_path,
        const PacketCallback& on_packet);
};

}  // namespace silent_pulse::net
