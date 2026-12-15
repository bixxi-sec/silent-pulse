#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>

namespace silent_pulse::net {

using MacAddress = std::array<std::uint8_t, 6>;
using Ipv4Address = std::array<std::uint8_t, 4>;
using Ipv6Address = std::array<std::uint8_t, 16>;

enum class EtherType : std::uint16_t {
    kIpv4 = 0x0800,
    kArp = 0x0806,
    kVlan8021Q = 0x8100,
    kIpv6 = 0x86DD,
};

enum class IpProtocol : std::uint8_t {
    kIcmp = 1,
    kTcp = 6,
    kUdp = 17,
};

struct EthernetHeader {
    MacAddress dst_mac{};
    MacAddress src_mac{};
    std::uint16_t ethertype{0};
    std::optional<std::uint16_t> vlan_tci{};  // Present if 802.1Q tag was parsed
    std::span<const std::byte> payload{};
};

struct Ipv4Header {
    std::uint8_t version{0};
    std::uint8_t ihl_bytes{0};
    std::uint8_t dscp{0};
    std::uint8_t ecn{0};
    std::uint16_t total_length{0};
    std::uint16_t identification{0};
    std::uint8_t flags{0};
    std::uint16_t fragment_offset{0};
    std::uint8_t ttl{0};
    std::uint8_t protocol{0};
    std::uint16_t header_checksum{0};
    Ipv4Address src_ip{};
    Ipv4Address dst_ip{};
    std::span<const std::byte> options{};
    std::span<const std::byte> payload{};
};

struct Ipv6Header {
    std::uint8_t version{0};
    std::uint8_t traffic_class{0};
    std::uint32_t flow_label{0};
    std::uint16_t payload_length{0};
    std::uint8_t next_header{0};
    std::uint8_t hop_limit{0};
    Ipv6Address src_ip{};
    Ipv6Address dst_ip{};
    std::span<const std::byte> payload{};
};

struct DnsQueryInfo {
    std::uint16_t tx_id{0};
    std::string qname{};
    std::uint16_t qtype{0};
};

struct QuicLongHeaderInfo {
    std::uint8_t packet_type{0};  // 0=Initial, 1=0-RTT, 2=Handshake, 3=Retry
    std::uint32_t version{0};
    std::uint8_t dcid_len{0};
    std::uint8_t scid_len{0};
    std::string version_label{};  // e.g. "QUICv1", "QUICv2"
};

struct TcpHeader {
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint32_t seq_num{0};
    std::uint32_t ack_num{0};
    std::uint8_t data_offset_bytes{0};
    std::uint8_t flags{0};
    std::uint16_t window_size{0};
    std::uint16_t checksum{0};
    std::uint16_t urgent_ptr{0};
    std::span<const std::byte> options{};
    std::span<const std::byte> payload{};

    [[nodiscard]] constexpr bool fin() const noexcept { return (flags & 0x01U) != 0; }
    [[nodiscard]] constexpr bool syn() const noexcept { return (flags & 0x02U) != 0; }
    [[nodiscard]] constexpr bool rst() const noexcept { return (flags & 0x04U) != 0; }
    [[nodiscard]] constexpr bool psh() const noexcept { return (flags & 0x08U) != 0; }
    [[nodiscard]] constexpr bool ack() const noexcept { return (flags & 0x10U) != 0; }
    [[nodiscard]] constexpr bool urg() const noexcept { return (flags & 0x20U) != 0; }
};

struct UdpHeader {
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint16_t length{0};
    std::uint16_t checksum{0};
    std::span<const std::byte> payload{};
};

struct ParsedPacket {
    EthernetHeader ethernet{};
    std::optional<Ipv4Header> ipv4{};
    std::optional<Ipv6Header> ipv6{};
    std::optional<TcpHeader> tcp{};
    std::optional<UdpHeader> udp{};
    std::size_t raw_length{0};
};

// Individual layer parsers (zero-copy views into the input buffer)
[[nodiscard]] std::optional<EthernetHeader> parse_ethernet(std::span<const std::byte> frame) noexcept;
[[nodiscard]] std::optional<Ipv4Header> parse_ipv4(std::span<const std::byte> data) noexcept;
[[nodiscard]] std::optional<Ipv6Header> parse_ipv6(std::span<const std::byte> data) noexcept;
[[nodiscard]] std::optional<TcpHeader> parse_tcp(std::span<const std::byte> data) noexcept;
[[nodiscard]] std::optional<UdpHeader> parse_udp(std::span<const std::byte> data) noexcept;
[[nodiscard]] std::optional<DnsQueryInfo> parse_dns_query(std::span<const std::byte> udp_payload);
[[nodiscard]] std::optional<QuicLongHeaderInfo> parse_quic_long_header(std::span<const std::byte> udp_payload);

// Full L2 -> L3 -> L4 pipeline parser
[[nodiscard]] std::optional<ParsedPacket> parse_packet(std::span<const std::byte> raw_frame) noexcept;

// Formatting helpers
[[nodiscard]] std::string format_mac(const MacAddress& mac);
[[nodiscard]] std::string format_ipv4(const Ipv4Address& ip);
[[nodiscard]] std::string format_ipv6(const Ipv6Address& ip);

}  // namespace silent_pulse::net
