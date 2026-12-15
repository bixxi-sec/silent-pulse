#include "silent_pulse/net/packet.hpp"

#include <cstdio>

#include "silent_pulse/net/byte_order.hpp"

namespace silent_pulse::net {

namespace {
constexpr std::size_t kEthernetHeaderMinLen = 14;
constexpr std::size_t kVlanTagLen = 4;
constexpr std::size_t kIpv4HeaderMinLen = 20;
constexpr std::size_t kTcpHeaderMinLen = 20;
constexpr std::size_t kUdpHeaderLen = 8;
}  // namespace

std::optional<EthernetHeader> parse_ethernet(std::span<const std::byte> frame) noexcept {
    if (frame.size() < kEthernetHeaderMinLen) {
        return std::nullopt;
    }

    EthernetHeader hdr{};
    for (std::size_t i = 0; i < 6; ++i) {
        hdr.dst_mac[i] = read_u8(frame, i);
        hdr.src_mac[i] = read_u8(frame, 6 + i);
    }

    std::size_t offset = 12;
    std::uint16_t ethertype = read_be16(frame, offset);
    offset += 2;

    if (ethertype == static_cast<std::uint16_t>(EtherType::kVlan8021Q)) {
        if (frame.size() < kEthernetHeaderMinLen + kVlanTagLen) {
            return std::nullopt;
        }
        hdr.vlan_tci = read_be16(frame, offset);
        offset += 2;
        ethertype = read_be16(frame, offset);
        offset += 2;
    }

    hdr.ethertype = ethertype;
    hdr.payload = frame.subspan(offset);
    return hdr;
}

std::optional<Ipv4Header> parse_ipv4(std::span<const std::byte> data) noexcept {
    if (data.size() < kIpv4HeaderMinLen) {
        return std::nullopt;
    }

    const std::uint8_t ver_ihl = read_u8(data, 0);
    const auto version = static_cast<std::uint8_t>(ver_ihl >> 4U);
    const auto ihl_words = static_cast<std::uint8_t>(ver_ihl & 0x0FU);
    const auto ihl_bytes = static_cast<std::uint8_t>(ihl_words * 4U);

    if (version != 4 || ihl_bytes < kIpv4HeaderMinLen || data.size() < ihl_bytes) {
        return std::nullopt;
    }

    const std::uint16_t total_length = read_be16(data, 2);
    if (total_length < ihl_bytes || total_length > data.size()) {
        return std::nullopt;
    }

    Ipv4Header hdr{};
    hdr.version = version;
    hdr.ihl_bytes = ihl_bytes;

    const std::uint8_t dscp_ecn = read_u8(data, 1);
    hdr.dscp = static_cast<std::uint8_t>(dscp_ecn >> 2U);
    hdr.ecn = static_cast<std::uint8_t>(dscp_ecn & 0x03U);

    hdr.total_length = total_length;
    hdr.identification = read_be16(data, 4);

    const std::uint16_t flags_frag = read_be16(data, 6);
    hdr.flags = static_cast<std::uint8_t>(flags_frag >> 13U);
    hdr.fragment_offset = static_cast<std::uint16_t>(flags_frag & 0x1FFFU);

    hdr.ttl = read_u8(data, 8);
    hdr.protocol = read_u8(data, 9);
    hdr.header_checksum = read_be16(data, 10);

    for (std::size_t i = 0; i < 4; ++i) {
        hdr.src_ip[i] = read_u8(data, 12 + i);
        hdr.dst_ip[i] = read_u8(data, 16 + i);
    }

    if (ihl_bytes > kIpv4HeaderMinLen) {
        hdr.options = data.subspan(kIpv4HeaderMinLen, ihl_bytes - kIpv4HeaderMinLen);
    }

    // Clamp payload to IPv4 total_length to exclude any Ethernet trailer padding
    hdr.payload = data.subspan(ihl_bytes, total_length - ihl_bytes);
    return hdr;
}

std::optional<TcpHeader> parse_tcp(std::span<const std::byte> data) noexcept {
    if (data.size() < kTcpHeaderMinLen) {
        return std::nullopt;
    }

    const std::uint8_t data_offset_words = static_cast<std::uint8_t>(read_u8(data, 12) >> 4U);
    const auto data_offset_bytes = static_cast<std::uint8_t>(data_offset_words * 4U);

    if (data_offset_bytes < kTcpHeaderMinLen || data.size() < data_offset_bytes) {
        return std::nullopt;
    }

    TcpHeader hdr{};
    hdr.src_port = read_be16(data, 0);
    hdr.dst_port = read_be16(data, 2);
    hdr.seq_num = read_be32(data, 4);
    hdr.ack_num = read_be32(data, 8);
    hdr.data_offset_bytes = data_offset_bytes;
    hdr.flags = read_u8(data, 13);
    hdr.window_size = read_be16(data, 14);
    hdr.checksum = read_be16(data, 16);
    hdr.urgent_ptr = read_be16(data, 18);

    if (data_offset_bytes > kTcpHeaderMinLen) {
        hdr.options = data.subspan(kTcpHeaderMinLen, data_offset_bytes - kTcpHeaderMinLen);
    }

    hdr.payload = data.subspan(data_offset_bytes);
    return hdr;
}

std::optional<UdpHeader> parse_udp(std::span<const std::byte> data) noexcept {
    if (data.size() < kUdpHeaderLen) {
        return std::nullopt;
    }

    const std::uint16_t length = read_be16(data, 4);
    if (length < kUdpHeaderLen || length > data.size()) {
        return std::nullopt;
    }

    UdpHeader hdr{};
    hdr.src_port = read_be16(data, 0);
    hdr.dst_port = read_be16(data, 2);
    hdr.length = length;
    hdr.checksum = read_be16(data, 6);
    hdr.payload = data.subspan(kUdpHeaderLen, length - kUdpHeaderLen);
    return hdr;
}

std::optional<ParsedPacket> parse_packet(std::span<const std::byte> raw_frame) noexcept {
    auto eth = parse_ethernet(raw_frame);
    if (!eth) {
        return std::nullopt;
    }

    ParsedPacket pkt{};
    pkt.ethernet = *eth;
    pkt.raw_length = raw_frame.size();

    if (pkt.ethernet.ethertype == static_cast<std::uint16_t>(EtherType::kIpv4)) {
        pkt.ipv4 = parse_ipv4(pkt.ethernet.payload);
        if (pkt.ipv4) {
            if (pkt.ipv4->protocol == static_cast<std::uint8_t>(IpProtocol::kTcp)) {
                pkt.tcp = parse_tcp(pkt.ipv4->payload);
            } else if (pkt.ipv4->protocol == static_cast<std::uint8_t>(IpProtocol::kUdp)) {
                pkt.udp = parse_udp(pkt.ipv4->payload);
            }
        }
    }

    return pkt;
}

std::string format_mac(const MacAddress& mac) {
    char buf[18]{};
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

std::string format_ipv4(const Ipv4Address& ip) {
    char buf[16]{};
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u", ip[0], ip[1], ip[2], ip[3]);
    return std::string(buf);
}

}  // namespace silent_pulse::net
