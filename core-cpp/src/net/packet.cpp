#include "silent_pulse/net/packet.hpp"

#include <cstdio>

#include "silent_pulse/net/byte_order.hpp"

namespace silent_pulse::net {

namespace {
constexpr std::size_t kEthernetHeaderMinLen = 14;
constexpr std::size_t kVlanTagLen = 4;
constexpr std::size_t kIpv4HeaderMinLen = 20;
constexpr std::size_t kIpv6HeaderLen = 40;
constexpr std::size_t kTcpHeaderMinLen = 20;
constexpr std::size_t kUdpHeaderLen = 8;
constexpr std::size_t kDnsHeaderLen = 12;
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

std::optional<Ipv6Header> parse_ipv6(std::span<const std::byte> data) noexcept {
    if (data.size() < kIpv6HeaderLen) {
        return std::nullopt;
    }

    const std::uint32_t ver_tc_fl = read_be32(data, 0);
    const auto version = static_cast<std::uint8_t>((ver_tc_fl >> 28U) & 0x0FU);
    if (version != 6) {
        return std::nullopt;
    }

    const std::uint16_t payload_length = read_be16(data, 4);
    if (static_cast<std::size_t>(kIpv6HeaderLen) + payload_length > data.size()) {
        return std::nullopt;
    }

    Ipv6Header hdr{};
    hdr.version = version;
    hdr.traffic_class = static_cast<std::uint8_t>((ver_tc_fl >> 20U) & 0xFFU);
    hdr.flow_label = ver_tc_fl & 0x000FFFFFU;
    hdr.payload_length = payload_length;
    hdr.next_header = read_u8(data, 6);
    hdr.hop_limit = read_u8(data, 7);

    for (std::size_t i = 0; i < 16; ++i) {
        hdr.src_ip[i] = read_u8(data, 8 + i);
        hdr.dst_ip[i] = read_u8(data, 24 + i);
    }

    hdr.payload = data.subspan(kIpv6HeaderLen, payload_length);
    return hdr;
}

std::optional<DnsQueryInfo> parse_dns_query(std::span<const std::byte> udp_payload) {
    if (udp_payload.size() < kDnsHeaderLen + 5) {
        return std::nullopt;
    }

    const std::uint16_t flags = read_be16(udp_payload, 2);
    const bool is_response = (flags & 0x8000U) != 0;
    const std::uint16_t qdcount = read_be16(udp_payload, 4);
    if (is_response || qdcount == 0) {
        return std::nullopt;
    }

    std::string qname;
    std::size_t offset = kDnsHeaderLen;
    while (offset < udp_payload.size()) {
        const std::uint8_t label_len = read_u8(udp_payload, offset);
        offset += 1;
        if (label_len == 0) {
            break;
        }
        // Reject DNS compression pointers or invalid label lengths in first QNAME
        if ((label_len & 0xC0U) != 0 || label_len > 63 || offset + label_len > udp_payload.size()) {
            return std::nullopt;
        }
        if (!qname.empty()) {
            qname.push_back('.');
        }
        for (std::size_t i = 0; i < label_len; ++i) {
            const unsigned char ch = read_u8(udp_payload, offset + i);
            if (ch < 32 || ch > 126) {
                return std::nullopt;
            }
            qname.push_back(static_cast<char>(ch));
        }
        offset += label_len;
    }

    if (qname.empty() || offset + 4 > udp_payload.size()) {
        return std::nullopt;
    }

    DnsQueryInfo info{};
    info.tx_id = read_be16(udp_payload, 0);
    info.qname = std::move(qname);
    info.qtype = read_be16(udp_payload, offset);
    return info;
}

std::optional<QuicLongHeaderInfo> parse_quic_long_header(std::span<const std::byte> udp_payload) {
    // RFC 9000 Section 17.2 Long Header: [first:1][version:4][dcid_len:1][dcid][scid_len:1][scid]
    if (udp_payload.size() < 7) {
        return std::nullopt;
    }

    const std::uint8_t first = read_u8(udp_payload, 0);
    // Header Form bit (0x80) and Fixed bit (0x40) must both be 1
    if ((first & 0xC0U) != 0xC0U) {
        return std::nullopt;
    }

    const std::uint32_t version = read_be32(udp_payload, 1);
    std::string label;
    if (version == 0x00000001U) {
        label = "QUICv1";
    } else if (version == 0x6b3343cfU) {
        label = "QUICv2";
    } else if ((version & 0xFFFFFF00U) == 0xff000000U) {
        label = "QUIC-draft";
    } else {
        return std::nullopt;
    }

    const std::uint8_t dcid_len = read_u8(udp_payload, 5);
    if (dcid_len > 20 || static_cast<std::size_t>(6 + dcid_len + 1) > udp_payload.size()) {
        return std::nullopt;
    }

    const std::size_t scid_offset = 6 + dcid_len;
    const std::uint8_t scid_len = read_u8(udp_payload, scid_offset);
    if (scid_len > 20 || scid_offset + 1 + scid_len > udp_payload.size()) {
        return std::nullopt;
    }

    QuicLongHeaderInfo info{};
    info.packet_type = static_cast<std::uint8_t>((first >> 4U) & 0x03U);
    info.version = version;
    info.dcid_len = dcid_len;
    info.scid_len = scid_len;
    info.version_label = std::move(label);
    return info;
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
    } else if (pkt.ethernet.ethertype == static_cast<std::uint16_t>(EtherType::kIpv6)) {
        pkt.ipv6 = parse_ipv6(pkt.ethernet.payload);
        if (pkt.ipv6) {
            if (pkt.ipv6->next_header == static_cast<std::uint8_t>(IpProtocol::kTcp)) {
                pkt.tcp = parse_tcp(pkt.ipv6->payload);
            } else if (pkt.ipv6->next_header == static_cast<std::uint8_t>(IpProtocol::kUdp)) {
                pkt.udp = parse_udp(pkt.ipv6->payload);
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

std::string format_ipv6(const Ipv6Address& ip) {
    char buf[40]{};
    std::snprintf(
        buf, sizeof(buf), "%x:%x:%x:%x:%x:%x:%x:%x",
        (static_cast<unsigned>(ip[0]) << 8U) | ip[1],
        (static_cast<unsigned>(ip[2]) << 8U) | ip[3],
        (static_cast<unsigned>(ip[4]) << 8U) | ip[5],
        (static_cast<unsigned>(ip[6]) << 8U) | ip[7],
        (static_cast<unsigned>(ip[8]) << 8U) | ip[9],
        (static_cast<unsigned>(ip[10]) << 8U) | ip[11],
        (static_cast<unsigned>(ip[12]) << 8U) | ip[13],
        (static_cast<unsigned>(ip[14]) << 8U) | ip[15]);
    return std::string(buf);
}

}  // namespace silent_pulse::net
