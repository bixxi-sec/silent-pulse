#include "silent_pulse/recon/tls_ja3.hpp"

#include <array>
#include <cstdio>
#include <cstring>
#include <sstream>

#include "silent_pulse/net/byte_order.hpp"

namespace silent_pulse::recon {

namespace {

constexpr std::uint8_t kTlsRecordHandshake = 0x16;
constexpr std::uint8_t kTlsHandshakeClientHello = 0x01;

constexpr std::uint16_t kExtServerName = 0x0000;
constexpr std::uint16_t kExtSupportedGroups = 0x000A;
constexpr std::uint16_t kExtEcPointFormats = 0x000B;

constexpr std::uint32_t left_rotate(std::uint32_t x, std::uint32_t c) noexcept {
    return (x << c) | (x >> (32U - c));
}

template <typename IntT>
std::string join_decimal(const std::vector<IntT>& values) {
    std::ostringstream oss;
    for (std::size_t i = 0; i < values.size(); ++i) {
        if (i > 0) {
            oss << '-';
        }
        oss << static_cast<unsigned>(values[i]);
    }
    return oss.str();
}

std::optional<std::string> parse_sni_extension(std::span<const std::byte> ext_data) {
    // ServerNameList: [list_len:2] followed by [name_type:1][name_len:2][host_name:name_len]
    if (ext_data.size() < 2) {
        return std::nullopt;
    }
    const std::uint16_t list_len = net::read_be16(ext_data, 0);
    if (static_cast<std::size_t>(2 + list_len) > ext_data.size()) {
        return std::nullopt;
    }

    std::size_t offset = 2;
    const std::size_t end = 2 + list_len;
    while (offset + 3 <= end) {
        const std::uint8_t name_type = net::read_u8(ext_data, offset);
        const std::uint16_t name_len = net::read_be16(ext_data, offset + 1);
        offset += 3;
        if (offset + name_len > end) {
            return std::nullopt;
        }
        if (name_type == 0x00) {  // host_name
            std::string host;
            host.reserve(name_len);
            for (std::size_t i = 0; i < name_len; ++i) {
                host.push_back(static_cast<char>(net::read_u8(ext_data, offset + i)));
            }
            return host;
        }
        offset += name_len;
    }
    return std::nullopt;
}

}  // namespace

std::string md5_hex(std::string_view input) {
    static constexpr std::array<std::uint32_t, 64> kShift = {
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20, 5,  9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21};

    static constexpr std::array<std::uint32_t, 64> kTable = {
        0xd76aa478U, 0xe8c7b756U, 0x242070dbU, 0xc1bdceeeU,
        0xf57c0fafU, 0x4787c62aU, 0xa8304613U, 0xfd469501U,
        0x698098d8U, 0x8b44f7afU, 0xffff5bb1U, 0x895cd7beU,
        0x6b901122U, 0xfd987193U, 0xa679438eU, 0x49b40821U,
        0xf61e2562U, 0xc040b340U, 0x265e5a51U, 0xe9b6c7aaU,
        0xd62f105dU, 0x02441453U, 0xd8a1e681U, 0xe7d3fbc8U,
        0x21e1cde6U, 0xc33707d6U, 0xf4d50d87U, 0x455a14edU,
        0xa9e3e905U, 0xfcefa3f8U, 0x676f02d9U, 0x8d2a4c8aU,
        0xfffa3942U, 0x8771f681U, 0x6d9d6122U, 0xfde5380cU,
        0xa4beea44U, 0x4bdecfa9U, 0xf6bb4b60U, 0xbebfbc70U,
        0x289b7ec6U, 0xeaa127faU, 0xd4ef3085U, 0x04881d05U,
        0xd9d4d039U, 0xe6db99e5U, 0x1fa27cf8U, 0xc4ac5665U,
        0xf4292244U, 0x432aff97U, 0xab9423a7U, 0xfc93a039U,
        0x655b59c3U, 0x8f0ccc92U, 0xffeff47dU, 0x85845dd1U,
        0x6fa87e4fU, 0xfe2ce6e0U, 0xa3014314U, 0x4e0811a1U,
        0xf7537e82U, 0xbd3af235U, 0x2ad7d2bbU, 0xeb86d391U};

    // Prepare padded message buffer
    const std::uint64_t bit_len = static_cast<std::uint64_t>(input.size()) * 8ULL;
    std::vector<std::uint8_t> msg(input.begin(), input.end());
    msg.push_back(0x80U);
    while ((msg.size() % 64U) != 56U) {
        msg.push_back(0x00U);
    }
    for (std::size_t i = 0; i < 8; ++i) {
        msg.push_back(static_cast<std::uint8_t>((bit_len >> (8U * i)) & 0xFFU));
    }

    std::uint32_t a0 = 0x67452301U;
    std::uint32_t b0 = 0xefcdab89U;
    std::uint32_t c0 = 0x98badcfeU;
    std::uint32_t d0 = 0x10325476U;

    for (std::size_t chunk = 0; chunk < msg.size(); chunk += 64) {
        std::array<std::uint32_t, 16> m{};
        for (std::size_t i = 0; i < 16; ++i) {
            const std::size_t base = chunk + i * 4;
            m[i] = static_cast<std::uint32_t>(msg[base]) |
                   (static_cast<std::uint32_t>(msg[base + 1]) << 8U) |
                   (static_cast<std::uint32_t>(msg[base + 2]) << 16U) |
                   (static_cast<std::uint32_t>(msg[base + 3]) << 24U);
        }

        std::uint32_t a = a0;
        std::uint32_t b = b0;
        std::uint32_t c = c0;
        std::uint32_t d = d0;

        for (std::size_t i = 0; i < 64; ++i) {
            std::uint32_t f = 0;
            std::size_t g = 0;
            if (i < 16) {
                f = (b & c) | ((~b) & d);
                g = i;
            } else if (i < 32) {
                f = (d & b) | ((~d) & c);
                g = (5 * i + 1) % 16;
            } else if (i < 48) {
                f = b ^ c ^ d;
                g = (3 * i + 5) % 16;
            } else {
                f = c ^ (b | (~d));
                g = (7 * i) % 16;
            }

            const std::uint32_t temp = d;
            d = c;
            c = b;
            b = b + left_rotate(a + f + kTable[i] + m[g], kShift[i]);
            a = temp;
        }

        a0 += a;
        b0 += b;
        c0 += c;
        d0 += d;
    }

    const std::array<std::uint32_t, 4> digest_words = {a0, b0, c0, d0};
    char hex[33]{};
    std::size_t pos = 0;
    for (std::uint32_t w : digest_words) {
        for (std::size_t b = 0; b < 4; ++b) {
            const auto byte = static_cast<std::uint8_t>((w >> (8U * b)) & 0xFFU);
            std::snprintf(hex + pos, 3, "%02x", byte);
            pos += 2;
        }
    }
    return std::string(hex, 32);
}

std::optional<TlsClientHelloInfo> parse_tls_client_hello(std::span<const std::byte> tcp_payload) {
    // TLS Record Layer header: [ContentType:1][RecordVersion:2][RecordLength:2]
    if (tcp_payload.size() < 5) {
        return std::nullopt;
    }
    if (net::read_u8(tcp_payload, 0) != kTlsRecordHandshake) {
        return std::nullopt;
    }

    const std::uint16_t record_len = net::read_be16(tcp_payload, 3);
    if (static_cast<std::size_t>(5 + record_len) > tcp_payload.size() || record_len < 4) {
        return std::nullopt;
    }

    const auto handshake = tcp_payload.subspan(5, record_len);
    // Handshake header: [HandshakeType:1][Length:3]
    if (net::read_u8(handshake, 0) != kTlsHandshakeClientHello) {
        return std::nullopt;
    }

    const std::uint32_t hs_len =
        (static_cast<std::uint32_t>(net::read_u8(handshake, 1)) << 16U) |
        (static_cast<std::uint32_t>(net::read_u8(handshake, 2)) << 8U) |
        static_cast<std::uint32_t>(net::read_u8(handshake, 3));

    if (static_cast<std::size_t>(4 + hs_len) > handshake.size()) {
        return std::nullopt;
    }

    const auto body = handshake.subspan(4, hs_len);
    std::size_t offset = 0;

    // ClientVersion (2) + Random (32) + SessionID Length (1)
    if (body.size() < 35) {
        return std::nullopt;
    }

    TlsClientHelloInfo info{};
    info.client_version = net::read_be16(body, offset);
    offset += 2 + 32;  // version + random

    // Session ID
    const std::uint8_t session_id_len = net::read_u8(body, offset);
    offset += 1;
    if (offset + session_id_len + 2 > body.size()) {
        return std::nullopt;
    }
    offset += session_id_len;

    // Cipher Suites: [len:2][uint16...]
    const std::uint16_t cipher_bytes = net::read_be16(body, offset);
    offset += 2;
    if ((cipher_bytes % 2U) != 0 || offset + cipher_bytes + 1 > body.size()) {
        return std::nullopt;
    }
    for (std::size_t i = 0; i < cipher_bytes; i += 2) {
        const std::uint16_t cs = net::read_be16(body, offset + i);
        if (!is_tls_grease(cs)) {
            info.cipher_suites.push_back(cs);
        }
    }
    offset += cipher_bytes;

    // Compression Methods: [len:1][bytes...]
    const std::uint8_t comp_len = net::read_u8(body, offset);
    offset += 1;
    if (offset + comp_len > body.size()) {
        return std::nullopt;
    }
    offset += comp_len;

    // Extensions (optional)
    if (offset + 2 <= body.size()) {
        const std::uint16_t exts_len = net::read_be16(body, offset);
        offset += 2;
        if (offset + exts_len > body.size()) {
            return std::nullopt;
        }
        const std::size_t exts_end = offset + exts_len;

        while (offset + 4 <= exts_end) {
            const std::uint16_t ext_type = net::read_be16(body, offset);
            const std::uint16_t ext_len = net::read_be16(body, offset + 2);
            offset += 4;
            if (offset + ext_len > exts_end) {
                return std::nullopt;
            }

            const auto ext_data = body.subspan(offset, ext_len);
            if (!is_tls_grease(ext_type)) {
                info.extensions.push_back(ext_type);

                if (ext_type == kExtServerName) {
                    info.sni = parse_sni_extension(ext_data);
                } else if (ext_type == kExtSupportedGroups && ext_data.size() >= 2) {
                    const std::uint16_t groups_len = net::read_be16(ext_data, 0);
                    if ((groups_len % 2U) == 0 && static_cast<std::size_t>(2 + groups_len) <= ext_data.size()) {
                        for (std::size_t i = 0; i < groups_len; i += 2) {
                            const std::uint16_t grp = net::read_be16(ext_data, 2 + i);
                            if (!is_tls_grease(grp)) {
                                info.elliptic_curves.push_back(grp);
                            }
                        }
                    }
                } else if (ext_type == kExtEcPointFormats && ext_data.size() >= 1) {
                    const std::uint8_t fmt_len = net::read_u8(ext_data, 0);
                    if (static_cast<std::size_t>(1 + fmt_len) <= ext_data.size()) {
                        for (std::size_t i = 0; i < fmt_len; ++i) {
                            info.ec_point_formats.push_back(net::read_u8(ext_data, 1 + i));
                        }
                    }
                }
            }

            offset += ext_len;
        }
    }

    // Canonical JA3 string:
    // SSLVersion,Ciphers,Extensions,EllipticCurves,EllipticCurvePointFormats
    std::ostringstream ja3;
    ja3 << info.client_version << ','
        << join_decimal(info.cipher_suites) << ','
        << join_decimal(info.extensions) << ','
        << join_decimal(info.elliptic_curves) << ','
        << join_decimal(info.ec_point_formats);
    info.ja3_string = ja3.str();
    info.ja3_hash = md5_hex(info.ja3_string);

    return info;
}

}  // namespace silent_pulse::recon
