#include "silent_pulse/recon/fingerprint.hpp"

#include <sstream>

#include "silent_pulse/net/byte_order.hpp"

namespace silent_pulse::recon {

namespace {

constexpr std::uint8_t kTcpOptEol = 0;
constexpr std::uint8_t kTcpOptNop = 1;
constexpr std::uint8_t kTcpOptMss = 2;
constexpr std::uint8_t kTcpOptWScale = 3;
constexpr std::uint8_t kTcpOptSackPerm = 4;
constexpr std::uint8_t kTcpOptTimestamp = 8;

std::uint8_t infer_initial_ttl(std::uint8_t observed_ttl) noexcept {
    if (observed_ttl <= 64) {
        return 64;
    }
    if (observed_ttl <= 128) {
        return 128;
    }
    return 255;
}

void append_token(std::string& layout, std::string_view token) {
    if (!layout.empty()) {
        layout.push_back(',');
    }
    layout.append(token);
}

}  // namespace

TcpOptionsSummary parse_tcp_options(std::span<const std::byte> options_bytes) {
    TcpOptionsSummary summary{};
    std::size_t offset = 0;

    while (offset < options_bytes.size()) {
        const std::uint8_t kind = net::read_u8(options_bytes, offset);
        summary.kind_order.push_back(kind);

        if (kind == kTcpOptEol) {
            append_token(summary.layout_signature, "E");
            break;
        }
        if (kind == kTcpOptNop) {
            append_token(summary.layout_signature, "N");
            offset += 1;
            continue;
        }

        // All other TCP options are TLV: [kind:1][length:1][value:length-2]
        if (offset + 1 >= options_bytes.size()) {
            break;
        }
        const std::uint8_t length = net::read_u8(options_bytes, offset + 1);
        if (length < 2 || offset + length > options_bytes.size()) {
            break;
        }

        switch (kind) {
            case kTcpOptMss:
                if (length == 4) {
                    summary.mss = net::read_be16(options_bytes, offset + 2);
                }
                append_token(summary.layout_signature, "M");
                break;
            case kTcpOptWScale:
                if (length == 3) {
                    summary.window_scale = net::read_u8(options_bytes, offset + 2);
                }
                append_token(summary.layout_signature, "W");
                break;
            case kTcpOptSackPerm:
                summary.sack_permitted = true;
                append_token(summary.layout_signature, "S");
                break;
            case kTcpOptTimestamp:
                summary.has_timestamp = true;
                append_token(summary.layout_signature, "T");
                break;
            default:
                append_token(summary.layout_signature, "?" + std::to_string(kind));
                break;
        }

        offset += length;
    }

    return summary;
}

std::optional<TcpOsFingerprint> fingerprint_tcp_syn(
    const net::Ipv4Header& ip,
    const net::TcpHeader& tcp) {
    // Passive OS fingerprinting targets initial TCP SYN packets (SYN=1, ACK=0)
    if (!tcp.syn() || tcp.ack()) {
        return std::nullopt;
    }

    TcpOsFingerprint fp{};
    fp.observed_ttl = ip.ttl;
    fp.inferred_initial_ttl = infer_initial_ttl(ip.ttl);
    fp.df_flag = (ip.flags & 0x02U) != 0;
    fp.window_size = tcp.window_size;
    fp.options = parse_tcp_options(tcp.options);

    // Heuristic classification based on initial TTL, TCP option ordering, and window size
    const std::string& layout = fp.options.layout_signature;

    if (fp.inferred_initial_ttl == 128) {
        fp.os_family = OsFamily::kWindows;
        // Classic Windows layout: M,N,W,N,N,S (no TCP timestamps by default)
        if (layout == "M,N,W,N,N,S" || (!fp.options.has_timestamp && fp.options.window_scale.has_value())) {
            fp.confidence = 90;
        } else {
            fp.confidence = 75;
        }
    } else if (fp.inferred_initial_ttl == 64) {
        // Classic Linux layout: M,S,T,N,W
        if (layout == "M,S,T,N,W") {
            fp.os_family = OsFamily::kLinux;
            fp.confidence = 95;
        } else if (layout.starts_with("M,N,W,N,N,T") ||
                   (fp.window_size == 65535 && fp.options.has_timestamp)) {
            // Classic macOS / BSD layout: M,N,W,N,N,T,S,E with 65535 window
            fp.os_family = OsFamily::kMacOsOrBsd;
            fp.confidence = 90;
        } else if (fp.options.has_timestamp && fp.options.sack_permitted) {
            fp.os_family = OsFamily::kLinux;
            fp.confidence = 70;
        } else {
            fp.os_family = OsFamily::kUnknown;
            fp.confidence = 30;
        }
    } else {
        fp.os_family = OsFamily::kUnknown;
        fp.confidence = 20;
    }

    // Build compact p0f-inspired signature:
    // ttl=<init_ttl>:df=<0|1>:win=<win>:mss=<mss>:ws=<ws>:opts=<layout>
    std::ostringstream sig;
    sig << "ttl=" << static_cast<unsigned>(fp.inferred_initial_ttl)
        << ":df=" << (fp.df_flag ? 1 : 0)
        << ":win=" << fp.window_size
        << ":mss=" << (fp.options.mss ? std::to_string(*fp.options.mss) : "*")
        << ":ws=" << (fp.options.window_scale ? std::to_string(*fp.options.window_scale) : "*")
        << ":opts=" << (layout.empty() ? "none" : layout);
    fp.signature = sig.str();

    return fp;
}

std::string_view os_family_to_string(OsFamily os) noexcept {
    switch (os) {
        case OsFamily::kLinux:
            return "Linux";
        case OsFamily::kWindows:
            return "Windows";
        case OsFamily::kMacOsOrBsd:
            return "macOS/BSD";
        case OsFamily::kUnknown:
        default:
            return "Unknown";
    }
}

}  // namespace silent_pulse::recon
