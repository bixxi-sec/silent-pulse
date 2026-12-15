#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

#include "silent_pulse/net/packet.hpp"

namespace silent_pulse::recon {

enum class OsFamily : std::uint8_t {
    kUnknown = 0,
    kLinux,
    kWindows,
    kMacOsOrBsd,
};

struct TcpOptionsSummary {
    std::optional<std::uint16_t> mss{};
    std::optional<std::uint8_t> window_scale{};
    bool sack_permitted{false};
    bool has_timestamp{false};
    std::vector<std::uint8_t> kind_order{};
    std::string layout_signature{};  // e.g. "M,S,T,N,W"
};

struct TcpOsFingerprint {
    OsFamily os_family{OsFamily::kUnknown};
    std::uint8_t observed_ttl{0};
    std::uint8_t inferred_initial_ttl{0};
    bool df_flag{false};
    std::uint16_t window_size{0};
    TcpOptionsSummary options{};
    std::string signature{};  // p0f-inspired compact signature
    std::uint8_t confidence{0};  // 0..100
};

/// Parses raw TCP options bytes (TLV encoded) into a structured summary.
[[nodiscard]] TcpOptionsSummary parse_tcp_options(std::span<const std::byte> options_bytes);

/// Infers OS family from an IPv4 + TCP SYN packet (passive, zero-noise).
/// Returns std::nullopt if the packet does not contain both IPv4 and TCP SYN.
[[nodiscard]] std::optional<TcpOsFingerprint> fingerprint_tcp_syn(
    const net::Ipv4Header& ip,
    const net::TcpHeader& tcp);

[[nodiscard]] std::string_view os_family_to_string(OsFamily os) noexcept;

}  // namespace silent_pulse::recon
