#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace silent_pulse::recon {

struct TlsClientHelloInfo {
    std::uint16_t client_version{0};
    std::vector<std::uint16_t> cipher_suites{};
    std::vector<std::uint16_t> extensions{};
    std::vector<std::uint16_t> elliptic_curves{};
    std::vector<std::uint8_t> ec_point_formats{};
    std::optional<std::string> sni{};  // Server Name Indication (extension 0x0000)

    std::string ja3_string{};  // Canonical JA3 string (GREASE filtered)
    std::string ja3_hash{};    // Lowercase 32-char MD5 hex of ja3_string
};

/// Returns true if a 16-bit TLS identifier is a GREASE value (RFC 8701).
[[nodiscard]] constexpr bool is_tls_grease(std::uint16_t val) noexcept {
    return (val & 0x0F0FU) == 0x0A0AU && ((val >> 8U) == (val & 0x00FFU));
}

/// Computes RFC 1321 MD5 hash and returns a 32-character lowercase hex string.
[[nodiscard]] std::string md5_hex(std::string_view input);

/// Parses a TLS ClientHello from a TCP payload and computes its JA3 fingerprint + SNI.
[[nodiscard]] std::optional<TlsClientHelloInfo> parse_tls_client_hello(
    std::span<const std::byte> tcp_payload);

}  // namespace silent_pulse::recon
