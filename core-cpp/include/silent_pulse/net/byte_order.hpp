#pragma once

#include <cstddef>
#include <cstdint>
#include <span>

namespace silent_pulse::net {

/// Reads an unsigned 16-bit big-endian (network byte order) integer at `offset`.
constexpr std::uint16_t read_be16(std::span<const std::byte> buf, std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(buf[offset])) << 8U) |
        static_cast<std::uint16_t>(std::to_integer<std::uint8_t>(buf[offset + 1])));
}

/// Reads an unsigned 32-bit big-endian (network byte order) integer at `offset`.
constexpr std::uint32_t read_be32(std::span<const std::byte> buf, std::size_t offset) noexcept {
    return (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(buf[offset])) << 24U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(buf[offset + 1])) << 16U) |
           (static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(buf[offset + 2])) << 8U) |
           static_cast<std::uint32_t>(std::to_integer<std::uint8_t>(buf[offset + 3]));
}

/// Reads a single unsigned byte at `offset`.
constexpr std::uint8_t read_u8(std::span<const std::byte> buf, std::size_t offset) noexcept {
    return std::to_integer<std::uint8_t>(buf[offset]);
}

}  // namespace silent_pulse::net
