#pragma once

#include <string_view>

namespace silent_pulse {

inline constexpr std::string_view kProjectName = "Silent-Pulse Core (C++)";
inline constexpr std::string_view kVersion = "0.1.0";

std::string_view build_info() noexcept;

}  // namespace silent_pulse
