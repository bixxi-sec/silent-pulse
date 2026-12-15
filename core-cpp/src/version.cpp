#include "silent_pulse/version.hpp"

namespace silent_pulse {

std::string_view build_info() noexcept {
#if defined(_WIN32)
    return "Windows / C++20";
#elif defined(__linux__)
    return "Linux / C++20";
#elif defined(__APPLE__)
    return "macOS / C++20";
#else
    return "Unknown OS / C++20";
#endif
}

}  // namespace silent_pulse
