#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <span>
#include <string>

namespace silent_pulse::net {

struct LiveCaptureConfig {
    std::string interface_name{};
    std::size_t max_packets{500};
    std::uint32_t timeout_sec{30};
};

/// Zero-dependency Linux AF_PACKET raw socket capture engine.
/// On non-Linux hosts, compiles cleanly and reports an informative unsupported-platform message.
class LiveCapture {
public:
    using FrameCallback = std::function<void(std::span<const std::byte>, std::uint64_t)>;

    /// Captures up to `cfg.max_packets` raw Ethernet frames (or until `cfg.timeout_sec` elapses)
    /// from `cfg.interface_name`, invoking `on_frame(raw_bytes, timestamp_us)` for each frame.
    [[nodiscard]] static bool capture(
        const LiveCaptureConfig& cfg,
        const FrameCallback& on_frame,
        std::string& error_out);
};

}  // namespace silent_pulse::net
