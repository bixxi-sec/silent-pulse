#include "silent_pulse/ffi.h"

#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <new>
#include <span>

#include "silent_pulse/dna/profiler.hpp"
#include "silent_pulse/net/packet.hpp"

struct SpProfiler {
    silent_pulse::dna::NetworkDnaProfiler inner;

    explicit SpProfiler(std::size_t max_window) noexcept : inner(max_window) {}
};

extern "C" {

SpProfiler* sp_profiler_new(size_t max_window_samples) {
    try {
        return new (std::nothrow) SpProfiler(max_window_samples);
    } catch (...) {
        return nullptr;
    }
}

void sp_profiler_free(SpProfiler* handle) {
    delete handle;
}

int sp_profiler_observe_frame(
    SpProfiler* handle,
    const uint8_t* data,
    size_t len,
    uint64_t timestamp_us) {
    if (handle == nullptr || data == nullptr || len == 0) {
        return 0;
    }
    try {
        const auto bytes = std::span<const std::byte>(
            reinterpret_cast<const std::byte*>(data), len);
        const auto parsed = silent_pulse::net::parse_packet(bytes);
        if (!parsed.has_value()) {
            return 0;
        }
        handle->inner.observe(*parsed, timestamp_us);
        return 1;
    } catch (...) {
        return 0;
    }
}

char* sp_profiler_export_json(const SpProfiler* handle) {
    if (handle == nullptr) {
        return nullptr;
    }
    try {
        const std::string json = handle->inner.to_json();
        char* out = static_cast<char*>(std::malloc(json.size() + 1));
        if (out == nullptr) {
            return nullptr;
        }
        std::memcpy(out, json.data(), json.size());
        out[json.size()] = '\0';
        return out;
    } catch (...) {
        return nullptr;
    }
}

void sp_string_free(char* ptr) {
    std::free(ptr);
}

}  // extern "C"
