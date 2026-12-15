#pragma once

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SpProfiler SpProfiler;

/// Allocates a new C++ NetworkDnaProfiler with a rolling window of `max_window_samples`.
SpProfiler* sp_profiler_new(size_t max_window_samples);

/// Destroys a profiler previously allocated with `sp_profiler_new`.
void sp_profiler_free(SpProfiler* handle);

/// Parses a raw Ethernet frame and records it into the profiler.
/// Returns 1 if the frame was valid and observed, 0 otherwise.
int sp_profiler_observe_frame(
    SpProfiler* handle,
    const uint8_t* data,
    size_t len,
    uint64_t timestamp_us);

/// Serializes the current Network DNA snapshot to a NUL-terminated JSON string.
/// Caller must release the returned pointer using `sp_string_free`.
char* sp_profiler_export_json(const SpProfiler* handle);

/// Releases a string returned by `sp_profiler_export_json`.
void sp_string_free(char* ptr);

#ifdef __cplusplus
}
#endif
