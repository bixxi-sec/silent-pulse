#pragma once

#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <vector>

#include "silent_pulse/net/packet.hpp"
#include "silent_pulse/recon/fingerprint.hpp"

namespace silent_pulse::dna {

struct HistogramBin {
    std::uint64_t lower_bound{0};
    std::uint64_t upper_bound{0};  // 0 means unbounded (open-ended last bin)
    std::uint64_t count{0};
};

struct DistributionStats {
    std::uint64_t count{0};
    double min{0.0};
    double max{0.0};
    double mean{0.0};
    double stddev{0.0};
    double p50{0.0};
    double p90{0.0};
    double p99{0.0};
};

struct HostProfile {
    std::string ip{};
    recon::OsFamily os_family{recon::OsFamily::kUnknown};
    std::string os_signature{};
    std::uint64_t packet_count{0};
    std::uint64_t byte_count{0};
    std::vector<std::string> ja3_hashes{};
    std::vector<std::string> observed_snis{};
};

struct NetworkDnaSnapshot {
    std::uint64_t total_packets{0};
    std::uint64_t total_bytes{0};
    std::uint64_t tcp_packets{0};
    std::uint64_t udp_packets{0};
    std::uint64_t other_packets{0};

    DistributionStats packet_size_bytes{};
    DistributionStats inter_arrival_us{};
    std::vector<HistogramBin> packet_size_histogram{};
    std::vector<HistogramBin> inter_arrival_us_histogram{};
    std::vector<HostProfile> hosts{};
};

/// Passive statistical profiler that learns a network's "DNA"
/// (packet size distribution, inter-arrival timing rhythm, host OS & TLS fingerprints)
/// and exports it as JSON for the Rust adaptive covert-channel engine (Phase 2/3).
class NetworkDnaProfiler {
public:
    /// Observes a parsed packet arriving at `timestamp_us` (monotonic microseconds).
    void observe(const net::ParsedPacket& packet, std::uint64_t timestamp_us);

    /// Computes a full statistical snapshot of the observed traffic so far.
    [[nodiscard]] NetworkDnaSnapshot snapshot() const;

    /// Serializes the current Network DNA snapshot to formatted JSON (zero dependencies).
    [[nodiscard]] std::string to_json() const;

    /// Writes the JSON Network DNA profile to a file on disk.
    [[nodiscard]] bool export_json_file(const std::string& file_path) const;

private:
    std::uint64_t total_packets_{0};
    std::uint64_t total_bytes_{0};
    std::uint64_t tcp_packets_{0};
    std::uint64_t udp_packets_{0};
    std::uint64_t other_packets_{0};

    std::optional<std::uint64_t> last_timestamp_us_{};
    std::vector<double> packet_sizes_{};
    std::vector<double> inter_arrival_us_{};
    std::map<std::string, HostProfile> hosts_{};
};

}  // namespace silent_pulse::dna
