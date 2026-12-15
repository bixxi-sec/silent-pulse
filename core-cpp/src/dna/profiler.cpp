#include "silent_pulse/dna/profiler.hpp"

#include <algorithm>
#include <cmath>
#include <fstream>
#include <iomanip>
#include <sstream>

#include "silent_pulse/recon/tls_ja3.hpp"

namespace silent_pulse::dna {

namespace {

void push_unique(std::vector<std::string>& vec, const std::string& value) {
    if (std::find(vec.begin(), vec.end(), value) == vec.end()) {
        vec.push_back(value);
    }
}

double percentile_sorted(const std::vector<double>& sorted, double p) noexcept {
    if (sorted.empty()) {
        return 0.0;
    }
    if (sorted.size() == 1) {
        return sorted.front();
    }
    const double idx = (p / 100.0) * static_cast<double>(sorted.size() - 1);
    const auto lo = static_cast<std::size_t>(std::floor(idx));
    const auto hi = static_cast<std::size_t>(std::ceil(idx));
    if (lo == hi) {
        return sorted[lo];
    }
    const double frac = idx - static_cast<double>(lo);
    return sorted[lo] + frac * (sorted[hi] - sorted[lo]);
}

DistributionStats compute_stats(const std::vector<double>& values) {
    DistributionStats stats{};
    if (values.empty()) {
        return stats;
    }

    std::vector<double> sorted = values;
    std::sort(sorted.begin(), sorted.end());

    stats.count = sorted.size();
    stats.min = sorted.front();
    stats.max = sorted.back();

    double sum = 0.0;
    for (double v : sorted) {
        sum += v;
    }
    stats.mean = sum / static_cast<double>(sorted.size());

    double sq_diff_sum = 0.0;
    for (double v : sorted) {
        const double d = v - stats.mean;
        sq_diff_sum += d * d;
    }
    stats.stddev = std::sqrt(sq_diff_sum / static_cast<double>(sorted.size()));

    stats.p50 = percentile_sorted(sorted, 50.0);
    stats.p90 = percentile_sorted(sorted, 90.0);
    stats.p99 = percentile_sorted(sorted, 99.0);
    return stats;
}

std::vector<HistogramBin> build_histogram(
    const std::vector<double>& values,
    const std::vector<std::pair<std::uint64_t, std::uint64_t>>& ranges) {
    std::vector<HistogramBin> bins;
    bins.reserve(ranges.size());
    for (const auto& [lo, hi] : ranges) {
        bins.push_back(HistogramBin{lo, hi, 0});
    }

    for (double v : values) {
        const auto iv = static_cast<std::uint64_t>(v < 0.0 ? 0.0 : v);
        for (auto& bin : bins) {
            const bool ge_lo = iv >= bin.lower_bound;
            const bool le_hi = (bin.upper_bound == 0) || (iv <= bin.upper_bound);
            if (ge_lo && le_hi) {
                ++bin.count;
                break;
            }
        }
    }
    return bins;
}

std::string json_escape(std::string_view input) {
    std::string out;
    out.reserve(input.size() + 4);
    for (char c : input) {
        switch (c) {
            case '"':
                out += "\\\"";
                break;
            case '\\':
                out += "\\\\";
                break;
            case '\n':
                out += "\\n";
                break;
            case '\r':
                out += "\\r";
                break;
            case '\t':
                out += "\\t";
                break;
            default:
                out.push_back(c);
                break;
        }
    }
    return out;
}

void write_stats_json(std::ostringstream& oss, const DistributionStats& s, const char* indent) {
    oss << "{\n"
        << indent << "  \"count\": " << s.count << ",\n"
        << indent << "  \"min\": " << std::fixed << std::setprecision(2) << s.min << ",\n"
        << indent << "  \"max\": " << s.max << ",\n"
        << indent << "  \"mean\": " << s.mean << ",\n"
        << indent << "  \"stddev\": " << s.stddev << ",\n"
        << indent << "  \"p50\": " << s.p50 << ",\n"
        << indent << "  \"p90\": " << s.p90 << ",\n"
        << indent << "  \"p99\": " << s.p99 << "\n"
        << indent << "}";
}

void write_histogram_json(
    std::ostringstream& oss,
    const std::vector<HistogramBin>& bins,
    const char* indent) {
    oss << "[\n";
    for (std::size_t i = 0; i < bins.size(); ++i) {
        oss << indent << "  {\"min\": " << bins[i].lower_bound
            << ", \"max\": " << bins[i].upper_bound
            << ", \"count\": " << bins[i].count << "}";
        if (i + 1 < bins.size()) {
            oss << ',';
        }
        oss << '\n';
    }
    oss << indent << "]";
}

void write_string_array_json(std::ostringstream& oss, const std::vector<std::string>& arr) {
    oss << '[';
    for (std::size_t i = 0; i < arr.size(); ++i) {
        if (i > 0) {
            oss << ", ";
        }
        oss << '"' << json_escape(arr[i]) << '"';
    }
    oss << ']';
}

}  // namespace

void NetworkDnaProfiler::observe(const net::ParsedPacket& packet, std::uint64_t timestamp_us) {
    ++total_packets_;
    total_bytes_ += packet.raw_length;
    packet_sizes_.push_back(static_cast<double>(packet.raw_length));

    if (last_timestamp_us_.has_value()) {
        const std::uint64_t delta =
            (timestamp_us >= *last_timestamp_us_) ? (timestamp_us - *last_timestamp_us_) : 0;
        inter_arrival_us_.push_back(static_cast<double>(delta));
    }
    last_timestamp_us_ = timestamp_us;

    if (packet.tcp.has_value()) {
        ++tcp_packets_;
    } else if (packet.udp.has_value()) {
        ++udp_packets_;
    } else {
        ++other_packets_;
    }

    if (!packet.ipv4.has_value()) {
        return;
    }

    const std::string src_ip = net::format_ipv4(packet.ipv4->src_ip);
    HostProfile& host = hosts_[src_ip];
    if (host.ip.empty()) {
        host.ip = src_ip;
    }
    ++host.packet_count;
    host.byte_count += packet.raw_length;

    if (packet.tcp.has_value()) {
        // Passive OS fingerprinting on initial TCP SYN
        if (const auto fp = recon::fingerprint_tcp_syn(*packet.ipv4, *packet.tcp)) {
            if (host.os_family == recon::OsFamily::kUnknown || fp->confidence >= 70) {
                host.os_family = fp->os_family;
                host.os_signature = fp->signature;
            }
        }

        // Passive TLS ClientHello / JA3 + SNI extraction
        if (!packet.tcp->payload.empty()) {
            if (const auto tls = recon::parse_tls_client_hello(packet.tcp->payload)) {
                push_unique(host.ja3_hashes, tls->ja3_hash);
                if (tls->sni.has_value()) {
                    push_unique(host.observed_snis, *tls->sni);
                }
            }
        }
    }
}

NetworkDnaSnapshot NetworkDnaProfiler::snapshot() const {
    static const std::vector<std::pair<std::uint64_t, std::uint64_t>> kSizeRanges = {
        {0, 64},
        {65, 128},
        {129, 256},
        {257, 512},
        {513, 1024},
        {1025, 1518},
        {1519, 0},
    };

    static const std::vector<std::pair<std::uint64_t, std::uint64_t>> kIatRanges = {
        {0, 1000},            // <= 1 ms
        {1001, 10000},        // 1 - 10 ms
        {10001, 50000},       // 10 - 50 ms
        {50001, 250000},      // 50 - 250 ms
        {250001, 1000000},    // 250 ms - 1 s
        {1000001, 0},         // > 1 s
    };

    NetworkDnaSnapshot snap{};
    snap.total_packets = total_packets_;
    snap.total_bytes = total_bytes_;
    snap.tcp_packets = tcp_packets_;
    snap.udp_packets = udp_packets_;
    snap.other_packets = other_packets_;

    snap.packet_size_bytes = compute_stats(packet_sizes_);
    snap.inter_arrival_us = compute_stats(inter_arrival_us_);
    snap.packet_size_histogram = build_histogram(packet_sizes_, kSizeRanges);
    snap.inter_arrival_us_histogram = build_histogram(inter_arrival_us_, kIatRanges);

    snap.hosts.reserve(hosts_.size());
    for (const auto& [ip, profile] : hosts_) {
        snap.hosts.push_back(profile);
    }
    return snap;
}

std::string NetworkDnaProfiler::to_json() const {
    const NetworkDnaSnapshot snap = snapshot();
    std::ostringstream oss;

    oss << "{\n"
        << "  \"schema_version\": \"1.0\",\n"
        << "  \"summary\": {\n"
        << "    \"total_packets\": " << snap.total_packets << ",\n"
        << "    \"total_bytes\": " << snap.total_bytes << ",\n"
        << "    \"tcp_packets\": " << snap.tcp_packets << ",\n"
        << "    \"udp_packets\": " << snap.udp_packets << ",\n"
        << "    \"other_packets\": " << snap.other_packets << "\n"
        << "  },\n"
        << "  \"packet_size_bytes\": ";
    write_stats_json(oss, snap.packet_size_bytes, "  ");
    oss << ",\n  \"inter_arrival_us\": ";
    write_stats_json(oss, snap.inter_arrival_us, "  ");
    oss << ",\n  \"packet_size_histogram\": ";
    write_histogram_json(oss, snap.packet_size_histogram, "  ");
    oss << ",\n  \"inter_arrival_us_histogram\": ";
    write_histogram_json(oss, snap.inter_arrival_us_histogram, "  ");
    oss << ",\n  \"hosts\": [\n";

    for (std::size_t i = 0; i < snap.hosts.size(); ++i) {
        const auto& h = snap.hosts[i];
        oss << "    {\n"
            << "      \"ip\": \"" << json_escape(h.ip) << "\",\n"
            << "      \"os_family\": \"" << recon::os_family_to_string(h.os_family) << "\",\n"
            << "      \"os_signature\": \"" << json_escape(h.os_signature) << "\",\n"
            << "      \"packet_count\": " << h.packet_count << ",\n"
            << "      \"byte_count\": " << h.byte_count << ",\n"
            << "      \"ja3_hashes\": ";
        write_string_array_json(oss, h.ja3_hashes);
        oss << ",\n      \"observed_snis\": ";
        write_string_array_json(oss, h.observed_snis);
        oss << "\n    }";
        if (i + 1 < snap.hosts.size()) {
            oss << ',';
        }
        oss << '\n';
    }

    oss << "  ]\n"
        << "}\n";

    return oss.str();
}

bool NetworkDnaProfiler::export_json_file(const std::string& file_path) const {
    std::ofstream ofs(file_path, std::ios::out | std::ios::trunc);
    if (!ofs.is_open()) {
        return false;
    }
    ofs << to_json();
    return ofs.good();
}

}  // namespace silent_pulse::dna
