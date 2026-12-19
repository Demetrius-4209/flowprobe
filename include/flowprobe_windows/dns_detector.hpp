#pragma once

#include "flowprobe_windows/packet_parser.hpp"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace flowprobe_windows {

struct DnsDetectorConfig {
    double entropy_threshold{3.6};
    std::size_t min_entropy_label_len{12};
    std::size_t max_normal_label_len{50};
};

struct DnsDetectionRecord {
    std::string full_domain;
    std::string leftmost_label;
    double entropy{0.0};
    std::size_t label_length{0};
    std::uint32_t src_ip{0};
    std::uint32_t dst_ip{0};
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    bool triggered_d0{false};
    bool triggered_d1{false};
    std::chrono::steady_clock::time_point timestamp{};

    [[nodiscard]] bool triggered() const noexcept { return triggered_d0 || triggered_d1; }

    [[nodiscard]] std::string triggered_rules_string() const {
        if (triggered_d0 && triggered_d1) {
            return "D0,D1";
        }
        if (triggered_d0) {
            return "D0";
        }
        if (triggered_d1) {
            return "D1";
        }
        return "NONE";
    }
};

/// Deterministic, non-ML DNS anomaly detector implementing rules D0 and D1.
class DnsDetector {
public:
    explicit DnsDetector(DnsDetectorConfig config = {}) noexcept : config_(config) {}

    [[nodiscard]] static std::string_view extract_leftmost_label(std::string_view qname) noexcept;
    [[nodiscard]] static double shannon_entropy(std::string_view label) noexcept;

    [[nodiscard]] DnsDetectionRecord evaluate(
        const ParsedDnsPacket& pkt,
        std::chrono::steady_clock::time_point timestamp) const;

    [[nodiscard]] const DnsDetectorConfig& config() const noexcept { return config_; }

private:
    DnsDetectorConfig config_;
};

}  // namespace flowprobe_windows
