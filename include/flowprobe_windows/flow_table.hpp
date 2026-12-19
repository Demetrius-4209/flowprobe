#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <unordered_map>

namespace flowprobe_windows {

struct FlowKey {
    std::uint32_t src_ip{0};
    std::uint32_t dst_ip{0};
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint8_t protocol{17};

    [[nodiscard]] bool operator==(const FlowKey& other) const noexcept = default;
};

struct FlowKeyHash {
    [[nodiscard]] std::size_t operator()(const FlowKey& k) const noexcept {
        std::size_t h = static_cast<std::size_t>(k.src_ip) * 0x9E3779B1U;
        h ^= static_cast<std::size_t>(k.dst_ip) + 0x9E3779B9U + (h << 6U) + (h >> 2U);
        const std::size_t ports =
            (static_cast<std::size_t>(k.src_port) << 16U) | static_cast<std::size_t>(k.dst_port);
        h ^= ports + 0x9E3779B9U + (h << 6U) + (h >> 2U);
        h ^= static_cast<std::size_t>(k.protocol);
        return h;
    }
};

struct FlowStats {
    std::uint64_t packets{0};
    std::uint64_t dns_queries{0};
    std::chrono::steady_clock::time_point first_seen{};
    std::chrono::steady_clock::time_point last_seen{};
};

struct FlowTableMetrics {
    std::uint64_t created_flows{0};
    std::uint64_t expired_flows{0};
    std::uint64_t rejected_flows{0};
};

/// Bounded five-tuple flow table backed by std::unordered_map.
/// Accessed exclusively by Thread 2 (no locks required).
class FlowTable {
public:
    FlowTable(std::size_t max_flows, std::chrono::seconds idle_timeout);

    /// Updates an existing flow or inserts a new one if capacity allows.
    /// Returns true if the flow was tracked, false if rejected due to capacity.
    bool record_packet(const FlowKey& key,
                       bool is_dns_query,
                       std::chrono::steady_clock::time_point now);

    /// Expires all flows whose `now - last_seen >= idle_timeout_`.
    /// Returns the number of flows expired in this pass.
    std::size_t expire_idle(std::chrono::steady_clock::time_point now);

    [[nodiscard]] std::size_t size() const noexcept { return flows_.size(); }
    [[nodiscard]] std::size_t max_flows() const noexcept { return max_flows_; }
    [[nodiscard]] std::size_t bucket_count() const noexcept { return flows_.bucket_count(); }
    [[nodiscard]] const FlowTableMetrics& metrics() const noexcept { return metrics_; }
    [[nodiscard]] const FlowStats* find(const FlowKey& key) const noexcept;

private:
    std::size_t max_flows_;
    std::chrono::seconds idle_timeout_;
    std::unordered_map<FlowKey, FlowStats, FlowKeyHash> flows_;
    FlowTableMetrics metrics_{};
};

}  // namespace flowprobe_windows
