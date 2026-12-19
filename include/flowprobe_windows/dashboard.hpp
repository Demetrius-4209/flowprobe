#pragma once

#include "flowprobe_windows/console.hpp"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>

namespace flowprobe_windows {

inline constexpr std::size_t kMaxRecentSuspiciousDomains = 8;
inline constexpr std::uint32_t kDashboardIntervalMs = 100;  // Exactly 100 ms (10 Hz)

struct SuspiciousDomainEntry {
    std::array<char, 256> domain{};
    double entropy{0.0};
    std::size_t label_length{0};
    bool triggered_d0{false};
    bool triggered_d1{false};
    std::chrono::steady_clock::time_point timestamp{};
};

/// Trivially-copyable snapshot transferred from Thread 2 to Thread 3
/// over a bounded SPSC queue.
struct DashboardSnapshot {
    std::uint64_t packets_captured{0};
    std::uint64_t packets_processed{0};
    std::uint64_t app_queue_drops{0};
    std::uint64_t receive_errors{0};
    std::uint64_t malformed_packets{0};
    std::uint64_t dns_queries{0};
    std::uint64_t d0_detections{0};
    std::uint64_t d1_detections{0};
    std::uint64_t dual_rule_detections{0};
    std::uint64_t active_flows{0};
    std::uint64_t expired_flows{0};
    std::uint64_t rejected_flows{0};
    std::chrono::steady_clock::time_point timestamp{};
    std::size_t recent_count{0};
    std::array<SuspiciousDomainEntry, kMaxRecentSuspiciousDomains> recent_suspicious{};
};

/// Renders a DashboardSnapshot to the Windows console using ANSI/VT escape sequences.
/// Never accesses PacketPool or FlowTable.
void render_dashboard_snapshot(const WindowsConsole& console,
                               const DashboardSnapshot& snap,
                               const char* adapter_name,
                               std::chrono::steady_clock::time_point start_time);

}  // namespace flowprobe_windows
