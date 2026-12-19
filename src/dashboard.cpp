#include "flowprobe_windows/dashboard.hpp"
#include "flowprobe_windows/version.hpp"

#include <cstdio>
#include <string>

namespace flowprobe_windows {

void render_dashboard_snapshot(const WindowsConsole& console,
                               const DashboardSnapshot& snap,
                               const char* adapter_name,
                               std::chrono::steady_clock::time_point start_time) {
    if (!console.is_tty()) {
        return;
    }

    const auto ver = get_version_info();
    const auto uptime_sec = std::chrono::duration_cast<std::chrono::seconds>(
        (snap.timestamp.time_since_epoch().count() > 0 ? snap.timestamp : start_time) -
        start_time);

    std::string out;
    out.reserve(4096);

    char line[512]{};
    out += "\x1b[H";
    std::snprintf(line, sizeof(line),
                  "\x1b[1;36mFlowProbe-Windows %s\x1b[0m (%s) | Adapter: %s | Refresh rate: 10 Hz | Uptime: %llds\x1b[K\n",
                  ver.version_string.data(),
                  compiler_name().data(),
                  adapter_name != nullptr ? adapter_name : "",
                  static_cast<long long>(uptime_sec.count()));
    out += line;
    out += "--------------------------------------------------------------------------------\x1b[K\n";

    std::snprintf(line, sizeof(line),
                  "Captured: %llu  |  Processed: %llu  |  Queue drops: %llu  |  Receive errors: %llu\x1b[K\n",
                  static_cast<unsigned long long>(snap.packets_captured),
                  static_cast<unsigned long long>(snap.packets_processed),
                  static_cast<unsigned long long>(snap.app_queue_drops),
                  static_cast<unsigned long long>(snap.receive_errors));
    out += line;

    std::snprintf(line, sizeof(line),
                  "DNS Queries: %llu  |  Malformed: %llu  |  \x1b[1;33mD0: %llu\x1b[0m  |  \x1b[1;35mD1: %llu\x1b[0m  |  \x1b[1;31mD0+D1: %llu\x1b[0m\x1b[K\n",
                  static_cast<unsigned long long>(snap.dns_queries),
                  static_cast<unsigned long long>(snap.malformed_packets),
                  static_cast<unsigned long long>(snap.d0_detections),
                  static_cast<unsigned long long>(snap.d1_detections),
                  static_cast<unsigned long long>(snap.dual_rule_detections));
    out += line;

    std::snprintf(line, sizeof(line),
                  "Flows Active: %llu  |  Expired: %llu  |  Rejected: %llu\x1b[K\n",
                  static_cast<unsigned long long>(snap.active_flows),
                  static_cast<unsigned long long>(snap.expired_flows),
                  static_cast<unsigned long long>(snap.rejected_flows));
    out += line;

    out += "--------------------------------------------------------------------------------\x1b[K\n";
    out += "Recent Suspicious Domains (q / Esc / Ctrl+C to exit):\x1b[K\n";

    if (snap.recent_count == 0U) {
        out += "  (no suspicious DNS queries observed)\x1b[K\n";
    } else {
        for (std::size_t i = 0; i < snap.recent_count; ++i) {
            const auto& entry = snap.recent_suspicious[i];
            const char* color = "\x1b[0m";
            const char* rules = "NONE";
            if (entry.triggered_d0 && entry.triggered_d1) {
                color = "\x1b[1;31m";  // Bright Red for dual-rule D0+D1
                rules = "D0,D1";
            } else if (entry.triggered_d0) {
                color = "\x1b[1;33m";  // Yellow for D0 entropy
                rules = "D0";
            } else if (entry.triggered_d1) {
                color = "\x1b[1;35m";  // Magenta for D1 length
                rules = "D1";
            }

            const auto age_sec = std::chrono::duration_cast<std::chrono::seconds>(
                snap.timestamp - entry.timestamp);
            std::snprintf(line, sizeof(line),
                          "  %s[%-5s]\x1b[0m H=%.2f len=%zu age=%llds  %s\x1b[K\n",
                          color,
                          rules,
                          entry.entropy,
                          entry.label_length,
                          static_cast<long long>(age_sec.count()),
                          entry.domain.data());
            out += line;
        }
    }

    out += "\x1b[J";
    console.write(out);
}

}  // namespace flowprobe_windows
