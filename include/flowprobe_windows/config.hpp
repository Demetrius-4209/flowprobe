#pragma once

#include "flowprobe_windows/logging.hpp"

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace flowprobe_windows {

inline constexpr std::string_view kDefaultCaptureAdapter = R"(\Device\NPF_Loopback)";

struct AppConfig {
    std::string adapter_name{kDefaultCaptureAdapter};
    std::size_t packet_pool_capacity{8192};
    std::size_t max_flow_entries{4096};
    std::uint32_t flow_idle_timeout_sec{60};
    double d0_entropy_threshold{3.6};
    std::size_t d0_min_label_len{12};
    std::size_t d1_max_label_len{50};
    std::uint32_t dashboard_refresh_hz{10};
    bool thermal_conscious_mode{true};
    bool dry_run_no_capture{false};
    bool list_interfaces{false};
    bool show_help{false};
    bool show_version{false};
    LogLevel log_level{LogLevel::Info};
};

struct CliParseResult {
    bool ok{true};
    std::string error_message;
    AppConfig config;
};

[[nodiscard]] CliParseResult parse_cli_args(int argc, char* argv[]);
[[nodiscard]] std::string format_usage();

}  // namespace flowprobe_windows
