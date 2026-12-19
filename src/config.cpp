#include "flowprobe_windows/config.hpp"

#include <cstdlib>
#include <string_view>

namespace flowprobe_windows {
namespace {

bool parse_log_level(std::string_view val, LogLevel& out) noexcept {
    if (val == "trace") {
        out = LogLevel::Trace;
        return true;
    }
    if (val == "debug") {
        out = LogLevel::Debug;
        return true;
    }
    if (val == "info") {
        out = LogLevel::Info;
        return true;
    }
    if (val == "warn") {
        out = LogLevel::Warn;
        return true;
    }
    if (val == "error") {
        out = LogLevel::Error;
        return true;
    }
    return false;
}

}  // namespace

std::string format_usage() {
    return "flowprobe-windows - Windows-native passive DNS analyzer\n"
           "Usage:\n"
           "  flowprobe-windows [options]\n\n"
           "Options:\n"
           "  -h, --help                Show this help message\n"
           "  -v, --version             Show version information\n"
           "  --list-interfaces         Enumerate available Npcap adapters and exit\n"
           "  -i, --interface <name>    Npcap adapter device name (default: \\Device\\NPF_Loopback)\n"
           "  -r, --refresh-hz <hz>     Dashboard refresh rate in Hz (1..60, default: 10)\n"
           "  -l, --log-level <level>   trace | debug | info | warn | error\n";
}

CliParseResult parse_cli_args(int argc, char* argv[]) {
    CliParseResult result{};

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "-h" || arg == "--help") {
            result.config.show_help = true;
            return result;
        }
        if (arg == "-v" || arg == "--version") {
            result.config.show_version = true;
            return result;
        }
        if (arg == "--list-interfaces") {
            result.config.list_interfaces = true;
            return result;
        }
        if (arg == "-i" || arg == "--interface" || arg == "-a" || arg == "--adapter") {
            if (i + 1 >= argc) {
                result.ok = false;
                result.error_message = "Missing value for --interface";
                return result;
            }
            result.config.adapter_name = argv[++i];
            continue;
        }
        if (arg == "-r" || arg == "--refresh-hz") {
            if (i + 1 >= argc) {
                result.ok = false;
                result.error_message = "Missing value for --refresh-hz";
                return result;
            }
            const long hz = std::strtol(argv[++i], nullptr, 10);
            if (hz < 1 || hz > 60) {
                result.ok = false;
                result.error_message = "--refresh-hz must be between 1 and 60";
                return result;
            }
            result.config.dashboard_refresh_hz = static_cast<std::uint32_t>(hz);
            continue;
        }
        if (arg == "-l" || arg == "--log-level") {
            if (i + 1 >= argc) {
                result.ok = false;
                result.error_message = "Missing value for --log-level";
                return result;
            }
            if (!parse_log_level(argv[++i], result.config.log_level)) {
                result.ok = false;
                result.error_message = "Invalid --log-level value";
                return result;
            }
            continue;
        }

        result.ok = false;
        result.error_message = std::string("Unknown argument: ") + std::string(arg);
        return result;
    }

    return result;
}

}  // namespace flowprobe_windows
