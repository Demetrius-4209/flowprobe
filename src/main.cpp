#include "flowprobe_windows/capture_engine.hpp"
#include "flowprobe_windows/config.hpp"
#include "flowprobe_windows/console.hpp"
#include "flowprobe_windows/engine.hpp"
#include "flowprobe_windows/logging.hpp"
#include "flowprobe_windows/version.hpp"

#include <atomic>
#include <iostream>

int main(int argc, char* argv[]) {
    const auto cli = flowprobe_windows::parse_cli_args(argc, argv);
    if (!cli.ok) {
        std::cerr << "Error: " << cli.error_message << "\n\n"
                  << flowprobe_windows::format_usage();
        return 1;
    }

    if (cli.config.show_help) {
        std::cout << flowprobe_windows::format_usage();
        return 0;
    }

    if (cli.config.show_version) {
        const auto ver = flowprobe_windows::get_version_info();
        std::cout << ver.name << " " << ver.version_string
                  << " (" << flowprobe_windows::compiler_name() << ")\n";
        return 0;
    }

    if (cli.config.list_interfaces) {
        const auto adapters = flowprobe_windows::CaptureEngine::enumerate_adapters();
        if (adapters.empty()) {
            std::cout << "No Npcap adapters found.\n";
            return 1;
        }
        for (std::size_t i = 0; i < adapters.size(); ++i) {
            std::cout << "[" << i << "] " << adapters[i].device_name
                      << "  (" << adapters[i].description << ")\n";
        }
        return 0;
    }

    flowprobe_windows::Logger::instance().set_level(cli.config.log_level);

    std::atomic<bool> stop_requested{false};
    flowprobe_windows::WindowsConsole console;
    if (!console.initialize(stop_requested)) {
        flowprobe_windows::log_error("Failed to initialize Windows console");
        return 1;
    }

    flowprobe_windows::Engine engine(cli.config);
    if (!engine.initialize()) {
        console.shutdown();
        flowprobe_windows::log_error("Failed to initialize engine");
        return 1;
    }

    if (!engine.start(stop_requested)) {
        engine.stop();
        console.shutdown();
        flowprobe_windows::log_error("Failed to start engine");
        return 1;
    }

    engine.run_dashboard_loop(console, stop_requested);
    engine.stop();
    console.shutdown();
    return 0;
}
