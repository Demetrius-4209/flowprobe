#include "flowprobe_windows/config.hpp"
#include "flowprobe_windows/engine.hpp"
#include "flowprobe_windows/logging.hpp"
#include "flowprobe_windows/version.hpp"

#include <cassert>

int main() {
    // Version checks
    const auto ver = flowprobe_windows::get_version_info();
    assert(ver.major == 0U);
    assert(ver.minor == 1U);
    assert(ver.name == "flowprobe-windows");

    // Default adapter must be \Device\NPF_Loopback (never a physical NIC)
    {
        char arg0[] = "flowprobe-windows";
        char* argv[] = {arg0};
        const auto res = flowprobe_windows::parse_cli_args(1, argv);
        assert(res.ok);
        assert(res.config.adapter_name == flowprobe_windows::kDefaultCaptureAdapter);
        assert(res.config.adapter_name == R"(\Device\NPF_Loopback)");
    }

    // --interface override and --refresh-hz / --log-level parsing
    {
        char arg0[] = "flowprobe-windows";
        char arg1[] = "--interface";
        char arg2[] = R"(\Device\NPF_{12345678-1234-1234-1234-1234567890AB})";
        char arg3[] = "--refresh-hz";
        char arg4[] = "10";
        char arg5[] = "--log-level";
        char arg6[] = "debug";
        char* argv[] = {arg0, arg1, arg2, arg3, arg4, arg5, arg6};
        const auto res = flowprobe_windows::parse_cli_args(7, argv);
        assert(res.ok);
        assert(res.config.adapter_name == arg2);
        assert(res.config.dashboard_refresh_hz == 10U);
        assert(res.config.log_level == flowprobe_windows::LogLevel::Debug);
    }

    // Engine initial/stopped state check (does not require live Npcap runtime)
    {
        flowprobe_windows::AppConfig cfg{};
        flowprobe_windows::Engine engine(cfg);
        assert(engine.state() == flowprobe_windows::EngineState::Created);
        engine.stop();
        assert(engine.state() == flowprobe_windows::EngineState::Stopped);
    }

    return 0;
}
