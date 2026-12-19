#include "flowprobe_windows/config.hpp"
#include "flowprobe_windows/console.hpp"
#include "flowprobe_windows/dashboard.hpp"
#include "flowprobe_windows/engine.hpp"
#include "flowprobe_windows/pcap_reader.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <string>
#include <thread>
#include <vector>

namespace {

void test_three_thread_startup_shutdown_and_10hz_pacing() {
    assert(flowprobe_windows::kDashboardIntervalMs == 100U);

    flowprobe_windows::AppConfig cfg{};
    cfg.dry_run_no_capture = true;
    cfg.dashboard_refresh_hz = 10U;

    flowprobe_windows::Engine engine(cfg);
    assert(engine.initialize());

    std::atomic<bool> stop_flag{false};
    flowprobe_windows::WindowsConsole console;
    assert(engine.start(stop_flag));
    assert(engine.state() == flowprobe_windows::EngineState::Running);

    // Stop after 250 ms (~2-3 ticks at 10 Hz) from a timer helper thread
    std::thread stopper([&]() {
        std::this_thread::sleep_for(std::chrono::milliseconds(250));
        stop_flag.store(true, std::memory_order_release);
    });

    const auto t0 = std::chrono::steady_clock::now();
    engine.run_dashboard_loop(console, stop_flag);
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();

    stopper.join();
    engine.stop();
    assert(engine.state() == flowprobe_windows::EngineState::Stopped);
    // Verify loop paced rather than spinning or exiting prematurely
    assert(elapsed_ms >= 200);
}

void test_pcap_loading_valid_and_malformed() {
    const std::string valid_path = "test_valid_sample.pcap";
    const std::string bad_path = "test_bad_sample.pcap";

    // Write a minimal valid 1-packet PCAP
    {
        std::ofstream out(valid_path, std::ios::binary | std::ios::trunc);
        assert(static_cast<bool>(out));
        const std::uint32_t ghdr[6] = {
            0xA1B2C3D4U,
            0x00040002U,  // version 2.4
            0U,
            0U,
            65535U,
            1U,           // LINKTYPE_ETHERNET
        };
        out.write(reinterpret_cast<const char*>(ghdr), sizeof(ghdr));

        const std::uint32_t phdr[4] = {1700000000U, 0U, 14U, 14U};
        out.write(reinterpret_cast<const char*>(phdr), sizeof(phdr));
        const std::uint8_t eth[14] = {0};
        out.write(reinterpret_cast<const char*>(eth), sizeof(eth));
    }

    std::vector<std::vector<std::uint8_t>> frames;
    std::string err;
    assert(flowprobe_windows::load_pcap_frames(valid_path, frames, err));
    assert(frames.size() == 1U);
    assert(frames[0].size() == 14U);

    // Write malformed PCAP (bad magic)
    {
        std::ofstream out(bad_path, std::ios::binary | std::ios::trunc);
        const std::uint32_t bad_magic = 0xDEADBEEFU;
        out.write(reinterpret_cast<const char*>(&bad_magic), sizeof(bad_magic));
    }
    assert(!flowprobe_windows::load_pcap_frames(bad_path, frames, err));

    std::remove(valid_path.c_str());
    std::remove(bad_path.c_str());
}

}  // namespace

int main() {
    test_three_thread_startup_shutdown_and_10hz_pacing();
    test_pcap_loading_valid_and_malformed();
    return 0;
}
