#pragma once

#include "flowprobe_windows/capture_engine.hpp"
#include "flowprobe_windows/config.hpp"
#include "flowprobe_windows/console.hpp"
#include "flowprobe_windows/dashboard.hpp"
#include "flowprobe_windows/spsc_queue.hpp"

#include <atomic>
#include <cstdint>
#include <thread>

namespace flowprobe_windows {

enum class EngineState : std::uint8_t {
    Created = 0,
    Initialized = 1,
    Running = 2,
    Stopped = 3,
};

/// Coordinates the 3-thread application lifecycle:
///   Thread 1: Capture thread (CaptureEngine via Npcap Packet.dll -> PacketPool)
///   Thread 2: Processing thread (PacketPool -> Parser -> FlowTable -> DnsDetector -> snapshot_queue_)
///   Thread 3: Dashboard thread (main thread, 100 ms WaitableTimer, reads snapshot_queue_ only)
class Engine {
public:
    explicit Engine(AppConfig config);
    ~Engine();

    Engine(const Engine&) = delete;
    Engine& operator=(const Engine&) = delete;

    [[nodiscard]] bool initialize();
    [[nodiscard]] bool start(std::atomic<bool>& stop_flag);
    void run_dashboard_loop(WindowsConsole& console, std::atomic<bool>& stop_flag);
    void stop() noexcept;

    [[nodiscard]] EngineState state() const noexcept {
        return state_.load(std::memory_order_acquire);
    }

    [[nodiscard]] const CaptureMetrics& capture_metrics() const noexcept {
        return capture_metrics_;
    }

private:
    void capture_worker(const std::atomic<bool>& stop_flag) noexcept;
    void analysis_worker(const std::atomic<bool>& stop_flag) noexcept;

    AppConfig config_;
    CaptureEngine capture_engine_;
    CaptureMetrics capture_metrics_{};
    SpscQueue<DashboardSnapshot, 16> snapshot_queue_{};
    std::atomic<EngineState> state_{EngineState::Created};
    std::atomic<bool> internal_stop_{false};
    std::thread capture_thread_;
    std::thread analysis_thread_;
};

}  // namespace flowprobe_windows
