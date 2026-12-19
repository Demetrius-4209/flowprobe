#pragma once

#include "flowprobe_windows/packet_pool.hpp"

#include <atomic>
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace flowprobe_windows {

struct NpcapAdapterInfo {
    std::string device_name;
    std::string description;
};

struct CaptureMetrics {
    std::atomic<std::uint64_t> packets_captured{0};
    std::atomic<std::uint64_t> app_queue_drops{0};
    std::atomic<std::uint64_t> receive_calls{0};
    std::atomic<std::uint64_t> receive_errors{0};
};

/// Thread 1 Windows capture engine backed by Npcap SDK Packet.dll.
/// Performs zero packet parsing and transfers only uint32_t slot indexes.
class CaptureEngine {
public:
    static constexpr int kReadTimeoutMs = 50;
    static constexpr int kKernelBufferBytes = 2 * 1024 * 1024;
    static constexpr int kMinToCopyBytes = 4096;

    CaptureEngine();
    ~CaptureEngine();

    CaptureEngine(const CaptureEngine&) = delete;
    CaptureEngine& operator=(const CaptureEngine&) = delete;

    /// Enumerates available Npcap adapters via PacketGetAdapterNames for diagnostics.
    [[nodiscard]] static std::vector<NpcapAdapterInfo> enumerate_adapters();

    /// Explicitly opens the configured Npcap adapter and configures bounded read timeout
    /// and pre-allocated receive buffer.
    [[nodiscard]] bool open(const std::string& adapter_name, std::string& error_out);

    /// Closes Packet.dll handles safely.
    void close() noexcept;

    /// Runs Thread 1 capture loop until `stop_flag` is set.
    /// Does not spawn any additional threads or perform packet parsing.
    void run(PacketPool& pool,
             const std::atomic<bool>& stop_flag,
             CaptureMetrics& metrics) noexcept;

    [[nodiscard]] bool is_open() const noexcept;
    [[nodiscard]] const std::string& adapter_name() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

}  // namespace flowprobe_windows
