#pragma once

#include "flowprobe_windows/spsc_queue.hpp"

#include <array>
#include <atomic>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>

namespace flowprobe_windows {

inline constexpr std::size_t kPacketSlotCount = 8192;
inline constexpr std::size_t kPacketBufferSize = 2048;

struct CaptureMeta {
    std::chrono::steady_clock::time_point timestamp{};
    std::uint32_t captured_len{0};
    std::uint32_t wire_len{0};
};

struct alignas(kCacheLineBytes) PacketSlot {
    CaptureMeta meta{};
    std::array<std::byte, kPacketBufferSize> buffer{};
};

enum class SlotState : std::uint8_t {
    Free = 0,
    Capture = 1,
    Ready = 2,
    Processing = 3,
};

/// Fixed-memory, BSS-backed packet pool with 8192 pre-allocated slots.
///
/// Ownership lifecycle:
///   FREE -> CAPTURE -> READY -> PROCESSING -> FREE
///
/// Threading contract:
///   - Capture thread: ONLY consumer of free_queue_, ONLY producer of ready_queue_.
///   - Processing thread: ONLY consumer of ready_queue_, ONLY producer of free_queue_.
///   - Queues transfer uint32_t slot indexes only (never packet buffers).
class PacketPool {
public:
    static PacketPool& instance() noexcept;

    PacketPool(const PacketPool&) = delete;
    PacketPool& operator=(const PacketPool&) = delete;

    /// Resets all 8192 slots to FREE and repopulates the free queue.
    /// Must only be called when no capture or processing threads are active.
    void reset() noexcept;

    /// Capture thread only: pops a FREE slot index and transitions it to CAPTURE.
    [[nodiscard]] std::optional<std::uint32_t> acquire_for_capture() noexcept;

    /// Capture thread only: transitions CAPTURE -> READY and pushes index to ready_queue_.
    [[nodiscard]] bool publish_ready(std::uint32_t index) noexcept;

    /// Processing thread only: pops a READY slot index and transitions it to PROCESSING.
    [[nodiscard]] std::optional<std::uint32_t> acquire_for_processing() noexcept;

    /// Processing thread only: transitions PROCESSING -> FREE and pushes index to free_queue_.
    [[nodiscard]] bool release_to_free(std::uint32_t index) noexcept;

    [[nodiscard]] PacketSlot& slot(std::uint32_t index) noexcept;
    [[nodiscard]] const PacketSlot& slot(std::uint32_t index) const noexcept;

    [[nodiscard]] SlotState slot_state(std::uint32_t index) const noexcept;
    [[nodiscard]] std::size_t free_count() const noexcept;
    [[nodiscard]] std::size_t ready_count() const noexcept;
    [[nodiscard]] std::size_t count_slots_in_state(SlotState state) const noexcept;

    /// Returns true if any slot is not FREE or not accounted for in free_queue_.
    /// Intended for quiescent leak checks and unit tests.
    [[nodiscard]] bool has_leaked_slots() const noexcept;

private:
    PacketPool() noexcept;

    SpscQueue<std::uint32_t, kPacketSlotCount> free_queue_{};
    SpscQueue<std::uint32_t, kPacketSlotCount> ready_queue_{};
};

}  // namespace flowprobe_windows
