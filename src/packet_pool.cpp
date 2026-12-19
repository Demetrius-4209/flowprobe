#include "flowprobe_windows/packet_pool.hpp"

#include <array>
#include <atomic>

namespace flowprobe_windows {
namespace {

// Static BSS-backed storage for all 8192 packet slots and their ownership states.
// Zero dynamic allocation on startup or in the capture ingress path.
alignas(kCacheLineBytes) std::array<PacketSlot, kPacketSlotCount> g_packet_slots{};
alignas(kCacheLineBytes) std::array<std::atomic<SlotState>, kPacketSlotCount> g_slot_states{};

}  // namespace

PacketPool::PacketPool() noexcept {
    reset();
}

PacketPool& PacketPool::instance() noexcept {
    static PacketPool pool;
    return pool;
}

void PacketPool::reset() noexcept {
    free_queue_.reset();
    ready_queue_.reset();

    for (std::size_t i = 0; i < kPacketSlotCount; ++i) {
        g_packet_slots[i].meta = CaptureMeta{};
        g_slot_states[i].store(SlotState::Free, std::memory_order_relaxed);
        (void)free_queue_.try_push(static_cast<std::uint32_t>(i));
    }
}

std::optional<std::uint32_t> PacketPool::acquire_for_capture() noexcept {
    const auto idx = free_queue_.try_pop();
    if (!idx.has_value()) {
        return std::nullopt;
    }

    const std::uint32_t slot_idx = *idx;
    if (slot_idx >= kPacketSlotCount) {
        return std::nullopt;
    }

    SlotState expected = SlotState::Free;
    if (!g_slot_states[slot_idx].compare_exchange_strong(
            expected, SlotState::Capture, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return std::nullopt;
    }
    return slot_idx;
}

bool PacketPool::publish_ready(std::uint32_t index) noexcept {
    if (index >= kPacketSlotCount) {
        return false;
    }

    SlotState expected = SlotState::Capture;
    if (!g_slot_states[index].compare_exchange_strong(
            expected, SlotState::Ready, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return false;
    }

    if (!ready_queue_.try_push(index)) {
        // Revert state if ready queue is unexpectedly full
        g_slot_states[index].store(SlotState::Capture, std::memory_order_release);
        return false;
    }
    return true;
}

std::optional<std::uint32_t> PacketPool::acquire_for_processing() noexcept {
    const auto idx = ready_queue_.try_pop();
    if (!idx.has_value()) {
        return std::nullopt;
    }

    const std::uint32_t slot_idx = *idx;
    if (slot_idx >= kPacketSlotCount) {
        return std::nullopt;
    }

    SlotState expected = SlotState::Ready;
    if (!g_slot_states[slot_idx].compare_exchange_strong(
            expected, SlotState::Processing, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return std::nullopt;
    }
    return slot_idx;
}

bool PacketPool::release_to_free(std::uint32_t index) noexcept {
    if (index >= kPacketSlotCount) {
        return false;
    }

    SlotState expected = SlotState::Processing;
    if (!g_slot_states[index].compare_exchange_strong(
            expected, SlotState::Free, std::memory_order_acq_rel, std::memory_order_acquire)) {
        return false;
    }

    if (!free_queue_.try_push(index)) {
        g_slot_states[index].store(SlotState::Processing, std::memory_order_release);
        return false;
    }
    return true;
}

PacketSlot& PacketPool::slot(std::uint32_t index) noexcept {
    return g_packet_slots[index];
}

const PacketSlot& PacketPool::slot(std::uint32_t index) const noexcept {
    return g_packet_slots[index];
}

SlotState PacketPool::slot_state(std::uint32_t index) const noexcept {
    if (index >= kPacketSlotCount) {
        return SlotState::Free;
    }
    return g_slot_states[index].load(std::memory_order_acquire);
}

std::size_t PacketPool::free_count() const noexcept {
    return free_queue_.size();
}

std::size_t PacketPool::ready_count() const noexcept {
    return ready_queue_.size();
}

std::size_t PacketPool::count_slots_in_state(SlotState state) const noexcept {
    std::size_t count = 0;
    for (std::size_t i = 0; i < kPacketSlotCount; ++i) {
        if (g_slot_states[i].load(std::memory_order_acquire) == state) {
            ++count;
        }
    }
    return count;
}

bool PacketPool::has_leaked_slots() const noexcept {
    return free_count() != kPacketSlotCount ||
           ready_count() != 0U ||
           count_slots_in_state(SlotState::Free) != kPacketSlotCount;
}

}  // namespace flowprobe_windows
