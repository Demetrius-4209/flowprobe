#include "flowprobe_windows/packet_pool.hpp"
#include "flowprobe_windows/spsc_queue.hpp"

#include <atomic>
#include <cassert>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <thread>
#include <vector>

namespace {

void test_empty_queue() {
    flowprobe_windows::SpscQueue<std::uint32_t, 8> q;
    assert(q.empty());
    assert(!q.full());
    assert(q.size() == 0U);
    assert(!q.try_pop().has_value());
}

void test_full_queue() {
    flowprobe_windows::SpscQueue<std::uint32_t, 8> q;
    for (std::uint32_t i = 0; i < 8U; ++i) {
        assert(q.try_push(i));
    }
    assert(!q.empty());
    assert(q.full());
    assert(q.size() == 8U);
    assert(!q.try_push(99U));

    for (std::uint32_t i = 0; i < 8U; ++i) {
        const auto val = q.try_pop();
        assert(val.has_value());
        assert(*val == i);
    }
    assert(q.empty());
}

void test_wraparound() {
    flowprobe_windows::SpscQueue<std::uint32_t, 8> q;
    std::uint32_t next_push = 0;
    std::uint32_t next_pop = 0;

    // Exercise many partial fill/drain cycles well past Capacity=8
    for (int round = 0; round < 64; ++round) {
        for (int k = 0; k < 5; ++k) {
            assert(q.try_push(next_push++));
        }
        for (int k = 0; k < 5; ++k) {
            const auto val = q.try_pop();
            assert(val.has_value());
            assert(*val == next_pop++);
        }
        assert(q.empty());
    }
}

void test_slot_acquisition_and_ownership() {
    auto& pool = flowprobe_windows::PacketPool::instance();
    pool.reset();

    assert(pool.free_count() == flowprobe_windows::kPacketSlotCount);
    assert(pool.ready_count() == 0U);
    assert(!pool.has_leaked_slots());

    // FREE -> CAPTURE
    const auto cap_idx = pool.acquire_for_capture();
    assert(cap_idx.has_value());
    assert(pool.slot_state(*cap_idx) == flowprobe_windows::SlotState::Capture);
    assert(pool.free_count() == flowprobe_windows::kPacketSlotCount - 1U);

    // Populate CaptureMeta and packet buffer
    auto& slot = pool.slot(*cap_idx);
    const auto now = std::chrono::steady_clock::now();
    slot.meta.timestamp = now;
    slot.meta.captured_len = 64U;
    slot.meta.wire_len = 64U;
    slot.buffer[0] = std::byte{0xAA};
    slot.buffer[63] = std::byte{0x55};

    // Invalid direct release from CAPTURE must fail
    assert(!pool.release_to_free(*cap_idx));

    // CAPTURE -> READY
    assert(pool.publish_ready(*cap_idx));
    assert(pool.slot_state(*cap_idx) == flowprobe_windows::SlotState::Ready);
    assert(pool.ready_count() == 1U);

    // READY -> PROCESSING
    const auto proc_idx = pool.acquire_for_processing();
    assert(proc_idx.has_value());
    assert(*proc_idx == *cap_idx);
    assert(pool.slot_state(*proc_idx) == flowprobe_windows::SlotState::Processing);

    const auto& proc_slot = pool.slot(*proc_idx);
    assert(proc_slot.meta.timestamp == now);
    assert(proc_slot.meta.captured_len == 64U);
    assert(proc_slot.meta.wire_len == 64U);
    assert(proc_slot.buffer[0] == std::byte{0xAA});
    assert(proc_slot.buffer[63] == std::byte{0x55});

    // PROCESSING -> FREE
    assert(pool.release_to_free(*proc_idx));
    assert(pool.slot_state(*proc_idx) == flowprobe_windows::SlotState::Free);
    assert(!pool.has_leaked_slots());
}

void test_slot_recycling_spsc_threads() {
    auto& pool = flowprobe_windows::PacketPool::instance();
    pool.reset();

    constexpr std::uint32_t kTotalFrames = 20000U;
    std::atomic<std::uint32_t> processed{0};

    // Capture thread: ONLY consumer of free_queue_, ONLY producer of ready_queue_
    std::thread capture_thread([&]() {
        std::uint32_t sent = 0;
        while (sent < kTotalFrames) {
            const auto idx = pool.acquire_for_capture();
            if (!idx.has_value()) {
                std::this_thread::yield();
                continue;
            }
            auto& slot = pool.slot(*idx);
            slot.meta.captured_len = 128U;
            slot.meta.wire_len = 128U;
            slot.buffer[0] = static_cast<std::byte>(sent & 0xFFU);
            assert(pool.publish_ready(*idx));
            ++sent;
        }
    });

    // Processing thread: ONLY consumer of ready_queue_, ONLY producer of free_queue_
    std::thread processing_thread([&]() {
        while (processed.load(std::memory_order_relaxed) < kTotalFrames) {
            const auto idx = pool.acquire_for_processing();
            if (!idx.has_value()) {
                std::this_thread::yield();
                continue;
            }
            assert(pool.slot(*idx).meta.captured_len == 128U);
            assert(pool.release_to_free(*idx));
            processed.fetch_add(1U, std::memory_order_relaxed);
        }
    });

    capture_thread.join();
    processing_thread.join();

    assert(processed.load() == kTotalFrames);
    assert(!pool.has_leaked_slots());
    assert(pool.free_count() == flowprobe_windows::kPacketSlotCount);
}

void test_slot_leak_detection() {
    auto& pool = flowprobe_windows::PacketPool::instance();
    pool.reset();
    assert(!pool.has_leaked_slots());

    // Leak a slot in CAPTURE state
    const auto leaked_cap = pool.acquire_for_capture();
    assert(leaked_cap.has_value());
    assert(pool.has_leaked_slots());
    assert(pool.count_slots_in_state(flowprobe_windows::SlotState::Capture) == 1U);

    // Move it to READY -> still leaked (not FREE)
    assert(pool.publish_ready(*leaked_cap));
    assert(pool.has_leaked_slots());
    assert(pool.count_slots_in_state(flowprobe_windows::SlotState::Ready) == 1U);

    // Move it to PROCESSING -> still leaked (not FREE)
    const auto leaked_proc = pool.acquire_for_processing();
    assert(leaked_proc.has_value());
    assert(pool.has_leaked_slots());
    assert(pool.count_slots_in_state(flowprobe_windows::SlotState::Processing) == 1U);

    // Recycle back to FREE -> no longer leaked
    assert(pool.release_to_free(*leaked_proc));
    assert(!pool.has_leaked_slots());
}

}  // namespace

int main() {
    test_empty_queue();
    test_full_queue();
    test_wraparound();
    test_slot_acquisition_and_ownership();
    test_slot_recycling_spsc_threads();
    test_slot_leak_detection();
    return 0;
}
