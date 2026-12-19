#pragma once

#include <array>
#include <atomic>
#include <bit>
#include <cstddef>
#include <optional>
#include <type_traits>

namespace flowprobe_windows {

inline constexpr std::size_t kCacheLineBytes = 64;

/// Lock-free Single-Producer Single-Consumer (SPSC) bounded ring queue.
/// Uses monotonic free-running head/tail indexes so all `Capacity` slots are usable.
/// Producer and consumer indexes are cache-line aligned to prevent false sharing.
template <typename T, std::size_t Capacity>
class SpscQueue {
    static_assert(std::has_single_bit(Capacity), "SpscQueue Capacity must be a power of two");
    static_assert(Capacity >= 2, "SpscQueue Capacity must be at least 2");
    static_assert(std::is_trivially_copyable_v<T>, "SpscQueue element must be trivially copyable");

public:
    SpscQueue() noexcept = default;

    SpscQueue(const SpscQueue&) = delete;
    SpscQueue& operator=(const SpscQueue&) = delete;

    /// Resets the queue to empty. Caller must ensure no concurrent producer/consumer access.
    void reset() noexcept {
        head_.store(0, std::memory_order_relaxed);
        tail_.store(0, std::memory_order_relaxed);
    }

    /// Producer-only: pushes an item if space is available. Returns false when full.
    [[nodiscard]] bool try_push(const T& item) noexcept {
        const std::size_t head = head_.load(std::memory_order_relaxed);
        const std::size_t tail = tail_.load(std::memory_order_acquire);
        if ((head - tail) == Capacity) {
            return false;
        }
        buffer_[head & kMask] = item;
        head_.store(head + 1U, std::memory_order_release);
        return true;
    }

    /// Consumer-only: pops an item if available. Returns std::nullopt when empty.
    [[nodiscard]] std::optional<T> try_pop() noexcept {
        const std::size_t tail = tail_.load(std::memory_order_relaxed);
        const std::size_t head = head_.load(std::memory_order_acquire);
        if (head == tail) {
            return std::nullopt;
        }
        const T item = buffer_[tail & kMask];
        tail_.store(tail + 1U, std::memory_order_release);
        return item;
    }

    [[nodiscard]] bool empty() const noexcept {
        return head_.load(std::memory_order_acquire) == tail_.load(std::memory_order_acquire);
    }

    [[nodiscard]] bool full() const noexcept {
        const std::size_t head = head_.load(std::memory_order_acquire);
        const std::size_t tail = tail_.load(std::memory_order_acquire);
        return (head - tail) == Capacity;
    }

    [[nodiscard]] std::size_t size() const noexcept {
        const std::size_t head = head_.load(std::memory_order_acquire);
        const std::size_t tail = tail_.load(std::memory_order_acquire);
        return head - tail;
    }

    [[nodiscard]] static constexpr std::size_t capacity() noexcept { return Capacity; }

private:
    static constexpr std::size_t kMask = Capacity - 1U;

    alignas(kCacheLineBytes) std::atomic<std::size_t> head_{0};
    alignas(kCacheLineBytes) std::atomic<std::size_t> tail_{0};
    alignas(kCacheLineBytes) std::array<T, Capacity> buffer_{};
};

}  // namespace flowprobe_windows
