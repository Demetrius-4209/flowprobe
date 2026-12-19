#include "flowprobe_windows/capture_engine.hpp"
#include "flowprobe_windows/logging.hpp"

#include <winsock2.h>
#include <windows.h>
#include <Packet32.h>
#include <ntddndis.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstring>
#include <vector>

namespace flowprobe_windows {

struct CaptureEngine::Impl {
    static constexpr std::size_t kReceiveBufferBytes = 256U * 1024U;

    LPADAPTER adapter{nullptr};
    LPPACKET packet{nullptr};
    std::string active_adapter_name;
    alignas(kCacheLineBytes) std::array<std::byte, kReceiveBufferBytes> receive_buffer{};
};

CaptureEngine::CaptureEngine() : impl_(std::make_unique<Impl>()) {}

CaptureEngine::~CaptureEngine() {
    close();
}

std::vector<NpcapAdapterInfo> CaptureEngine::enumerate_adapters() {
    std::vector<NpcapAdapterInfo> adapters;

    ULONG buf_size = 0;
    if (!PacketGetAdapterNames(nullptr, &buf_size) && buf_size == 0U) {
        return adapters;
    }

    std::vector<char> raw(buf_size, '\0');
    if (!PacketGetAdapterNames(raw.data(), &buf_size)) {
        return adapters;
    }

    std::vector<std::string> names;
    const char* cursor = raw.data();
    const char* const end = raw.data() + raw.size();
    while (cursor < end && *cursor != '\0') {
        std::string name(cursor);
        cursor += name.size() + 1U;
        names.push_back(std::move(name));
    }

    if (cursor < end && *cursor == '\0') {
        ++cursor;
    }

    for (const auto& name : names) {
        std::string desc;
        if (cursor < end && *cursor != '\0') {
            desc = cursor;
            cursor += desc.size() + 1U;
        }
        adapters.push_back(NpcapAdapterInfo{name, std::move(desc)});
    }

    return adapters;
}

bool CaptureEngine::open(const std::string& adapter_name, std::string& error_out) {
    close();

    if (adapter_name.empty()) {
        error_out = "Adapter name must not be empty";
        return false;
    }

    std::string mutable_name = adapter_name;
    impl_->adapter = PacketOpenAdapter(mutable_name.data());
    if (impl_->adapter == nullptr) {
        error_out = "PacketOpenAdapter failed for '" + adapter_name +
                    "' (Win32 error " + std::to_string(GetLastError()) + ")";
        return false;
    }

    if (!PacketSetHwFilter(impl_->adapter, NDIS_PACKET_TYPE_PROMISCUOUS)) {
        error_out = "PacketSetHwFilter failed (Win32 error " +
                    std::to_string(GetLastError()) + ")";
        close();
        return false;
    }

    if (!PacketSetBuff(impl_->adapter, kKernelBufferBytes)) {
        error_out = "PacketSetBuff failed (Win32 error " +
                    std::to_string(GetLastError()) + ")";
        close();
        return false;
    }

    // Bounded read timeout + min-to-copy batching avoids busy-spinning on idle laptops.
    if (!PacketSetReadTimeout(impl_->adapter, kReadTimeoutMs)) {
        error_out = "PacketSetReadTimeout failed (Win32 error " +
                    std::to_string(GetLastError()) + ")";
        close();
        return false;
    }
    (void)PacketSetMinToCopy(impl_->adapter, kMinToCopyBytes);

    impl_->packet = PacketAllocatePacket();
    if (impl_->packet == nullptr) {
        error_out = "PacketAllocatePacket failed";
        close();
        return false;
    }

    PacketInitPacket(impl_->packet,
                     impl_->receive_buffer.data(),
                     static_cast<UINT>(impl_->receive_buffer.size()));
    impl_->active_adapter_name = adapter_name;
    return true;
}

void CaptureEngine::close() noexcept {
    if (impl_->packet != nullptr) {
        PacketFreePacket(impl_->packet);
        impl_->packet = nullptr;
    }
    if (impl_->adapter != nullptr) {
        PacketCloseAdapter(impl_->adapter);
        impl_->adapter = nullptr;
    }
    impl_->active_adapter_name.clear();
}

bool CaptureEngine::is_open() const noexcept {
    return impl_->adapter != nullptr && impl_->packet != nullptr;
}

const std::string& CaptureEngine::adapter_name() const noexcept {
    return impl_->active_adapter_name;
}

void CaptureEngine::run(PacketPool& pool,
                        const std::atomic<bool>& stop_flag,
                        CaptureMetrics& metrics) noexcept {
    if (!is_open()) {
        return;
    }

    while (!stop_flag.load(std::memory_order_acquire)) {
        metrics.receive_calls.fetch_add(1U, std::memory_order_relaxed);

        if (!PacketReceivePacket(impl_->adapter, impl_->packet, TRUE)) {
            metrics.receive_errors.fetch_add(1U, std::memory_order_relaxed);
            Sleep(10);  // Avoid busy-spinning on transient or fatal adapter errors
            continue;
        }

        const ULONG bytes_received = impl_->packet->ulBytesReceived;
        if (bytes_received == 0U) {
            continue;
        }

        const auto batch_timestamp = std::chrono::steady_clock::now();
        ULONG offset = 0;

        while (offset + sizeof(struct bpf_hdr) <= bytes_received) {
            const auto* hdr = reinterpret_cast<const struct bpf_hdr*>(
                impl_->receive_buffer.data() + offset);
            const ULONG frame_offset = offset + hdr->bh_hdrlen;

            if (frame_offset + hdr->bh_caplen > bytes_received) {
                break;
            }

            const auto slot_idx = pool.acquire_for_capture();
            if (!slot_idx.has_value()) {
                // Immediately drop packet when no free slot exists
                metrics.app_queue_drops.fetch_add(1U, std::memory_order_relaxed);
            } else {
                auto& slot = pool.slot(*slot_idx);
                const std::uint32_t copy_len = std::min<std::uint32_t>(
                    hdr->bh_caplen, static_cast<std::uint32_t>(kPacketBufferSize));

                // Exactly one memcpy into the pre-allocated slot buffer
                std::memcpy(slot.buffer.data(),
                            impl_->receive_buffer.data() + frame_offset,
                            copy_len);
                slot.meta.timestamp = batch_timestamp;
                slot.meta.captured_len = copy_len;
                slot.meta.wire_len = hdr->bh_datalen;

                if (pool.publish_ready(*slot_idx)) {
                    metrics.packets_captured.fetch_add(1U, std::memory_order_relaxed);
                } else {
                    metrics.app_queue_drops.fetch_add(1U, std::memory_order_relaxed);
                }
            }

            offset = Packet_WORDALIGN(frame_offset + hdr->bh_caplen);
        }
    }
}

}  // namespace flowprobe_windows
