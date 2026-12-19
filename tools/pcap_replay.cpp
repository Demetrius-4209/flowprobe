#include "flowprobe_windows/pcap_reader.hpp"

#include <winsock2.h>
#include <windows.h>
#include <Packet32.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

namespace {

constexpr std::string_view kDefaultLoopbackAdapter = R"(\Device\NPF_Loopback)";

std::atomic<bool> g_stop_replay{false};

BOOL WINAPI replay_ctrl_handler(DWORD ctrl_type) {
    if (ctrl_type == CTRL_C_EVENT || ctrl_type == CTRL_BREAK_EVENT || ctrl_type == CTRL_CLOSE_EVENT) {
        g_stop_replay.store(true, std::memory_order_release);
        return TRUE;
    }
    return FALSE;
}

void print_usage() {
    std::cout << "flowprobe_pcap_replay - Native Windows Npcap Packet.dll replay tool\n"
              << "Usage:\n"
              << "  flowprobe_pcap_replay --pcap <file.pcap> [options]\n\n"
              << "Options:\n"
              << "  --pcap <path>          Input PCAP file (required)\n"
              << "  --interface <name>     Target Npcap adapter (default: \\Device\\NPF_Loopback)\n"
              << "  --pps <rate>           Replay rate in packets/sec (default: 100)\n"
              << "  --loop <count>         Number of replay loops (0 = infinite, default: 1)\n"
              << "  --delay-ms <ms>        Fixed inter-packet delay in ms (overrides --pps)\n";
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string pcap_path;
    std::string adapter_name(kDefaultLoopbackAdapter);
    std::uint32_t pps = 100U;
    std::uint32_t loop_count = 1U;
    std::int32_t delay_ms = -1;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if (arg == "--help" || arg == "-h") {
            print_usage();
            return 0;
        }
        if (arg == "--pcap" && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (arg == "--interface" && i + 1 < argc) {
            adapter_name = argv[++i];
        } else if (arg == "--pps" && i + 1 < argc) {
            const long v = std::strtol(argv[++i], nullptr, 10);
            if (v <= 0) {
                std::cerr << "--pps must be > 0\n";
                return 1;
            }
            pps = static_cast<std::uint32_t>(v);
        } else if (arg == "--loop" && i + 1 < argc) {
            const long v = std::strtol(argv[++i], nullptr, 10);
            if (v < 0) {
                std::cerr << "--loop must be >= 0\n";
                return 1;
            }
            loop_count = static_cast<std::uint32_t>(v);
        } else if (arg == "--delay-ms" && i + 1 < argc) {
            const long v = std::strtol(argv[++i], nullptr, 10);
            if (v < 0) {
                std::cerr << "--delay-ms must be >= 0\n";
                return 1;
            }
            delay_ms = static_cast<std::int32_t>(v);
        } else {
            std::cerr << "Unknown or incomplete argument: " << arg << "\n";
            print_usage();
            return 1;
        }
    }

    if (pcap_path.empty()) {
        print_usage();
        return 1;
    }

    std::vector<std::vector<std::uint8_t>> frames;
    std::string load_error;
    if (!flowprobe_windows::load_pcap_frames(pcap_path, frames, load_error)) {
        std::cerr << "Error: " << load_error << "\n";
        return 1;
    }

    SetConsoleCtrlHandler(replay_ctrl_handler, TRUE);

    LPADAPTER adapter = PacketOpenAdapter(adapter_name.data());
    if (adapter == nullptr) {
        std::cerr << "PacketOpenAdapter failed for '" << adapter_name
                  << "' (Win32 error " << GetLastError() << ")\n";
        return 1;
    }

    LPPACKET pkt = PacketAllocatePacket();
    if (pkt == nullptr) {
        PacketCloseAdapter(adapter);
        std::cerr << "PacketAllocatePacket failed\n";
        return 1;
    }

    const auto interval = (delay_ms >= 0)
                              ? std::chrono::microseconds(static_cast<std::int64_t>(delay_ms) * 1000LL)
                              : std::chrono::microseconds(1000000LL / static_cast<std::int64_t>(pps));

    std::cout << "Replaying " << frames.size() << " frames from '" << pcap_path << "'\n"
              << "Adapter: " << adapter_name << "\n";
    if (delay_ms >= 0) {
        std::cout << "Rate: fixed delay " << delay_ms << " ms/packet\n";
    } else {
        std::cout << "Rate: " << pps << " packets/sec\n";
    }

    std::uint64_t sent_total = 0;
    std::uint32_t iteration = 0;

    while (!g_stop_replay.load(std::memory_order_acquire) &&
           (loop_count == 0U || iteration < loop_count)) {
        for (auto& frame : frames) {
            if (g_stop_replay.load(std::memory_order_acquire)) {
                break;
            }
            PacketInitPacket(pkt, frame.data(), static_cast<UINT>(frame.size()));
            if (!PacketSendPacket(adapter, pkt, TRUE)) {
                std::cerr << "PacketSendPacket failed (Win32 error " << GetLastError() << ")\n";
            } else {
                ++sent_total;
            }
            if (interval.count() > 0) {
                std::this_thread::sleep_for(interval);
            }
        }
        ++iteration;
    }

    PacketFreePacket(pkt);
    PacketCloseAdapter(adapter);

    std::cout << "Replay finished. Total frames injected: " << sent_total << "\n";
    return 0;
}
