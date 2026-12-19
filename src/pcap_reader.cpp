#include "flowprobe_windows/pcap_reader.hpp"

#include <fstream>

namespace flowprobe_windows {
namespace {

constexpr std::uint32_t kPcapMagicUsec = 0xA1B2C3D4U;
constexpr std::uint32_t kPcapMagicNsec = 0xA1B23C4DU;
constexpr std::uint32_t kMaxSanePacketBytes = 65535U;

#pragma pack(push, 1)
struct PcapGlobalHeader {
    std::uint32_t magic_number;
    std::uint16_t version_major;
    std::uint16_t version_minor;
    std::int32_t thiszone;
    std::uint32_t sigfigs;
    std::uint32_t snaplen;
    std::uint32_t network;
};

struct PcapPacketHeader {
    std::uint32_t ts_sec;
    std::uint32_t ts_usec;
    std::uint32_t incl_len;
    std::uint32_t orig_len;
};
#pragma pack(pop)

}  // namespace

bool load_pcap_frames(const std::string& path,
                      std::vector<std::vector<std::uint8_t>>& frames_out,
                      std::string& error_out) {
    frames_out.clear();
    std::ifstream in(path, std::ios::binary);
    if (!in) {
        error_out = "Unable to open PCAP file: " + path;
        return false;
    }

    PcapGlobalHeader ghdr{};
    if (!in.read(reinterpret_cast<char*>(&ghdr), sizeof(ghdr))) {
        error_out = "Malformed PCAP: truncated global header";
        return false;
    }

    if (ghdr.magic_number != kPcapMagicUsec && ghdr.magic_number != kPcapMagicNsec) {
        error_out = "Malformed or unsupported PCAP magic number";
        return false;
    }

    if (ghdr.snaplen == 0U || ghdr.snaplen > 262144U) {
        error_out = "Malformed PCAP: invalid snaplen";
        return false;
    }

    if (ghdr.network != 1U) {
        error_out = "Unsupported PCAP linktype (expected LINKTYPE_ETHERNET = 1)";
        return false;
    }

    while (in.peek() != std::ifstream::traits_type::eof()) {
        PcapPacketHeader phdr{};
        if (!in.read(reinterpret_cast<char*>(&phdr), sizeof(phdr))) {
            error_out = "Malformed PCAP: truncated packet header";
            frames_out.clear();
            return false;
        }
        if (phdr.incl_len == 0U || phdr.incl_len > kMaxSanePacketBytes ||
            phdr.incl_len > ghdr.snaplen) {
            error_out = "Malformed PCAP: invalid packet incl_len";
            frames_out.clear();
            return false;
        }

        std::vector<std::uint8_t> frame(phdr.incl_len);
        if (!in.read(reinterpret_cast<char*>(frame.data()),
                     static_cast<std::streamsize>(phdr.incl_len))) {
            error_out = "Malformed PCAP: truncated packet payload";
            frames_out.clear();
            return false;
        }
        frames_out.push_back(std::move(frame));
    }

    if (frames_out.empty()) {
        error_out = "PCAP file contains zero packets";
        return false;
    }
    return true;
}

}  // namespace flowprobe_windows
