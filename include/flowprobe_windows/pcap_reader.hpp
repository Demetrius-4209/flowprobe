#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace flowprobe_windows {

/// Loads raw Ethernet frames from a standard little-endian PCAP file.
/// Validates global and per-packet headers and rejects malformed or truncated files safely.
[[nodiscard]] bool load_pcap_frames(const std::string& path,
                                    std::vector<std::vector<std::uint8_t>>& frames_out,
                                    std::string& error_out);

}  // namespace flowprobe_windows
