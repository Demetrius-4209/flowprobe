#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace flowprobe_windows {

inline constexpr std::size_t kMaxDnsQnameBytes = 256;
inline constexpr std::size_t kMaxDnsCompressionJumps = 16;

enum class ParseStatus : std::uint8_t {
    Ok = 0,
    TruncatedEthernet,
    NonIpv4EtherType,
    TruncatedIpv4,
    InvalidIpv4Version,
    InvalidIpv4Ihl,
    InvalidIpv4TotalLength,
    FragmentedIpv4,
    NonUdpProtocol,
    TruncatedUdp,
    NonDnsPort,
    InvalidUdpLength,
    TruncatedDnsHeader,
    MissingDnsQuestion,
    MalformedDnsName,
    DnsPointerLoop,
    DnsPointerOutOfBounds,
    TruncatedDnsQuestion,
};

struct ParsedDnsPacket {
    std::uint32_t src_ip{0};
    std::uint32_t dst_ip{0};
    std::uint16_t src_port{0};
    std::uint16_t dst_port{0};
    std::uint8_t protocol{17};

    std::uint16_t tx_id{0};
    bool is_response{false};
    std::uint8_t opcode{0};
    std::uint8_t rcode{0};
    std::uint16_t qd_count{0};
    std::uint16_t an_count{0};
    std::uint16_t qtype{0};
    std::uint16_t qclass{0};

    std::array<char, kMaxDnsQnameBytes> qname_buf{};
    std::uint16_t qname_len{0};

    [[nodiscard]] std::string_view qname() const noexcept {
        return {qname_buf.data(), qname_len};
    }
};

/// Parses Ethernet II -> IPv4 -> UDP (port 53) -> DNS in exact order.
/// Zero heap allocations; rejects malformed, fragmented, or truncated frames safely.
[[nodiscard]] ParseStatus parse_ethernet_dns(std::span<const std::byte> frame,
                                             ParsedDnsPacket& out) noexcept;

}  // namespace flowprobe_windows
