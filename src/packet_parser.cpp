#include "flowprobe_windows/packet_parser.hpp"

#include <cstddef>
#include <cstdint>

namespace flowprobe_windows {
namespace {

constexpr std::size_t kEthernetHeaderLen = 14;
constexpr std::size_t kMinIpv4HeaderLen = 20;
constexpr std::size_t kUdpHeaderLen = 8;
constexpr std::size_t kDnsHeaderLen = 12;

constexpr std::uint16_t kEtherTypeIpv4 = 0x0800U;
constexpr std::uint8_t kIpProtoUdp = 17U;
constexpr std::uint16_t kDnsPort = 53U;

[[nodiscard]] constexpr std::uint8_t byte_at(std::span<const std::byte> s,
                                             std::size_t idx) noexcept {
    return std::to_integer<std::uint8_t>(s[idx]);
}

[[nodiscard]] constexpr std::uint16_t read_be16(std::span<const std::byte> s,
                                                std::size_t offset) noexcept {
    return static_cast<std::uint16_t>(
        (static_cast<std::uint16_t>(byte_at(s, offset)) << 8U) |
        static_cast<std::uint16_t>(byte_at(s, offset + 1U)));
}

[[nodiscard]] constexpr std::uint32_t read_be32(std::span<const std::byte> s,
                                                std::size_t offset) noexcept {
    return (static_cast<std::uint32_t>(byte_at(s, offset)) << 24U) |
           (static_cast<std::uint32_t>(byte_at(s, offset + 1U)) << 16U) |
           (static_cast<std::uint32_t>(byte_at(s, offset + 2U)) << 8U) |
           static_cast<std::uint32_t>(byte_at(s, offset + 3U));
}

ParseStatus decode_dns_qname(std::span<const std::byte> dns,
                             std::size_t& offset_io,
                             std::array<char, kMaxDnsQnameBytes>& out_buf,
                             std::uint16_t& out_len) noexcept {
    std::size_t cursor = offset_io;
    std::size_t out_pos = 0;
    bool jumped = false;
    std::size_t jump_count = 0;

    while (cursor < dns.size()) {
        const std::uint8_t len = byte_at(dns, cursor);

        // Compression pointer (top two bits = 11)
        if ((len & 0xC0U) == 0xC0U) {
            if (cursor + 1U >= dns.size()) {
                return ParseStatus::MalformedDnsName;
            }
            if (++jump_count > kMaxDnsCompressionJumps) {
                return ParseStatus::DnsPointerLoop;
            }

            const std::size_t ptr =
                (static_cast<std::size_t>(len & 0x3FU) << 8U) |
                static_cast<std::size_t>(byte_at(dns, cursor + 1U));

            if (ptr < kDnsHeaderLen || ptr >= dns.size()) {
                return ParseStatus::DnsPointerOutOfBounds;
            }

            if (!jumped) {
                offset_io = cursor + 2U;
                jumped = true;
            }
            cursor = ptr;
            continue;
        }

        // Reserved label types (01 or 10)
        if ((len & 0xC0U) != 0U) {
            return ParseStatus::MalformedDnsName;
        }

        // Root label (terminator)
        if (len == 0U) {
            if (!jumped) {
                offset_io = cursor + 1U;
            }
            if (out_pos == 0U) {
                return ParseStatus::MalformedDnsName;
            }
            out_len = static_cast<std::uint16_t>(out_pos);
            return ParseStatus::Ok;
        }

        // Standard DNS label (1..63 bytes)
        if (cursor + 1U + len > dns.size()) {
            return ParseStatus::MalformedDnsName;
        }

        if (out_pos > 0U) {
            if (out_pos + 1U >= out_buf.size()) {
                return ParseStatus::MalformedDnsName;
            }
            out_buf[out_pos++] = '.';
        }

        if (out_pos + len >= out_buf.size()) {
            return ParseStatus::MalformedDnsName;
        }

        for (std::size_t i = 0; i < len; ++i) {
            out_buf[out_pos++] = static_cast<char>(byte_at(dns, cursor + 1U + i));
        }

        cursor += 1U + len;
    }

    return ParseStatus::MalformedDnsName;
}

}  // namespace

ParseStatus parse_ethernet_dns(std::span<const std::byte> frame,
                                 ParsedDnsPacket& out) noexcept {
    // 1. Ethernet II
    if (frame.size() < kEthernetHeaderLen) {
        return ParseStatus::TruncatedEthernet;
    }
    const std::uint16_t ethertype = read_be16(frame, 12);
    if (ethertype != kEtherTypeIpv4) {
        return ParseStatus::NonIpv4EtherType;
    }

    // 2. IPv4
    const auto ip = frame.subspan(kEthernetHeaderLen);
    if (ip.size() < kMinIpv4HeaderLen) {
        return ParseStatus::TruncatedIpv4;
    }

    const std::uint8_t ver_ihl = byte_at(ip, 0);
    const std::uint8_t version = static_cast<std::uint8_t>(ver_ihl >> 4U);
    if (version != 4U) {
        return ParseStatus::InvalidIpv4Version;
    }

    const std::size_t ihl_bytes = static_cast<std::size_t>(ver_ihl & 0x0FU) * 4U;
    if (ihl_bytes < kMinIpv4HeaderLen || ihl_bytes > ip.size()) {
        return ParseStatus::InvalidIpv4Ihl;
    }

    const std::uint16_t total_len = read_be16(ip, 2);
    if (total_len < ihl_bytes || total_len > ip.size()) {
        return ParseStatus::InvalidIpv4TotalLength;
    }

    // Ignore fragmented IPv4 packets (MF flag 0x2000 or non-zero fragment offset 0x1FFF)
    const std::uint16_t frag_field = read_be16(ip, 6);
    if ((frag_field & 0x3FFFU) != 0U) {
        return ParseStatus::FragmentedIpv4;
    }

    if (byte_at(ip, 9) != kIpProtoUdp) {
        return ParseStatus::NonUdpProtocol;
    }

    out.src_ip = read_be32(ip, 12);
    out.dst_ip = read_be32(ip, 16);
    out.protocol = kIpProtoUdp;

    // 3. UDP
    const auto udp = ip.subspan(ihl_bytes, total_len - ihl_bytes);
    if (udp.size() < kUdpHeaderLen) {
        return ParseStatus::TruncatedUdp;
    }

    out.src_port = read_be16(udp, 0);
    out.dst_port = read_be16(udp, 2);
    if (out.src_port != kDnsPort && out.dst_port != kDnsPort) {
        return ParseStatus::NonDnsPort;
    }

    const std::uint16_t udp_len = read_be16(udp, 4);
    if (udp_len < kUdpHeaderLen || udp_len > udp.size()) {
        return ParseStatus::InvalidUdpLength;
    }

    // 4. DNS
    const auto dns = udp.subspan(kUdpHeaderLen, udp_len - kUdpHeaderLen);
    if (dns.size() < kDnsHeaderLen) {
        return ParseStatus::TruncatedDnsHeader;
    }

    out.tx_id = read_be16(dns, 0);
    const std::uint16_t flags = read_be16(dns, 2);
    out.is_response = (flags & 0x8000U) != 0U;
    out.opcode = static_cast<std::uint8_t>((flags >> 11U) & 0x0FU);
    out.rcode = static_cast<std::uint8_t>(flags & 0x0FU);
    out.qd_count = read_be16(dns, 4);
    out.an_count = read_be16(dns, 6);

    if (out.qd_count == 0U) {
        return ParseStatus::MissingDnsQuestion;
    }

    std::size_t q_offset = kDnsHeaderLen;
    const auto name_status = decode_dns_qname(dns, q_offset, out.qname_buf, out.qname_len);
    if (name_status != ParseStatus::Ok) {
        return name_status;
    }

    if (q_offset + 4U > dns.size()) {
        return ParseStatus::TruncatedDnsQuestion;
    }

    out.qtype = read_be16(dns, q_offset);
    out.qclass = read_be16(dns, q_offset + 2U);
    return ParseStatus::Ok;
}

}  // namespace flowprobe_windows
