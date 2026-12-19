#include "flowprobe_windows/packet_parser.hpp"

#include <cassert>
#include <cstddef>
#include <cstdint>
#include <vector>

namespace {

std::vector<std::byte> make_dns_frame(std::uint16_t src_port = 51234U,
                                      std::uint16_t dst_port = 53U) {
    // Ethernet II (14) + IPv4 (20) + UDP (8) + DNS (12 + 17 QNAME + 4 QTYPE/QCLASS) = 75 bytes
    // QNAME: \x03www\x07example\x03com\x00 (17 bytes)
    const std::uint8_t raw[] = {
        // Ethernet II
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0x08, 0x00,
        // IPv4 (IHL=5 -> 20 bytes, total_len = 61, proto = 17 UDP)
        0x45, 0x00, 0x00, 0x3D,
        0x12, 0x34, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        192, 168, 1, 10,
        8, 8, 8, 8,
        // UDP (len = 41)
        static_cast<std::uint8_t>(src_port >> 8U), static_cast<std::uint8_t>(src_port & 0xFFU),
        static_cast<std::uint8_t>(dst_port >> 8U), static_cast<std::uint8_t>(dst_port & 0xFFU),
        0x00, 0x29, 0x00, 0x00,
        // DNS header (12 bytes)
        0xAB, 0xCD, 0x01, 0x00,
        0x00, 0x01, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        // QNAME: www.example.com
        3, 'w', 'w', 'w',
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e',
        3, 'c', 'o', 'm',
        0,
        // QTYPE=A (1), QCLASS=IN (1)
        0x00, 0x01, 0x00, 0x01
    };

    std::vector<std::byte> out;
    out.reserve(sizeof(raw));
    for (std::uint8_t b : raw) {
        out.push_back(static_cast<std::byte>(b));
    }
    return out;
}

void test_valid_dns_query() {
    const auto frame = make_dns_frame();
    flowprobe_windows::ParsedDnsPacket pkt{};
    const auto status = flowprobe_windows::parse_ethernet_dns(frame, pkt);
    assert(status == flowprobe_windows::ParseStatus::Ok);
    assert(pkt.src_ip == 0xC0A8010AU);
    assert(pkt.dst_ip == 0x08080808U);
    assert(pkt.src_port == 51234U);
    assert(pkt.dst_port == 53U);
    assert(pkt.tx_id == 0xABCDU);
    assert(!pkt.is_response);
    assert(pkt.qd_count == 1U);
    assert(pkt.qtype == 1U);
    assert(pkt.qclass == 1U);
    assert(pkt.qname() == "www.example.com");
}

void test_non_dns_udp() {
    const auto frame = make_dns_frame(51234U, 443U);
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::NonDnsPort);
}

void test_ipv6_frame() {
    auto frame = make_dns_frame();
    frame[12] = std::byte{0x86};
    frame[13] = std::byte{0xDD};
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::NonIpv4EtherType);
}

void test_truncated_ethernet() {
    std::vector<std::byte> short_frame(10, std::byte{0});
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(short_frame, pkt) ==
           flowprobe_windows::ParseStatus::TruncatedEthernet);
}

void test_invalid_ipv4_ihl() {
    auto frame = make_dns_frame();
    frame[14] = std::byte{0x43};  // Version 4, IHL=3 (12 bytes < 20)
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::InvalidIpv4Ihl);
}

void test_invalid_ipv4_total_length() {
    auto frame = make_dns_frame();
    frame[16] = std::byte{0x0F};  // total_len = 0x0F3D > actual buffer
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::InvalidIpv4TotalLength);
}

void test_fragmented_ipv4() {
    auto frame = make_dns_frame();
    frame[20] = std::byte{0x20};  // MF flag set
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::FragmentedIpv4);
}

void test_invalid_udp_length() {
    auto frame = make_dns_frame();
    frame[38] = std::byte{0x00};
    frame[39] = std::byte{0x04};  // udp_len = 4 < 8
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::InvalidUdpLength);
}

void test_malformed_dns() {
    auto frame = make_dns_frame();
    // Truncate inside DNS QNAME so terminator is missing
    frame.resize(50);
    // Adjust IPv4 total_len (36) and UDP len (16) to match truncated frame
    frame[16] = std::byte{0x00};
    frame[17] = std::byte{36};
    frame[38] = std::byte{0x00};
    frame[39] = std::byte{16};
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::MalformedDnsName);
}

void test_compression_pointer_loop() {
    auto frame = make_dns_frame();
    // Replace start of QNAME (DNS offset 12, frame offset 54) with pointer to itself (0xC00C)
    frame[54] = std::byte{0xC0};
    frame[55] = std::byte{0x0C};
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::DnsPointerLoop);
}

void test_out_of_bounds_dns_pointer() {
    auto frame = make_dns_frame();
    // Pointer to offset 200 (past end of DNS payload)
    frame[54] = std::byte{0xC0};
    frame[55] = std::byte{200};
    flowprobe_windows::ParsedDnsPacket pkt{};
    assert(flowprobe_windows::parse_ethernet_dns(frame, pkt) ==
           flowprobe_windows::ParseStatus::DnsPointerOutOfBounds);
}

}  // namespace

int main() {
    test_valid_dns_query();
    test_non_dns_udp();
    test_ipv6_frame();
    test_truncated_ethernet();
    test_invalid_ipv4_ihl();
    test_invalid_ipv4_total_length();
    test_fragmented_ipv4();
    test_invalid_udp_length();
    test_malformed_dns();
    test_compression_pointer_loop();
    test_out_of_bounds_dns_pointer();
    return 0;
}
