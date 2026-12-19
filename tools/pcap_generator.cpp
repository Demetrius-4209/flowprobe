#include <algorithm>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

namespace {

struct PcapGlobalHeader {
    std::uint32_t magic_number{0xA1B2C3D4U};
    std::uint16_t version_major{2U};
    std::uint16_t version_minor{4U};
    std::int32_t thiszone{0};
    std::uint32_t sigfigs{0U};
    std::uint32_t snaplen{65535U};
    std::uint32_t network{1U};  // LINKTYPE_ETHERNET
};

struct PcapPacketHeader {
    std::uint32_t ts_sec{0U};
    std::uint32_t ts_usec{0U};
    std::uint32_t incl_len{0U};
    std::uint32_t orig_len{0U};
};

void push_be16(std::vector<std::uint8_t>& buf, std::uint16_t v) {
    buf.push_back(static_cast<std::uint8_t>(v >> 8U));
    buf.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

void push_be32(std::vector<std::uint8_t>& buf, std::uint32_t v) {
    buf.push_back(static_cast<std::uint8_t>((v >> 24U) & 0xFFU));
    buf.push_back(static_cast<std::uint8_t>((v >> 16U) & 0xFFU));
    buf.push_back(static_cast<std::uint8_t>((v >> 8U) & 0xFFU));
    buf.push_back(static_cast<std::uint8_t>(v & 0xFFU));
}

std::vector<std::uint8_t> encode_qname(std::string_view domain) {
    std::vector<std::uint8_t> out;
    std::size_t pos = 0;
    while (pos < domain.size()) {
        const std::size_t dot = domain.find('.', pos);
        const std::size_t end = (dot == std::string_view::npos) ? domain.size() : dot;
        const std::size_t len = end - pos;
        out.push_back(static_cast<std::uint8_t>(len));
        for (std::size_t i = pos; i < end; ++i) {
            out.push_back(static_cast<std::uint8_t>(domain[i]));
        }
        pos = end + 1U;
    }
    out.push_back(0U);
    return out;
}

std::vector<std::uint8_t> build_udp_dns_frame(std::string_view domain,
                                              std::uint16_t src_port = 53000U,
                                              std::uint16_t dst_port = 53U) {
    const auto qname = encode_qname(domain);
    const std::uint16_t dns_len = static_cast<std::uint16_t>(12U + qname.size() + 4U);
    const std::uint16_t udp_len = static_cast<std::uint16_t>(8U + dns_len);
    const std::uint16_t ip_len = static_cast<std::uint16_t>(20U + udp_len);

    std::vector<std::uint8_t> frame;
    frame.reserve(14U + ip_len);

    // Ethernet II header (14 bytes)
    for (int i = 0; i < 6; ++i) frame.push_back(0x02U);
    for (int i = 0; i < 6; ++i) frame.push_back(0x04U);
    push_be16(frame, 0x0800U);  // IPv4

    // IPv4 header (20 bytes)
    frame.push_back(0x45U);
    frame.push_back(0x00U);
    push_be16(frame, ip_len);
    push_be16(frame, 0x1234U);
    push_be16(frame, 0x0000U);
    frame.push_back(64U);
    frame.push_back(17U);  // UDP
    push_be16(frame, 0x0000U);
    push_be32(frame, 0xC0A8010AU);  // 192.168.1.10
    push_be32(frame, 0x08080808U);  // 8.8.8.8

    // UDP header (8 bytes)
    push_be16(frame, src_port);
    push_be16(frame, dst_port);
    push_be16(frame, udp_len);
    push_be16(frame, 0x0000U);

    // DNS header (12 bytes)
    push_be16(frame, 0xABCDU);
    push_be16(frame, 0x0100U);
    push_be16(frame, 1U);  // QDCOUNT = 1
    push_be16(frame, 0U);
    push_be16(frame, 0U);
    push_be16(frame, 0U);

    frame.insert(frame.end(), qname.begin(), qname.end());
    push_be16(frame, 1U);  // QTYPE = A
    push_be16(frame, 1U);  // QCLASS = IN
    return frame;
}

void write_packet(std::ofstream& out,
                  const std::vector<std::uint8_t>& frame,
                  std::uint32_t sec,
                  std::uint32_t usec) {
    PcapPacketHeader hdr{};
    hdr.ts_sec = sec;
    hdr.ts_usec = usec;
    hdr.incl_len = static_cast<std::uint32_t>(frame.size());
    hdr.orig_len = hdr.incl_len;
    out.write(reinterpret_cast<const char*>(&hdr), sizeof(hdr));
    out.write(reinterpret_cast<const char*>(frame.data()),
              static_cast<std::streamsize>(frame.size()));
}

}  // namespace

int main(int argc, char* argv[]) {
    std::string output_path = "captures/flowprobe_test_suite.pcap";
    for (int i = 1; i < argc; ++i) {
        const std::string_view arg(argv[i]);
        if ((arg == "--output" || arg == "-o") && i + 1 < argc) {
            output_path = argv[++i];
        } else if (arg == "--help" || arg == "-h") {
            std::cout << "Usage: flowprobe_pcap_gen [--output <path.pcap>]\n";
            return 0;
        }
    }

    std::ofstream out(output_path, std::ios::binary | std::ios::trunc);
    if (!out) {
        std::cerr << "Failed to open output PCAP: " << output_path << "\n";
        return 1;
    }

    PcapGlobalHeader ghdr{};
    out.write(reinterpret_cast<const char*>(&ghdr), sizeof(ghdr));

    std::uint32_t sec = 1700000000U;
    std::uint32_t usec = 0U;
    auto emit = [&](const std::vector<std::uint8_t>& frame) {
        write_packet(out, frame, sec, usec);
        usec += 10000U;
        if (usec >= 1000000U) {
            ++sec;
            usec -= 1000000U;
        }
    };

    // 1. Normal DNS queries
    emit(build_udp_dns_frame("www.example.com"));
    emit(build_udp_dns_frame("api.github.com"));

    // 2. High-entropy D0 label (length 16, entropy = 4.0 >= 3.6)
    emit(build_udp_dns_frame("aB3xK9mP2qZ7wL4n.example.com"));

    // 3. Valid low-entropy D1-only label (55 chars in [51..63], entropy = 0.0 < 3.6)
    emit(build_udp_dns_frame(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com"));

    // 4. Valid D0+D1 label (56 chars in [51..63], high entropy >= 3.6)
    emit(build_udp_dns_frame(
        "aB3xK9mP2qZ7wL4nC8vR5tY1uJ6hG0fDsA9eW3rT5yU7iO2pL4kJ8hGf.example.com"));

    // 5. Truncated Ethernet frame (10 bytes)
    emit(std::vector<std::uint8_t>(10U, 0x00U));

    // 6. Invalid IPv4 header (IHL = 3 < 5)
    {
        auto f = build_udp_dns_frame("bad-ihl.example.com");
        f[14] = 0x43U;
        emit(f);
    }

    // 7. Invalid UDP length (udp_len = 4 < 8)
    {
        auto f = build_udp_dns_frame("bad-udp.example.com");
        f[38] = 0x00U;
        f[39] = 0x04U;
        emit(f);
    }

    // 8. Malformed DNS name (truncated without root label)
    {
        auto f = build_udp_dns_frame("truncated.example.com");
        f.resize(50U);
        f[16] = 0x00U;
        f[17] = 36U;
        f[38] = 0x00U;
        f[39] = 16U;
        emit(f);
    }

    // 9. Compression-pointer loop (0xC00C pointing to itself)
    {
        auto f = build_udp_dns_frame("loop.example.com");
        f[54] = 0xC0U;
        f[55] = 0x0CU;
        emit(f);
    }

    // 10. Non-DNS UDP packet (dst_port = 443)
    emit(build_udp_dns_frame("not-dns.example.com", 53000U, 443U));

    // 11. IPv6 packet (EtherType 0x86DD)
    {
        auto f = build_udp_dns_frame("ipv6.example.com");
        f[12] = 0x86U;
        f[13] = 0xDDU;
        emit(f);
    }

    out.flush();
    std::cout << "Generated 12 test frames into: " << output_path << "\n";
    return 0;
}
