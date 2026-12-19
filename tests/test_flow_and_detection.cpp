#include "flowprobe_windows/dns_detector.hpp"
#include "flowprobe_windows/flow_table.hpp"
#include "flowprobe_windows/packet_parser.hpp"

#include <cassert>
#include <chrono>
#include <cstring>
#include <string_view>

namespace {

flowprobe_windows::ParsedDnsPacket make_parsed_query(std::string_view domain) {
    flowprobe_windows::ParsedDnsPacket pkt{};
    pkt.src_ip = 0xC0A8010AU;
    pkt.dst_ip = 0x08080808U;
    pkt.src_port = 53000U;
    pkt.dst_port = 53U;
    pkt.protocol = 17U;
    pkt.is_response = false;
    pkt.qd_count = 1U;
    assert(domain.size() < pkt.qname_buf.size());
    std::memcpy(pkt.qname_buf.data(), domain.data(), domain.size());
    pkt.qname_len = static_cast<std::uint16_t>(domain.size());
    return pkt;
}

void test_flow_table_bounds_and_expiry() {
    using namespace std::chrono_literals;
    flowprobe_windows::FlowTable table(2U, 10s);
    assert(table.bucket_count() >= 2U);

    const auto t0 = std::chrono::steady_clock::now();
    const flowprobe_windows::FlowKey k1{0x0A000001U, 0x08080808U, 1001U, 53U, 17U};
    const flowprobe_windows::FlowKey k2{0x0A000002U, 0x08080808U, 1002U, 53U, 17U};
    const flowprobe_windows::FlowKey k3{0x0A000003U, 0x08080808U, 1003U, 53U, 17U};

    assert(table.record_packet(k1, true, t0));
    assert(table.record_packet(k1, false, t0 + 1s));
    assert(table.record_packet(k2, true, t0 + 2s));
    assert(table.size() == 2U);
    assert(table.metrics().created_flows == 2U);

    const auto* f1 = table.find(k1);
    assert(f1 != nullptr);
    assert(f1->packets == 2U);
    assert(f1->dns_queries == 1U);

    // At max_flows = 2 before idle timeout -> k3 must be rejected
    assert(!table.record_packet(k3, true, t0 + 3s));
    assert(table.metrics().rejected_flows == 1U);

    // Advance past idle_timeout (10s) for k1 (last_seen = t0 + 1s), but not k2 (t0 + 2s)
    // At t0 + 11s: k1 expires (11 - 1 >= 10), k2 stays (11 - 2 = 9 < 10)
    assert(table.record_packet(k3, true, t0 + 11s));
    assert(table.metrics().expired_flows == 1U);
    assert(table.metrics().created_flows == 3U);
    assert(table.size() == 2U);
    assert(table.find(k1) == nullptr);
    assert(table.find(k3) != nullptr);
}

void test_dns_normal_domain() {
    flowprobe_windows::DnsDetector detector;
    const auto now = std::chrono::steady_clock::now();
    const auto pkt = make_parsed_query("www.example.com");
    const auto rec = detector.evaluate(pkt, now);

    assert(rec.full_domain == "www.example.com");
    assert(rec.leftmost_label == "www");
    assert(rec.label_length == 3U);
    assert(!rec.triggered_d0);
    assert(!rec.triggered_d1);
    assert(!rec.triggered());
    assert(rec.triggered_rules_string() == "NONE");
}

void test_dns_d0_only() {
    flowprobe_windows::DnsDetector detector;
    const auto now = std::chrono::steady_clock::now();
    // 16 distinct characters: length=16 (>= 12, <= 50), entropy=4.0 (>= 3.6) -> D0 only
    const auto pkt = make_parsed_query("aB3xK9mP2qZ7wL4n.example.com");
    const auto rec = detector.evaluate(pkt, now);

    assert(rec.leftmost_label == "aB3xK9mP2qZ7wL4n");
    assert(rec.label_length == 16U);
    assert(rec.entropy >= 3.6);
    assert(rec.triggered_d0);
    assert(!rec.triggered_d1);
    assert(rec.triggered_rules_string() == "D0");
}

void test_dns_d1_only() {
    flowprobe_windows::DnsDetector detector;
    const auto now = std::chrono::steady_clock::now();
    // 55 repeated 'a' chars (valid DNS label 51..63 chars): length=55 (> 50), entropy=0.0 (< 3.6)
    const auto pkt = make_parsed_query(
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.example.com");
    const auto rec = detector.evaluate(pkt, now);

    assert(rec.label_length == 55U);
    assert(rec.label_length <= 63U);
    assert(rec.entropy < 3.6);
    assert(!rec.triggered_d0);
    assert(rec.triggered_d1);
    assert(rec.triggered_rules_string() == "D1");
}

void test_dns_d0_and_d1() {
    flowprobe_windows::DnsDetector detector;
    const auto now = std::chrono::steady_clock::now();
    // 56 diverse characters (valid DNS label 51..63 chars): length=56 (> 50), high entropy (>= 3.6)
    const auto pkt = make_parsed_query(
        "aB3xK9mP2qZ7wL4nC8vR5tY1uJ6hG0fDsA9eW3rT5yU7iO2pL4kJ8hGf.example.com");
    const auto rec = detector.evaluate(pkt, now);

    assert(rec.label_length == 56U);
    assert(rec.label_length <= 63U);
    assert(rec.entropy >= 3.6);
    assert(rec.triggered_d0);
    assert(rec.triggered_d1);
    assert(rec.triggered_rules_string() == "D0,D1");
}

}  // namespace

int main() {
    test_flow_table_bounds_and_expiry();
    test_dns_normal_domain();
    test_dns_d0_only();
    test_dns_d1_only();
    test_dns_d0_and_d1();
    return 0;
}
