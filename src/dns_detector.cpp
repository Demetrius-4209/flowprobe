#include "flowprobe_windows/dns_detector.hpp"

#include <array>
#include <cmath>

namespace flowprobe_windows {

std::string_view DnsDetector::extract_leftmost_label(std::string_view qname) noexcept {
    const std::size_t dot_pos = qname.find('.');
    if (dot_pos == std::string_view::npos) {
        return qname;
    }
    return qname.substr(0, dot_pos);
}

double DnsDetector::shannon_entropy(std::string_view label) noexcept {
    if (label.empty()) {
        return 0.0;
    }

    std::array<std::size_t, 256> counts{};
    for (unsigned char ch : label) {
        ++counts[ch];
    }

    const double len = static_cast<double>(label.size());
    double entropy = 0.0;
    for (std::size_t c : counts) {
        if (c == 0U) {
            continue;
        }
        const double p = static_cast<double>(c) / len;
        entropy -= p * std::log2(p);
    }
    return entropy;
}

DnsDetectionRecord DnsDetector::evaluate(
    const ParsedDnsPacket& pkt,
    std::chrono::steady_clock::time_point timestamp) const {
    const std::string_view full_qname = pkt.qname();
    const std::string_view leftmost = extract_leftmost_label(full_qname);

    DnsDetectionRecord rec{};
    rec.full_domain = std::string(full_qname);
    rec.leftmost_label = std::string(leftmost);
    rec.label_length = leftmost.size();
    rec.entropy = shannon_entropy(leftmost);
    rec.src_ip = pkt.src_ip;
    rec.dst_ip = pkt.dst_ip;
    rec.src_port = pkt.src_port;
    rec.dst_port = pkt.dst_port;
    rec.timestamp = timestamp;

    // D0: Shannon entropy of the leftmost DNS label
    if (rec.label_length >= config_.min_entropy_label_len &&
        rec.entropy >= config_.entropy_threshold) {
        rec.triggered_d0 = true;
    }

    // D1: Leftmost label longer than 50 characters (and <= 63 per RFC 1035)
    if (rec.label_length > config_.max_normal_label_len) {
        rec.triggered_d1 = true;
    }

    return rec;
}

}  // namespace flowprobe_windows
