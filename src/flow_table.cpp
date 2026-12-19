#include "flowprobe_windows/flow_table.hpp"

#include <algorithm>

namespace flowprobe_windows {

FlowTable::FlowTable(std::size_t max_flows, std::chrono::seconds idle_timeout)
    : max_flows_(std::max<std::size_t>(max_flows, 1U)),
      idle_timeout_(idle_timeout) {
    // Reserve capacity in advance to avoid rehashing during Thread 2 packet processing.
    flows_.reserve(max_flows_);
}

bool FlowTable::record_packet(const FlowKey& key,
                              bool is_dns_query,
                              std::chrono::steady_clock::time_point now) {
    if (auto it = flows_.find(key); it != flows_.end()) {
        ++it->second.packets;
        if (is_dns_query) {
            ++it->second.dns_queries;
        }
        it->second.last_seen = now;
        return true;
    }

    if (flows_.size() >= max_flows_) {
        (void)expire_idle(now);
    }

    if (flows_.size() >= max_flows_) {
        ++metrics_.rejected_flows;
        return false;
    }

    FlowStats stats{};
    stats.packets = 1U;
    stats.dns_queries = is_dns_query ? 1U : 0U;
    stats.first_seen = now;
    stats.last_seen = now;
    flows_.emplace(key, stats);
    ++metrics_.created_flows;
    return true;
}

std::size_t FlowTable::expire_idle(std::chrono::steady_clock::time_point now) {
    std::size_t expired_now = 0;
    for (auto it = flows_.begin(); it != flows_.end();) {
        if ((now - it->second.last_seen) >= idle_timeout_) {
            it = flows_.erase(it);
            ++expired_now;
            ++metrics_.expired_flows;
        } else {
            ++it;
        }
    }
    return expired_now;
}

const FlowStats* FlowTable::find(const FlowKey& key) const noexcept {
    if (const auto it = flows_.find(key); it != flows_.end()) {
        return &it->second;
    }
    return nullptr;
}

}  // namespace flowprobe_windows
