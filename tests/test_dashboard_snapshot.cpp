#include "flowprobe_windows/dashboard.hpp"
#include "flowprobe_windows/spsc_queue.hpp"

#include <cassert>
#include <chrono>
#include <cstring>

int main() {
    flowprobe_windows::SpscQueue<flowprobe_windows::DashboardSnapshot, 16> q;
    assert(q.empty());

    flowprobe_windows::DashboardSnapshot snap{};
    snap.packets_captured = 100U;
    snap.packets_processed = 98U;
    snap.app_queue_drops = 2U;
    snap.malformed_packets = 1U;
    snap.dns_queries = 50U;
    snap.d0_detections = 3U;
    snap.d1_detections = 1U;
    snap.dual_rule_detections = 1U;
    snap.active_flows = 12U;
    snap.expired_flows = 4U;
    snap.rejected_flows = 0U;
    snap.timestamp = std::chrono::steady_clock::now();
    snap.recent_count = 1U;
    std::memcpy(snap.recent_suspicious[0].domain.data(), "aB3xK9mP2qZ7wL4n.example.com", 29);
    snap.recent_suspicious[0].entropy = 4.0;
    snap.recent_suspicious[0].label_length = 16U;
    snap.recent_suspicious[0].triggered_d0 = true;
    snap.recent_suspicious[0].triggered_d1 = false;
    snap.recent_suspicious[0].timestamp = snap.timestamp;

    assert(q.try_push(snap));
    assert(q.size() == 1U);

    const auto popped = q.try_pop();
    assert(popped.has_value());
    assert(popped->packets_captured == 100U);
    assert(popped->d0_detections == 3U);
    assert(popped->dual_rule_detections == 1U);
    assert(popped->recent_count == 1U);
    assert(std::strcmp(popped->recent_suspicious[0].domain.data(),
                       "aB3xK9mP2qZ7wL4n.example.com") == 0);
    assert(q.empty());
    return 0;
}
