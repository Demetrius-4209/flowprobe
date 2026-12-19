#include "flowprobe_windows/engine.hpp"
#include "flowprobe_windows/dns_detector.hpp"
#include "flowprobe_windows/flow_table.hpp"
#include "flowprobe_windows/logging.hpp"
#include "flowprobe_windows/packet_parser.hpp"
#include "flowprobe_windows/packet_pool.hpp"

#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstring>
#include <deque>
#include <span>
#include <string>

namespace flowprobe_windows {

Engine::Engine(AppConfig config) : config_(std::move(config)) {}

Engine::~Engine() {
    stop();
}

bool Engine::initialize() {
    if (state() != EngineState::Created) {
        return false;
    }

    PacketPool::instance().reset();
    snapshot_queue_.reset();

    if (!config_.dry_run_no_capture) {
        std::string error;
        if (!capture_engine_.open(config_.adapter_name, error)) {
            log_error(error);
            return false;
        }
        log_info("Opened Npcap adapter: " + capture_engine_.adapter_name());
    }

    state_.store(EngineState::Initialized, std::memory_order_release);
    return true;
}

bool Engine::start(std::atomic<bool>& stop_flag) {
    if (state() != EngineState::Initialized) {
        return false;
    }

    internal_stop_.store(false, std::memory_order_release);
    state_.store(EngineState::Running, std::memory_order_release);

    capture_thread_ = std::thread([this, &stop_flag]() {
        log_info("Capture worker started");
        capture_worker(stop_flag);
    });

    analysis_thread_ = std::thread([this, &stop_flag]() {
        log_info("Processing worker started");
        analysis_worker(stop_flag);
    });

    return true;
}

void Engine::run_dashboard_loop(WindowsConsole& console, std::atomic<bool>& stop_flag) {
    log_info("Dashboard started (10 Hz)");
    // Thread 3: Refresh strictly every 100 ms (never uncapped).
    // Never accesses PacketPool or FlowTable; consumes DashboardSnapshot from SPSC queue only.
    HANDLE timer = CreateWaitableTimerExW(nullptr, nullptr, 0, TIMER_ALL_ACCESS);
    if (timer != nullptr) {
        LARGE_INTEGER due_time{};
        due_time.QuadPart = -static_cast<LONGLONG>(kDashboardIntervalMs) * 10000LL;
        (void)SetWaitableTimer(timer, &due_time, static_cast<LONG>(kDashboardIntervalMs),
                               nullptr, nullptr, FALSE);
    }

    const auto start_time = std::chrono::steady_clock::now();
    DashboardSnapshot latest_snapshot{};
    latest_snapshot.timestamp = start_time;

    while (!stop_flag.load(std::memory_order_acquire) &&
           !internal_stop_.load(std::memory_order_acquire)) {
        if (console.poll_quit_key()) {
            stop_flag.store(true, std::memory_order_release);
            break;
        }

        // Drain snapshot_queue_ to get the most recent snapshot produced by Thread 2
        while (const auto next = snapshot_queue_.try_pop()) {
            latest_snapshot = *next;
        }

        render_dashboard_snapshot(console,
                                  latest_snapshot,
                                  capture_engine_.adapter_name().c_str(),
                                  start_time);

        if (timer != nullptr) {
            (void)WaitForSingleObject(timer, kDashboardIntervalMs);
        } else {
            Sleep(kDashboardIntervalMs);
        }
    }

    if (timer != nullptr) {
        CloseHandle(timer);
    }
    console.write("\nFlowProbe-Windows shutting down cleanly...\n");
}

void Engine::stop() noexcept {
    if (state() == EngineState::Stopped) {
        return;
    }
    internal_stop_.store(true, std::memory_order_release);
    if (capture_thread_.joinable()) {
        capture_thread_.join();
    }
    if (analysis_thread_.joinable()) {
        analysis_thread_.join();
    }
    capture_engine_.close();
    state_.store(EngineState::Stopped, std::memory_order_release);
    log_info("Shutdown complete (captured=" +
             std::to_string(capture_metrics_.packets_captured.load(std::memory_order_relaxed)) +
             ", drops=" +
             std::to_string(capture_metrics_.app_queue_drops.load(std::memory_order_relaxed)) +
             ")");
}

void Engine::capture_worker(const std::atomic<bool>& stop_flag) noexcept {
    if (config_.dry_run_no_capture) {
        while (!stop_flag.load(std::memory_order_acquire) &&
               !internal_stop_.load(std::memory_order_acquire)) {
            Sleep(10);
        }
        return;
    }
    capture_engine_.run(PacketPool::instance(), stop_flag, capture_metrics_);
}

void Engine::analysis_worker(const std::atomic<bool>& stop_flag) noexcept {
    auto& pool = PacketPool::instance();

    // FlowTable and DnsDetector live exclusively on Thread 2.
    FlowTable flow_table(config_.max_flow_entries,
                         std::chrono::seconds(config_.flow_idle_timeout_sec));
    const DnsDetector detector(DnsDetectorConfig{
        config_.d0_entropy_threshold,
        config_.d0_min_label_len,
        config_.d1_max_label_len,
    });

    std::uint64_t packets_processed = 0;
    std::uint64_t malformed_packets = 0;
    std::uint64_t dns_queries = 0;
    std::uint64_t d0_detections = 0;
    std::uint64_t d1_detections = 0;
    std::uint64_t dual_rule_detections = 0;
    std::deque<SuspiciousDomainEntry> recent_alerts;

    auto last_expiry_sweep = std::chrono::steady_clock::now();
    auto last_snapshot_pub = last_expiry_sweep;

    while (!stop_flag.load(std::memory_order_acquire) &&
           !internal_stop_.load(std::memory_order_acquire)) {
        std::size_t drained = 0;
        while (drained < 128U) {
            const auto idx = pool.acquire_for_processing();
            if (!idx.has_value()) {
                break;
            }

            ++packets_processed;
            const auto& slot = pool.slot(*idx);
            const std::size_t len = std::min<std::size_t>(slot.meta.captured_len, kPacketBufferSize);
            ParsedDnsPacket dns_pkt{};

            if (parse_ethernet_dns({slot.buffer.data(), len}, dns_pkt) == ParseStatus::Ok) {
                const FlowKey key{
                    dns_pkt.src_ip,
                    dns_pkt.dst_ip,
                    dns_pkt.src_port,
                    dns_pkt.dst_port,
                    dns_pkt.protocol,
                };
                const bool is_query = !dns_pkt.is_response;
                (void)flow_table.record_packet(key, is_query, slot.meta.timestamp);

                if (is_query) {
                    ++dns_queries;
                    const auto detection = detector.evaluate(dns_pkt, slot.meta.timestamp);
                    if (detection.triggered()) {
                        if (detection.triggered_d0 && detection.triggered_d1) {
                            ++dual_rule_detections;
                        } else if (detection.triggered_d0) {
                            ++d0_detections;
                        } else if (detection.triggered_d1) {
                            ++d1_detections;
                        }

                        SuspiciousDomainEntry entry{};
                        const std::size_t copy_len = std::min<std::size_t>(
                            detection.full_domain.size(), entry.domain.size() - 1U);
                        std::memcpy(entry.domain.data(), detection.full_domain.data(), copy_len);
                        entry.domain[copy_len] = '\0';
                        entry.entropy = detection.entropy;
                        entry.label_length = detection.label_length;
                        entry.triggered_d0 = detection.triggered_d0;
                        entry.triggered_d1 = detection.triggered_d1;
                        entry.timestamp = detection.timestamp;

                        if (recent_alerts.size() >= kMaxRecentSuspiciousDomains) {
                            recent_alerts.pop_front();
                        }
                        recent_alerts.push_back(entry);
                    }
                }
            } else {
                ++malformed_packets;
            }

            (void)pool.release_to_free(*idx);
            ++drained;
        }

        const auto now = std::chrono::steady_clock::now();
        if ((now - last_expiry_sweep) >= std::chrono::seconds(1)) {
            (void)flow_table.expire_idle(now);
            last_expiry_sweep = now;
        }

        if ((now - last_snapshot_pub) >= std::chrono::milliseconds(kDashboardIntervalMs)) {
            DashboardSnapshot snap{};
            snap.packets_captured =
                capture_metrics_.packets_captured.load(std::memory_order_relaxed);
            snap.packets_processed = packets_processed;
            snap.app_queue_drops =
                capture_metrics_.app_queue_drops.load(std::memory_order_relaxed);
            snap.receive_errors =
                capture_metrics_.receive_errors.load(std::memory_order_relaxed);
            snap.malformed_packets = malformed_packets;
            snap.dns_queries = dns_queries;
            snap.d0_detections = d0_detections;
            snap.d1_detections = d1_detections;
            snap.dual_rule_detections = dual_rule_detections;

            const auto& fm = flow_table.metrics();
            snap.active_flows = flow_table.size();
            snap.expired_flows = fm.expired_flows;
            snap.rejected_flows = fm.rejected_flows;
            snap.timestamp = now;

            snap.recent_count = std::min<std::size_t>(
                recent_alerts.size(), kMaxRecentSuspiciousDomains);
            for (std::size_t i = 0; i < snap.recent_count; ++i) {
                snap.recent_suspicious[i] = recent_alerts[i];
            }

            (void)snapshot_queue_.try_push(snap);
            last_snapshot_pub = now;
        }

        if (drained == 0U) {
            Sleep(1);  // Thermal-conscious backoff when ready queue is empty
        }
    }

    log_info("Processing summary: processed=" + std::to_string(packets_processed) +
             ", dns_queries=" + std::to_string(dns_queries) +
             ", malformed=" + std::to_string(malformed_packets) +
             ", d0=" + std::to_string(d0_detections) +
             ", d1=" + std::to_string(d1_detections) +
             ", dual=" + std::to_string(dual_rule_detections));
}

}  // namespace flowprobe_windows
