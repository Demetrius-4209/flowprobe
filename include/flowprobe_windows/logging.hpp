#pragma once

#include <atomic>
#include <string_view>

namespace flowprobe_windows {

enum class LogLevel : int {
    Trace = 0,
    Debug = 1,
    Info = 2,
    Warn = 3,
    Error = 4,
};

[[nodiscard]] std::string_view to_string(LogLevel level) noexcept;

/// Lock-free, mutex-free lightweight logger writing single-buffer records to stderr.
class Logger {
public:
    static Logger& instance() noexcept;

    void set_level(LogLevel level) noexcept;
    [[nodiscard]] LogLevel level() const noexcept;

    void log(LogLevel level, std::string_view message) noexcept;

private:
    Logger() = default;

    std::atomic<LogLevel> min_level_{LogLevel::Info};
};

inline void log_trace(std::string_view msg) noexcept { Logger::instance().log(LogLevel::Trace, msg); }
inline void log_debug(std::string_view msg) noexcept { Logger::instance().log(LogLevel::Debug, msg); }
inline void log_info(std::string_view msg) noexcept { Logger::instance().log(LogLevel::Info, msg); }
inline void log_warn(std::string_view msg) noexcept { Logger::instance().log(LogLevel::Warn, msg); }
inline void log_error(std::string_view msg) noexcept { Logger::instance().log(LogLevel::Error, msg); }

}  // namespace flowprobe_windows
