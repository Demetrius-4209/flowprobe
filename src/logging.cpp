#include "flowprobe_windows/logging.hpp"

#include <windows.h>

#include <algorithm>
#include <cstdio>
#include <cstring>

namespace flowprobe_windows {

std::string_view to_string(LogLevel level) noexcept {
    switch (level) {
        case LogLevel::Trace:
            return "TRACE";
        case LogLevel::Debug:
            return "DEBUG";
        case LogLevel::Info:
            return "INFO";
        case LogLevel::Warn:
            return "WARN";
        case LogLevel::Error:
            return "ERROR";
    }
    return "INFO";
}

Logger& Logger::instance() noexcept {
    static Logger logger;
    return logger;
}

void Logger::set_level(LogLevel level) noexcept {
    min_level_.store(level, std::memory_order_relaxed);
}

LogLevel Logger::level() const noexcept {
    return min_level_.load(std::memory_order_relaxed);
}

void Logger::log(LogLevel level, std::string_view message) noexcept {
    if (static_cast<int>(level) < static_cast<int>(min_level_.load(std::memory_order_relaxed))) {
        return;
    }

    SYSTEMTIME st{};
    GetLocalTime(&st);

    const std::string_view lvl = to_string(level);
    char line[512]{};
    const int prefix_len = std::snprintf(
        line, sizeof(line), "[%02u:%02u:%02u.%03u] [%.*s] ",
        static_cast<unsigned>(st.wHour),
        static_cast<unsigned>(st.wMinute),
        static_cast<unsigned>(st.wSecond),
        static_cast<unsigned>(st.wMilliseconds),
        static_cast<int>(lvl.size()),
        lvl.data());

    if (prefix_len < 0) {
        return;
    }

    std::size_t pos = static_cast<std::size_t>(prefix_len);
    const std::size_t max_msg = (sizeof(line) - 2U > pos) ? (sizeof(line) - 2U - pos) : 0U;
    const std::size_t copy_len = std::min(message.size(), max_msg);
    if (copy_len > 0U) {
        std::memcpy(line + pos, message.data(), copy_len);
        pos += copy_len;
    }
    line[pos++] = '\n';

    HANDLE h_err = GetStdHandle(STD_ERROR_HANDLE);
    if (h_err != INVALID_HANDLE_VALUE && h_err != nullptr) {
        DWORD written = 0;
        (void)WriteFile(h_err, line, static_cast<DWORD>(pos), &written, nullptr);
    }
}

}  // namespace flowprobe_windows
