#pragma once

#include <atomic>
#include <string_view>

namespace flowprobe_windows {

/// Manages Windows Console VT mode, cursor state, Ctrl+C/Break signals,
/// and non-blocking keyboard input without ncurses.
class WindowsConsole {
public:
    WindowsConsole() = default;
    ~WindowsConsole();

    WindowsConsole(const WindowsConsole&) = delete;
    WindowsConsole& operator=(const WindowsConsole&) = delete;

    /// Installs the console control handler and enables VT processing if attached to a TTY.
    [[nodiscard]] bool initialize(std::atomic<bool>& stop_flag);

    /// Restores the original console mode and cursor visibility.
    void shutdown() noexcept;

    /// Writes text to stdout (uses WriteConsoleA when attached to a console).
    void write(std::string_view text) const;

    /// Returns true if 'q', 'Q', or Esc was pressed.
    [[nodiscard]] bool poll_quit_key() const noexcept;

    [[nodiscard]] bool is_tty() const noexcept { return is_tty_; }

private:
    void* stdout_handle_{nullptr};
    unsigned long original_mode_{0};
    bool is_tty_{false};
    bool initialized_{false};
};

}  // namespace flowprobe_windows
