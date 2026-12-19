#include "flowprobe_windows/console.hpp"

#include <windows.h>

#include <conio.h>
#include <iostream>

namespace flowprobe_windows {
namespace {

std::atomic<bool>* g_console_stop_flag = nullptr;

BOOL WINAPI console_ctrl_handler(DWORD ctrl_type) {
    switch (ctrl_type) {
        case CTRL_C_EVENT:
        case CTRL_BREAK_EVENT:
        case CTRL_CLOSE_EVENT:
            if (g_console_stop_flag != nullptr) {
                g_console_stop_flag->store(true, std::memory_order_release);
            }
            return TRUE;
        default:
            return FALSE;
    }
}

}  // namespace

WindowsConsole::~WindowsConsole() {
    shutdown();
}

bool WindowsConsole::initialize(std::atomic<bool>& stop_flag) {
    if (initialized_) {
        return true;
    }

    g_console_stop_flag = &stop_flag;
    (void)SetConsoleCtrlHandler(console_ctrl_handler, TRUE);

    HANDLE h_out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (h_out == INVALID_HANDLE_VALUE || h_out == nullptr) {
        return false;
    }

    stdout_handle_ = h_out;
    DWORD mode = 0;
    if (GetConsoleMode(h_out, &mode) != 0) {
        is_tty_ = true;
        original_mode_ = mode;
        (void)SetConsoleMode(h_out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
        write("\x1b[?25l\x1b[2J\x1b[H");
    } else {
        is_tty_ = false;
    }

    initialized_ = true;
    return true;
}

void WindowsConsole::shutdown() noexcept {
    if (!initialized_) {
        return;
    }

    if (is_tty_ && stdout_handle_ != nullptr) {
        write("\x1b[?25h\x1b[0m\n");
        (void)SetConsoleMode(static_cast<HANDLE>(stdout_handle_),
                             static_cast<DWORD>(original_mode_));
    }

    (void)SetConsoleCtrlHandler(console_ctrl_handler, FALSE);
    g_console_stop_flag = nullptr;
    initialized_ = false;
}

void WindowsConsole::write(std::string_view text) const {
    if (text.empty()) {
        return;
    }
    if (is_tty_ && stdout_handle_ != nullptr) {
        DWORD written = 0;
        (void)WriteConsoleA(static_cast<HANDLE>(stdout_handle_),
                            text.data(),
                            static_cast<DWORD>(text.size()),
                            &written,
                            nullptr);
    } else {
        std::cout.write(text.data(), static_cast<std::streamsize>(text.size()));
    }
}

bool WindowsConsole::poll_quit_key() const noexcept {
    if (!is_tty_) {
        return false;
    }
    if (_kbhit() != 0) {
        const int ch = _getch();
        if (ch == 'q' || ch == 'Q' || ch == 27) {
            return true;
        }
    }
    return false;
}

}  // namespace flowprobe_windows
