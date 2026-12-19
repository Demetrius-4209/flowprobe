#pragma once

#include <cstdint>
#include <string_view>

namespace flowprobe_windows {

struct VersionInfo {
    std::uint32_t major{0};
    std::uint32_t minor{1};
    std::uint32_t patch{0};
    std::string_view name{"flowprobe-windows"};
    std::string_view version_string{"0.1.0"};
};

[[nodiscard]] VersionInfo get_version_info() noexcept;
[[nodiscard]] std::string_view compiler_name() noexcept;

}  // namespace flowprobe_windows
