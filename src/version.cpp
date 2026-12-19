#include "flowprobe_windows/version.hpp"

namespace flowprobe_windows {

VersionInfo get_version_info() noexcept {
    return VersionInfo{};
}

std::string_view compiler_name() noexcept {
#if defined(__clang__)
    return "clang-cl";
#elif defined(_MSC_VER)
    return "MSVC";
#else
    return "Unknown";
#endif
}

}  // namespace flowprobe_windows
