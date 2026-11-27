#pragma once
#include <cstddef>
#include <string_view>

namespace aura {
// These budgets belong to the logical profile. next, out, all function bodies
// and all recovery branches of a single event spend from the same counters.
inline constexpr std::size_t evaluation_limit = 12000000;
inline constexpr std::size_t traversal_limit = 8000000;

inline bool resource_error(std::string_view code) {
    return code == "iteration-limit" || code == "resource-limit";
}

inline bool recoverable_error(std::string_view code) {
    if (code == "overflow" || code == "missing-key" ||
        code == "divide-by-zero" || code == "invalid-limit")
        return true;
    if (code.size() <= 7 || code.substr(0, 7) != "reject:")
        return false;
    for (unsigned char c : code.substr(7)) {
        if (c < 0x20 || c == 0x7f)
            return false;
    }
    return true;
}
} // namespace aura
