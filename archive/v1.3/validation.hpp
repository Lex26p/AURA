#pragma once
#include "model.hpp"
#include <cstddef>

namespace aura {
struct Finding {
    std::string status, text;
};
Finding local(const App&, const std::string& component);
Finding validate(const App&, std::size_t bound = 100000);
std::string dependencies(const App&);
std::string impact(const App& before, const App& after);
} // namespace aura
