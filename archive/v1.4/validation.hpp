#pragma once
#include "value.hpp"

namespace aura {
struct Assessment {
    bool admissible;
    Text report;
};
Assessment assess(const Value& manifest);
}
