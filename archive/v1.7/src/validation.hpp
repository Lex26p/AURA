#pragma once
#include "model.hpp"

namespace aura {
struct Assessment {
    bool admissible;
    Text report;
};

// Runs shape and type checks on B, S and C. It does not decide admission.
App checked_model(const Value& manifest);
Assessment assess(const Value& manifest);
}
